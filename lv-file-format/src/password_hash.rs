//! Recomputing the `BDPW` password-block hashes after an edit.
//!
//! `BDPW` holds the password MD5 followed by two integrity hashes (decision 0050,
//! Part 2):
//!
//! - `hash_1 = MD5(password_md5 + LIBN + LVSR + salt)`, where `LIBN` is the
//!   library names joined with `:` and `LVSR` is the whole raw save record;
//! - `hash_2 = MD5(hash_1 + MD5(heap content))`, or `MD5("")` when the file has
//!   no block-diagram heap (from LabVIEW 8.0).
//!
//! The salt is three little-endian `u32` terminal counts of the connector pane
//! (or empty). It is not stored, so it is recovered from `hash_1` by a bounded
//! search. Any edit to `LVSR` or to the block-diagram heap therefore needs
//! [`OwnedRsrc::verify_password_hashes`] before the edit and
//! [`OwnedRsrc::refresh_password_hashes`] after it. A file whose stored hashes
//! do not verify is refused, never guessed at.
//!
//! The layout follows pylabview's `BDPW` block (`LVblock.py`); the salt search and
//! the refusal of unverifiable files follow lvpm's `separate_compiled_code`
//! (MIT OR Apache-2.0); see `THIRD_PARTY_NOTICES.md`.

use crate::{Coding, Error, OwnedRsrc, Reader, Result};
use md5::{Digest, Md5};

/// Largest terminal count of each kind tried when recovering the salt.
///
/// lvpm measured a real VI that needed counts of (70, 19, 7), so 64 is too low.
/// The search tries small counts first, so ordinary VIs are found at once and
/// only a hash that never verifies pays for the whole range.
pub const DEFAULT_SALT_LIMIT: u32 = 256;

const MAX_LIBRARY_NAMES: usize = 4096;
const HASH: usize = 16;

/// The salt that makes a file's stored `hash_1` verify, recovered before an edit
/// and reused to recompute the hashes after it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PasswordSalt(Vec<u8>);

impl PasswordSalt {
    /// Returns the salt bytes: empty, or three little-endian `u32` counts.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

fn md5_of(parts: &[&[u8]]) -> [u8; HASH] {
    let mut hasher = Md5::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// The stored fields of a `BDPW` section: 32 bytes before LabVIEW 8.0, else 48.
struct Fields {
    password: [u8; HASH],
    hash_1: [u8; HASH],
    hash_2: Option<[u8; HASH]>,
}

impl Fields {
    fn parse(payload: &[u8]) -> Result<Self> {
        if payload.len() != 2 * HASH && payload.len() != 3 * HASH {
            return Err(Error::unsupported(
                "BDPW block is not 32 or 48 bytes; its layout is not understood",
            ));
        }
        let field = |index: usize| -> [u8; HASH] {
            payload[index * HASH..(index + 1) * HASH]
                .try_into()
                .expect("sixteen bytes")
        };
        Ok(Self {
            password: field(0),
            hash_1: field(1),
            hash_2: (payload.len() == 3 * HASH).then(|| field(2)),
        })
    }
}

/// Joins the `LIBN` library names with `:`; empty when the block is absent.
fn library_names(rsrc: &OwnedRsrc) -> Result<Vec<u8>> {
    let Some(section) = rsrc.section(b"LIBN", 0) else {
        return Ok(Vec::new());
    };
    let mut reader = Reader::new(section.data());
    let count = reader.count(MAX_LIBRARY_NAMES)?;
    let mut joined = Vec::new();
    for index in 0..count {
        if index > 0 {
            joined.push(b':');
        }
        joined.extend_from_slice(reader.pascal_u8()?);
    }
    Ok(joined)
}

/// MD5 of the block-diagram heap content, or `None` when the file has no heap.
///
/// The heap is `BDHc`, else `BDHb` (both zlib-coded), else `BDHP` (uncoded); the
/// hashed bytes are the `u32`-length-prefixed content, without the prefix.
fn heap_hash(rsrc: &OwnedRsrc) -> Result<Option<[u8; HASH]>> {
    let Some((section, coding)) = [
        (b"BDHc", Coding::Zlib),
        (b"BDHb", Coding::Zlib),
        (b"BDHP", Coding::Raw),
    ]
    .into_iter()
    .find_map(|(ident, coding)| rsrc.section(ident, 0).map(|section| (section, coding))) else {
        return Ok(None);
    };
    let decoded = section.decode(coding)?;
    let mut reader = Reader::new(&decoded);
    let length = usize::try_from(reader.u32()?)
        .map_err(|_| Error::limit("heap length exceeds platform limit"))?;
    Ok(Some(md5_of(&[reader.take(length)?])))
}

fn hash_2(hash_1: &[u8], heap: Option<[u8; HASH]>) -> [u8; HASH] {
    match heap {
        Some(heap) => md5_of(&[hash_1, &heap]),
        None => md5_of(&[]),
    }
}

/// Finds the salt for which `MD5(prefix + salt)` equals `hash_1`: an empty salt
/// first, then three little-endian counts below `limit`, in order of increasing
/// total so small terminal counts are found first.
fn find_salt(prefix: &[u8], hash_1: &[u8], limit: u32) -> Option<Vec<u8>> {
    if md5_of(&[prefix]).as_slice() == hash_1 {
        return Some(Vec::new());
    }
    let mut base = Md5::new();
    base.update(prefix);
    for total in 0..limit.saturating_mul(3) {
        for first in 0..=total.min(limit - 1) {
            for second in 0..=(total - first).min(limit - 1) {
                let third = total - first - second;
                if third >= limit {
                    continue;
                }
                let mut salt = [0u8; 12];
                salt[..4].copy_from_slice(&first.to_le_bytes());
                salt[4..8].copy_from_slice(&second.to_le_bytes());
                salt[8..].copy_from_slice(&third.to_le_bytes());
                let mut attempt = base.clone();
                attempt.update(salt);
                if attempt.finalize().as_slice() == hash_1 {
                    return Some(salt.to_vec());
                }
            }
        }
    }
    None
}

impl OwnedRsrc {
    /// Checks that the stored `BDPW` hashes match the file as it is now, and
    /// returns the salt needed to recompute them after an edit.
    ///
    /// Call this **before** editing `LVSR` or the block-diagram heap. `Ok(None)`
    /// means the file has no `BDPW` block, so there is nothing to refresh.
    ///
    /// A valid file verifies in microseconds. A file whose `hash_1` never
    /// verifies exhausts the search, about 16.7 million MD5 computations at the
    /// default limit (roughly five seconds in a release build), so pass a
    /// smaller `salt_limit` where that matters. A file edited outside LabVIEW can
    /// verify `hash_1` and fail `hash_2`; it is refused.
    ///
    /// # Errors
    ///
    /// - `Unsupported` if the block is not 32 or 48 bytes, or no salt below
    ///   `salt_limit` makes `hash_1` verify (the file was edited elsewhere, or
    ///   its salt is outside the searched range);
    /// - `Malformed` if `hash_1` verifies but `hash_2` does not, or a `LIBN`,
    ///   `LVSR` or heap section is missing, truncated or inconsistent.
    pub fn verify_password_hashes_within(&self, salt_limit: u32) -> Result<Option<PasswordSalt>> {
        let Some(section) = self.section(b"BDPW", 0) else {
            return Ok(None);
        };
        let fields = Fields::parse(section.data())?;
        let lvsr = self
            .section(b"LVSR", 0)
            .ok_or_else(|| Error::malformed("missing LVSR save record"))?;
        let prefix = [
            fields.password.as_slice(),
            &library_names(self)?,
            lvsr.data(),
        ]
        .concat();
        let salt = find_salt(&prefix, &fields.hash_1, salt_limit)
            .ok_or_else(|| Error::unsupported("BDPW hash_1 does not verify with any known salt"))?;
        if let Some(stored) = fields.hash_2
            && stored != hash_2(&fields.hash_1, heap_hash(self)?)
        {
            return Err(Error::malformed("BDPW hash_2 does not verify"));
        }
        Ok(Some(PasswordSalt(salt)))
    }

    /// [`OwnedRsrc::verify_password_hashes_within`] with [`DEFAULT_SALT_LIMIT`].
    pub fn verify_password_hashes(&self) -> Result<Option<PasswordSalt>> {
        self.verify_password_hashes_within(DEFAULT_SALT_LIMIT)
    }

    /// Recomputes `hash_1` and `hash_2` from the file as it is now, using the
    /// `salt` returned by [`OwnedRsrc::verify_password_hashes`] before the edit.
    ///
    /// The password MD5 is kept as it is. If the recomputed hashes equal the
    /// stored ones the section is not touched, so an unedited file still writes
    /// back byte for byte.
    ///
    /// # Errors
    ///
    /// `Malformed` if the file has no `BDPW` block, `Unsupported` for a layout
    /// other than 32 or 48 bytes, and `Malformed` for a missing or inconsistent
    /// `LVSR`, `LIBN` or heap.
    pub fn refresh_password_hashes(&mut self, salt: &PasswordSalt) -> Result<()> {
        let section = self
            .section(b"BDPW", 0)
            .ok_or_else(|| Error::malformed("missing BDPW block"))?;
        let fields = Fields::parse(section.data())?;
        let lvsr = self
            .section(b"LVSR", 0)
            .ok_or_else(|| Error::malformed("missing LVSR save record"))?;
        let hash_1 = md5_of(&[
            &fields.password,
            &library_names(self)?,
            lvsr.data(),
            salt.as_bytes(),
        ]);
        let mut updated = fields.password.to_vec();
        updated.extend_from_slice(&hash_1);
        if fields.hash_2.is_some() {
            updated.extend_from_slice(&hash_2(&hash_1, heap_hash(self)?));
        }
        if updated != section.data() {
            self.section_mut(b"BDPW", 0)
                .expect("checked above")
                .set_data(updated);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FileType, Lvsr, RsrcBuilder, encode_zlib};

    const SALT: [u8; 12] = [3, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0];

    fn libn(names: &[&[u8]]) -> Vec<u8> {
        let mut payload = (names.len() as u32).to_be_bytes().to_vec();
        for name in names {
            payload.push(name.len() as u8);
            payload.extend_from_slice(name);
        }
        payload
    }

    fn heap_payload(content: &[u8]) -> Vec<u8> {
        let mut payload = (content.len() as u32).to_be_bytes().to_vec();
        payload.extend_from_slice(content);
        payload
    }

    fn lvsr() -> Vec<u8> {
        let mut payload = vec![0u8; 75];
        payload[0..4].copy_from_slice(&0x2000_8000u32.to_be_bytes());
        payload[68..].copy_from_slice(&[9, 8, 7, 6, 5, 4, 3]);
        payload
    }

    /// Hashes computed here, from the formulas in the module documentation and
    /// not from the code under test.
    fn bdpw(password: [u8; 16], libn: &[u8], lvsr: &[u8], salt: &[u8], heap: &[u8]) -> Vec<u8> {
        let hash_1 = md5_of(&[&password, libn, lvsr, salt]);
        let hash_2 = md5_of(&[&hash_1, &md5_of(&[heap])]);
        [password.as_slice(), &hash_1, &hash_2].concat()
    }

    fn vi(salt: &[u8]) -> Vec<u8> {
        let heap = b"block diagram heap content";
        RsrcBuilder::new(FileType::Vi)
            .add_section(*b"LVSR", 0, lvsr())
            .add_section(*b"LIBN", 0, libn(&[b"a.lvlib", b"b.lvclass"]))
            .add_section(*b"BDHb", 0, encode_zlib(&heap_payload(heap)).unwrap())
            .add_section(
                *b"BDPW",
                0,
                bdpw(
                    md5_of(&[b"secret"]),
                    b"a.lvlib:b.lvclass",
                    &lvsr(),
                    salt,
                    heap,
                ),
            )
            .build()
            .unwrap()
    }

    #[test]
    fn verifies_and_recovers_the_salt() {
        for salt in [&SALT[..], &[]] {
            let rsrc = OwnedRsrc::parse(&vi(salt)).unwrap();
            let found = rsrc.verify_password_hashes().unwrap().unwrap();
            assert_eq!(found.as_bytes(), salt);
        }
    }

    #[test]
    fn a_file_without_bdpw_has_nothing_to_verify() {
        let bytes = RsrcBuilder::new(FileType::Vi)
            .add_section(*b"LVSR", 0, lvsr())
            .build()
            .unwrap();
        assert!(
            OwnedRsrc::parse(&bytes)
                .unwrap()
                .verify_password_hashes()
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn refreshing_after_an_lvsr_edit_matches_an_independent_computation() {
        let mut rsrc = OwnedRsrc::parse(&vi(&SALT)).unwrap();
        let salt = rsrc.verify_password_hashes().unwrap().unwrap();

        let mut record = rsrc.section(b"LVSR", 0).unwrap().data().to_vec();
        Lvsr::patch_vi_flags2(&mut record, |flags| flags | (1 << 10)).unwrap();
        rsrc.section_mut(b"LVSR", 0)
            .unwrap()
            .set_data(record.clone());
        assert!(
            rsrc.verify_password_hashes_within(8).is_err(),
            "the edit must break the stored hashes"
        );

        rsrc.refresh_password_hashes(&salt).unwrap();
        let expected = bdpw(
            md5_of(&[b"secret"]),
            b"a.lvlib:b.lvclass",
            &record,
            &SALT,
            b"block diagram heap content",
        );
        assert_eq!(rsrc.section(b"BDPW", 0).unwrap().data(), expected);
        assert_eq!(rsrc.verify_password_hashes().unwrap().unwrap(), salt);
    }

    #[test]
    fn refreshing_after_a_heap_edit_changes_only_hash_2() {
        let mut rsrc = OwnedRsrc::parse(&vi(&SALT)).unwrap();
        let salt = rsrc.verify_password_hashes().unwrap().unwrap();
        let before = rsrc.section(b"BDPW", 0).unwrap().data().to_vec();

        let edited = b"edited heap content";
        rsrc.section_mut(b"BDHb", 0)
            .unwrap()
            .set_decoded(Coding::Zlib, &heap_payload(edited))
            .unwrap();
        rsrc.refresh_password_hashes(&salt).unwrap();
        let after = rsrc.section(b"BDPW", 0).unwrap().data();
        assert_eq!(
            after[..32],
            before[..32],
            "password and hash_1 are unchanged"
        );
        assert_ne!(after[32..], before[32..]);
        assert_eq!(after[32..], md5_of(&[&before[16..32], &md5_of(&[edited])]));
    }

    #[test]
    fn refreshing_an_unedited_file_leaves_it_byte_identical() {
        let bytes = vi(&SALT);
        let mut rsrc = OwnedRsrc::parse(&bytes).unwrap();
        let salt = rsrc.verify_password_hashes().unwrap().unwrap();
        rsrc.refresh_password_hashes(&salt).unwrap();
        assert_eq!(rsrc.write().unwrap(), bytes);
    }

    #[test]
    fn refuses_files_whose_hashes_do_not_verify() {
        // hash_1 wrong: a small limit keeps the failed search cheap.
        let mut rsrc = OwnedRsrc::parse(&vi(&SALT)).unwrap();
        let mut payload = rsrc.section(b"BDPW", 0).unwrap().data().to_vec();
        payload[20] ^= 1;
        rsrc.section_mut(b"BDPW", 0).unwrap().set_data(payload);
        assert!(matches!(
            rsrc.verify_password_hashes_within(8),
            Err(Error::Unsupported(_))
        ));

        // hash_2 wrong while hash_1 verifies.
        let mut rsrc = OwnedRsrc::parse(&vi(&SALT)).unwrap();
        let mut payload = rsrc.section(b"BDPW", 0).unwrap().data().to_vec();
        payload[40] ^= 1;
        rsrc.section_mut(b"BDPW", 0).unwrap().set_data(payload);
        assert!(matches!(
            rsrc.verify_password_hashes_within(8),
            Err(Error::Malformed(_))
        ));

        // A salt outside the searched range is not found, not guessed.
        let rsrc = OwnedRsrc::parse(&vi(&SALT)).unwrap();
        assert!(rsrc.verify_password_hashes_within(3).is_err());
        assert!(rsrc.verify_password_hashes_within(4).is_ok());
    }

    #[test]
    fn refuses_unknown_block_layouts_and_a_missing_block() {
        let mut rsrc = OwnedRsrc::parse(&vi(&SALT)).unwrap();
        rsrc.section_mut(b"BDPW", 0).unwrap().set_data(vec![0; 64]);
        assert!(matches!(
            rsrc.verify_password_hashes(),
            Err(Error::Unsupported(_))
        ));

        let bytes = RsrcBuilder::new(FileType::Vi)
            .add_section(*b"LVSR", 0, lvsr())
            .build()
            .unwrap();
        let mut rsrc = OwnedRsrc::parse(&bytes).unwrap();
        assert!(
            rsrc.refresh_password_hashes(&PasswordSalt(Vec::new()))
                .is_err()
        );
    }

    #[test]
    fn handles_pre_8_0_blocks_without_hash_2_and_files_without_a_heap() {
        let lvsr = lvsr();
        let password = md5_of(&[b""]);
        let hash_1 = md5_of(&[&password, b"", &lvsr, &SALT]);
        let bytes = RsrcBuilder::new(FileType::Vi)
            .add_section(*b"LVSR", 0, lvsr.clone())
            .add_section(*b"BDPW", 0, [password, hash_1].concat())
            .build()
            .unwrap();
        let rsrc = OwnedRsrc::parse(&bytes).unwrap();
        let salt = rsrc.verify_password_hashes().unwrap().unwrap();
        assert_eq!(salt.as_bytes(), SALT);

        // With hash_2 present and no heap, hash_2 is MD5 of nothing.
        let hash_2 = md5_of(&[]);
        let bytes = RsrcBuilder::new(FileType::Vi)
            .add_section(*b"LVSR", 0, lvsr)
            .add_section(*b"BDPW", 0, [password, hash_1, hash_2].concat())
            .build()
            .unwrap();
        let mut rsrc = OwnedRsrc::parse(&bytes).unwrap();
        let salt = rsrc.verify_password_hashes().unwrap().unwrap();
        rsrc.refresh_password_hashes(&salt).unwrap();
        assert_eq!(rsrc.write().unwrap(), bytes);
    }

    #[test]
    fn rejects_a_truncated_library_names_block() {
        let mut rsrc = OwnedRsrc::parse(&vi(&SALT)).unwrap();
        let names = rsrc.section(b"LIBN", 0).unwrap().data().to_vec();
        for len in 0..names.len() {
            rsrc.section_mut(b"LIBN", 0)
                .unwrap()
                .set_data(names[..len].to_vec());
            assert!(
                rsrc.verify_password_hashes_within(4).is_err(),
                "prefix {len}"
            );
        }
    }
}
