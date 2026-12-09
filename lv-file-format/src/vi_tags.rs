//! Boolean VI tags stored in the `VITS` block (virtual instrument tag strings).
//!
//! `VITS` is a `u32` count, then per tag a `u32`-length string name and a
//! variant. From LabVIEW 15.0 each variant is preceded by its own `u32` length;
//! earlier files have none. The layout is taken from the file's first tag, or
//! from its version when it has none. lvpm measured this on 88 of 88 tagged
//! 15.0 VIs and 1763 of 1763 13.0/14.0 VIs (see `THIRD_PARTY_NOTICES.md`).
//!
//! A tag is found by its name bytes, so a name that also occurs inside another
//! tag's contents is reported as a conflict rather than guessed at.

use crate::{Error, OwnedRsrc, Result};

/// The VI tag that "separate compiled code from source file" is stored in.
pub const SOURCE_ONLY_TAG: &[u8] = b"NI.LV.All.SourceOnly";

/// A Boolean variant after its version word, as LabVIEW writes it for `true`.
/// The value is the byte at index [`VALUE_INDEX`]; a saved `false` tag differs
/// only there, as the fixture `separate-compiled-code/embedded.vi` shows.
const BOOLEAN_VARIANT: [u8; 17] = [0, 0, 0, 1, 0, 4, 0, 0x21, 0, 1, 0, 0, 1, 0, 0, 0, 0];
const VALUE_INDEX: usize = 12;

fn be32_at(bytes: &[u8], offset: usize) -> Result<u32> {
    let word = bytes
        .get(offset..offset + 4)
        .ok_or_else(|| Error::malformed("truncated VITS block"))?;
    Ok(u32::from_be_bytes(word.try_into().expect("four bytes")))
}

fn find_from(bytes: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    bytes
        .get(from..)?
        .windows(needle.len())
        .position(|window| window == needle)
        .map(|offset| offset + from)
}

/// The variant bytes for `value`: a length word when sized, the version word,
/// then the Boolean record. Also returns the offset of the value byte.
fn variant(version_word: u32, sized: bool, value: bool) -> (Vec<u8>, usize) {
    let mut bytes = Vec::new();
    if sized {
        bytes.extend_from_slice(&(4 + BOOLEAN_VARIANT.len() as u32).to_be_bytes());
    }
    bytes.extend_from_slice(&version_word.to_be_bytes());
    let value_at = bytes.len() + VALUE_INDEX;
    let mut record = BOOLEAN_VARIANT;
    record[VALUE_INDEX] = u8::from(value);
    bytes.extend_from_slice(&record);
    (bytes, value_at)
}

/// Returns the `VITS` payload with `name` set to Boolean `value`, or `None` when
/// the payload already holds exactly that tag.
///
/// A tag holding the other value has only its value byte changed, so no size
/// moves. A missing tag is inserted before the existing tags, which keep their
/// order and bytes. `version_word` is the file's raw `LVSR` version word, which
/// every variant repeats; `sized_by_version` decides the layout for a block with
/// no tags.
///
/// # Errors
///
/// `Malformed` for a truncated block. `Unsupported` when the name occurs with a
/// layout this function does not recognize, so nothing is guessed at.
pub(crate) fn set_tag(
    vits: &[u8],
    name: &[u8],
    value: bool,
    version_word: u32,
    sized_by_version: bool,
) -> Result<Option<Vec<u8>>> {
    let count = be32_at(vits, 0)?;
    let sized = if count > 0 {
        let name_length = usize::try_from(be32_at(vits, 4)?)
            .map_err(|_| Error::limit("VITS name length exceeds platform limit"))?;
        let variant_start = 8usize
            .checked_add(name_length)
            .ok_or_else(|| Error::malformed("VITS name length overflow"))?;
        be32_at(vits, variant_start)? != version_word
    } else {
        sized_by_version
    };

    let mut entry_name = u32::try_from(name.len())
        .map_err(|_| Error::limit("VITS name exceeds u32 length"))?
        .to_be_bytes()
        .to_vec();
    entry_name.extend_from_slice(name);
    let (wanted, _) = variant(version_word, sized, value);
    let (other, other_value_at) = variant(version_word, sized, !value);

    let mut position = 0;
    let mut found = false;
    while let Some(offset) = find_from(vits, &entry_name, position) {
        let variant_at = offset + entry_name.len();
        let rest = &vits[variant_at..];
        if rest.starts_with(&wanted) {
            return Ok(None);
        }
        if rest.starts_with(&other) {
            let mut updated = vits.to_vec();
            updated[variant_at + other_value_at] = u8::from(value);
            return Ok(Some(updated));
        }
        found = true;
        position = offset + 1;
    }
    if found {
        return Err(Error::unsupported(format!(
            "VITS holds {} with a layout this crate does not recognize",
            String::from_utf8_lossy(name)
        )));
    }

    let count = count
        .checked_add(1)
        .ok_or_else(|| Error::limit("VITS tag count exceeds u32"))?;
    let mut out = count.to_be_bytes().to_vec();
    out.extend_from_slice(&entry_name);
    out.extend_from_slice(&wanted);
    out.extend_from_slice(&vits[4..]);
    Ok(Some(out))
}

impl OwnedRsrc {
    /// Sets the VI tag `name` to Boolean `value`, creating the `VITS` block when
    /// absent. Returns whether the file changed.
    ///
    /// A tag that already holds `value` leaves the file untouched. A tag holding
    /// the other value has its value byte changed in place. A missing tag is
    /// inserted first in `VITS`.
    ///
    /// # Errors
    ///
    /// `Malformed` or `Unsupported` for an `LVSR` or `VITS` layout this crate
    /// does not recognize.
    pub fn set_vi_tag(&mut self, name: &[u8], value: bool) -> Result<bool> {
        if self.section(b"VITS", 0).is_none() {
            self.add_block(*b"VITS", vec![0; 4])?;
        }
        let lvsr = self.lvsr()?;
        let version = lvsr.version()?;
        let sized_by_version = (version.major, version.minor) >= (15, 0);
        let current = self
            .section(b"VITS", 0)
            .expect("present or just added")
            .data()
            .to_vec();
        let Some(updated) = set_tag(&current, name, value, lvsr.version_word(), sized_by_version)?
        else {
            return Ok(false);
        };
        self.section_mut(b"VITS", 0)
            .expect("present or just added")
            .set_data(updated);
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FileType, RsrcBuilder};

    /// LabVIEW 24.0 save record word, and a 14.0 word for the unsized layout.
    const V24: u32 = 0x2400_8000;
    const V14: u32 = 0x1400_8000;

    /// Bytes of one sized `NI.LV.All.SourceOnly` tag, spelled out in full.
    fn sized_tag(version: u32, value: u8) -> Vec<u8> {
        let mut entry = vec![0, 0, 0, 20];
        entry.extend_from_slice(b"NI.LV.All.SourceOnly");
        entry.extend_from_slice(&[0, 0, 0, 21]);
        entry.extend_from_slice(&version.to_be_bytes());
        entry.extend_from_slice(&[0, 0, 0, 1, 0, 4, 0, 0x21, 0, 1, 0, 0, value, 0, 0, 0, 0]);
        entry
    }

    /// A sized tag `Abc` whose variant is nine bytes (version word included).
    fn other_tag(version: u32) -> Vec<u8> {
        let mut entry = vec![0, 0, 0, 3];
        entry.extend_from_slice(b"Abc");
        entry.extend_from_slice(&[0, 0, 0, 9]);
        entry.extend_from_slice(&version.to_be_bytes());
        entry.extend_from_slice(&[0, 0, 0, 0, 0]);
        entry
    }

    fn payload(count: u32, tags: &[u8]) -> Vec<u8> {
        let mut bytes = count.to_be_bytes().to_vec();
        bytes.extend_from_slice(tags);
        bytes
    }

    #[test]
    fn inserts_a_sized_true_tag_into_an_empty_block_for_15_0_and_later() {
        let inserted = set_tag(&[0; 4], SOURCE_ONLY_TAG, true, V24, true)
            .unwrap()
            .unwrap();
        assert_eq!(inserted, payload(1, &sized_tag(V24, 1)));
    }

    #[test]
    fn inserts_an_unsized_tag_for_versions_before_15_0() {
        let mut expected = vec![0, 0, 0, 20];
        expected.extend_from_slice(b"NI.LV.All.SourceOnly");
        expected.extend_from_slice(&V14.to_be_bytes());
        expected.extend_from_slice(&[0, 0, 0, 1, 0, 4, 0, 0x21, 0, 1, 0, 0, 1, 0, 0, 0, 0]);
        let inserted = set_tag(&[0; 4], SOURCE_ONLY_TAG, true, V14, false)
            .unwrap()
            .unwrap();
        assert_eq!(inserted, payload(1, &expected));
    }

    #[test]
    fn inserts_first_and_keeps_existing_tags_byte_for_byte() {
        let existing = payload(1, &other_tag(V24));
        let inserted = set_tag(&existing, SOURCE_ONLY_TAG, true, V24, true)
            .unwrap()
            .unwrap();
        let mut expected = sized_tag(V24, 1);
        expected.extend_from_slice(&other_tag(V24));
        assert_eq!(inserted, payload(2, &expected));
    }

    #[test]
    fn takes_the_layout_from_the_first_tag_over_the_version() {
        // A 14.0 version word with a sized first tag: the new tag must be sized.
        let mut sized_other = vec![0, 0, 0, 3];
        sized_other.extend_from_slice(b"Abc");
        sized_other.extend_from_slice(&[0, 0, 0, 9]);
        sized_other.extend_from_slice(&V14.to_be_bytes());
        sized_other.extend_from_slice(&[0, 0, 0, 0, 0]);
        let inserted = set_tag(&payload(1, &sized_other), SOURCE_ONLY_TAG, true, V14, false)
            .unwrap()
            .unwrap();
        assert_eq!(&inserted[4..4 + sized_tag(V14, 1).len()], sized_tag(V14, 1));
    }

    #[test]
    fn a_tag_already_holding_the_value_is_left_alone() {
        let set = payload(1, &sized_tag(V24, 1));
        assert!(
            set_tag(&set, SOURCE_ONLY_TAG, true, V24, true)
                .unwrap()
                .is_none()
        );
        let cleared = payload(1, &sized_tag(V24, 0));
        assert!(
            set_tag(&cleared, SOURCE_ONLY_TAG, false, V24, true)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn a_tag_holding_the_other_value_changes_only_its_value_byte() {
        let cleared = payload(1, &sized_tag(V24, 0));
        let set = set_tag(&cleared, SOURCE_ONLY_TAG, true, V24, true)
            .unwrap()
            .unwrap();
        assert_eq!(set, payload(1, &sized_tag(V24, 1)));
        let back = set_tag(&set, SOURCE_ONLY_TAG, false, V24, true)
            .unwrap()
            .unwrap();
        assert_eq!(back, cleared, "clearing again restores the bytes");
    }

    #[test]
    fn a_name_with_an_unrecognized_layout_is_refused() {
        // The name is present, but its variant has a different length word.
        let mut odd = sized_tag(V24, 1);
        odd[24..28].copy_from_slice(&[0, 0, 0, 22]);
        assert!(matches!(
            set_tag(&payload(1, &odd), SOURCE_ONLY_TAG, true, V24, true),
            Err(Error::Unsupported(_))
        ));
    }

    #[test]
    fn rejects_every_truncated_block_without_panicking() {
        let full = payload(1, &sized_tag(V24, 1));
        for len in 0..full.len() {
            let _ = set_tag(&full[..len], SOURCE_ONLY_TAG, true, V24, true);
        }
        assert!(set_tag(&full[..3], SOURCE_ONLY_TAG, true, V24, true).is_err());
    }

    fn vi(version: u32, vits: Option<Vec<u8>>) -> Vec<u8> {
        let mut lvsr = vec![0u8; 68];
        lvsr[0..4].copy_from_slice(&version.to_be_bytes());
        let mut builder = RsrcBuilder::new(FileType::Vi).add_section(*b"LVSR", 0, lvsr);
        if let Some(vits) = vits {
            builder = builder.add_section(*b"VITS", 0, vits);
        }
        builder.build().unwrap()
    }

    #[test]
    fn creates_the_block_when_absent_and_is_idempotent() {
        let mut rsrc = OwnedRsrc::parse(&vi(V24, None)).unwrap();
        assert!(rsrc.set_vi_tag(SOURCE_ONLY_TAG, true).unwrap());
        assert!(!rsrc.set_vi_tag(SOURCE_ONLY_TAG, true).unwrap());
        let written = rsrc.write().unwrap();
        let reparsed = crate::Rsrc::parse_with_options(
            &written,
            crate::ParseOptions {
                strict: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            reparsed
                .single_section(b"VITS")
                .unwrap()
                .unwrap()
                .raw_data(),
            payload(1, &sized_tag(V24, 1))
        );
    }

    #[test]
    fn an_unedited_tagged_vi_writes_back_byte_identical() {
        let bytes = vi(V24, Some(payload(1, &sized_tag(V24, 1))));
        let mut rsrc = OwnedRsrc::parse(&bytes).unwrap();
        assert!(!rsrc.set_vi_tag(SOURCE_ONLY_TAG, true).unwrap());
        assert_eq!(rsrc.write().unwrap(), bytes);
    }
}
