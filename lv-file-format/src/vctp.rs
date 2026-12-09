//! Bounded decoding of the `VCTP` consolidated type pool and connector pane patterns.
//!
//! Offsets and structures were researched using pylabview; the `CONP`-to-`VCTP`-to-pattern
//! chain came from labview-mcp's harvested connector-pane tables. See `THIRD_PARTY_NOTICES.md`.

use crate::{Error, Result};

/// Upper bound on flat or top-level entries in a `VCTP` pool.
pub const MAX_VCTP_ENTRIES: usize = 1_000_000;

const FUNCTION_TYPE: u8 = 0xF0;
const POLY_VI_TYPE: u8 = 0xF2;
const CLUSTER_TYPE: u8 = 0x50;
const PATTERN_COUNT: u16 = 36;

/// A decoded `VCTP` consolidated type pool with pre-indexed descriptor offsets.
#[derive(Clone, Debug)]
pub struct Vctp {
    raw: Vec<u8>,
    flat_offsets: Vec<usize>,
    top_level: Vec<usize>,
}

impl Vctp {
    /// Parses a decompressed `VCTP` payload into flat Type Descriptor offsets
    /// and the top-level index table.
    pub fn parse(decoded: Vec<u8>) -> Result<Self> {
        let mut cursor = 0usize;
        let count = number(&decoded, cursor)?;
        cursor += 4;
        if count > MAX_VCTP_ENTRIES {
            return Err(Error::limit("VCTP TypeDesc count exceeds the size limit"));
        }
        let mut flat_offsets = Vec::with_capacity(count.min(4096));
        for _ in 0..count {
            let entry_start = cursor;
            flat_offsets.push(entry_start);
            let (_type, _flags, obj_len) = read_td_header(&decoded, &mut cursor)?;
            cursor = entry_start
                .checked_add(obj_len)
                .ok_or_else(|| Error::malformed("VCTP TypeDesc entry length overflow"))?;
            if cursor > decoded.len() {
                return Err(Error::malformed("VCTP TypeDesc entry exceeds the section"));
            }
        }
        let top_count = read_variable(&decoded, &mut cursor)?;
        if top_count > MAX_VCTP_ENTRIES {
            return Err(Error::limit(
                "VCTP top-level type count exceeds the size limit",
            ));
        }
        let mut top_level = Vec::with_capacity(top_count.min(4096));
        for _ in 0..top_count {
            top_level.push(read_variable(&decoded, &mut cursor)?);
        }
        Ok(Self {
            raw: decoded,
            flat_offsets,
            top_level,
        })
    }

    /// Returns the decompressed `VCTP` bytes.
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }

    /// Returns the byte offset of each flat Type Descriptor in `raw()`.
    pub fn flat_offsets(&self) -> &[usize] {
        &self.flat_offsets
    }

    /// Returns the top-level Type Descriptor indices into `flat_offsets()`.
    pub fn top_level(&self) -> &[usize] {
        &self.top_level
    }

    /// Resolves a 1-based `CONP` type index to its connector pane pattern (0..36),
    /// or `None` for polymorphic or global VIs that have no connector pane.
    pub fn connector_pane_pattern(&self, conp_type_id: usize) -> Result<Option<u8>> {
        let flat_type_id = *conp_type_id
            .checked_sub(1)
            .and_then(|index| self.top_level.get(index))
            .ok_or_else(|| Error::malformed("connector pane TypeDesc index is out of range"))?;
        let offset = *self
            .flat_offsets
            .get(flat_type_id)
            .ok_or_else(|| Error::malformed("connector pane FlatTypeID is out of range"))?;
        let mut cursor = offset;
        let (obj_type, _, _) = read_td_header(&self.raw, &mut cursor)?;
        if matches!(obj_type, POLY_VI_TYPE | CLUSTER_TYPE) {
            return Ok(None);
        }
        if obj_type != FUNCTION_TYPE {
            return Err(Error::malformed(
                "connector pane TypeDesc is not a Function type",
            ));
        }
        let client_count = read_variable(&self.raw, &mut cursor)?;
        for _ in 0..client_count {
            read_variable(&self.raw, &mut cursor)?;
        }
        let rest = slice(&self.raw, cursor, 4)?;
        let pattern = u16::from_be_bytes([rest[2], rest[3]]);
        let pattern_index = pattern >> 3;
        if pattern_index >= PATTERN_COUNT {
            return Err(Error::unsupported(
                "connector pane pattern code does not match any known pattern",
            ));
        }
        Ok(Some(pattern_index as u8))
    }
}

/// Reads a Type Descriptor's `(type_code, flags, whole_entry_length)` header.
///
/// `cursor` must point to the descriptor's encoded length and advances past
/// that length and the two-byte type/flags word.
pub fn read_td_header(decoded: &[u8], cursor: &mut usize) -> Result<(u8, u8, usize)> {
    let obj_len = read_variable(decoded, cursor)?;
    let rest = slice(decoded, *cursor, 2)?;
    let obj_flags = rest[0];
    let obj_type = rest[1];
    *cursor += 2;
    if obj_len < 4 {
        return Err(Error::malformed(
            "TypeDesc entry is smaller than its own header",
        ));
    }
    Ok((obj_type, obj_flags, obj_len))
}

/// Reads LabVIEW's 16-or-32-bit variable-size field.
///
/// Values with the first word's high bit set consume a second word; truncated
/// input returns `Error::Malformed` without substituting a value.
pub fn read_variable(decoded: &[u8], cursor: &mut usize) -> Result<usize> {
    let high = slice(decoded, *cursor, 2)?;
    let mut value = u16::from_be_bytes([high[0], high[1]]) as usize;
    *cursor += 2;
    if value & 0x8000 != 0 {
        let low = slice(decoded, *cursor, 2)?;
        *cursor += 2;
        value = ((value & 0x7fff) << 16) | u16::from_be_bytes([low[0], low[1]]) as usize;
    }
    Ok(value)
}

fn slice(bytes: &[u8], offset: usize, length: usize) -> Result<&[u8]> {
    let end = offset
        .checked_add(length)
        .ok_or_else(|| Error::malformed("VCTP range overflow"))?;
    bytes
        .get(offset..end)
        .ok_or_else(|| Error::malformed("VCTP range is outside its containing region"))
}

fn number(bytes: &[u8], offset: usize) -> Result<usize> {
    let word = slice(bytes, offset, 4)?;
    usize::try_from(u32::from_be_bytes([word[0], word[1], word[2], word[3]]))
        .map_err(|_| Error::limit("VCTP offset is too large for this platform"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FileType, Rsrc, RsrcBuilder, encode_zlib};

    fn td_entry(obj_type: u8, body: &[u8]) -> Vec<u8> {
        let total = 4 + body.len();
        let mut entry = (total as u16).to_be_bytes().to_vec();
        entry.push(0);
        entry.push(obj_type);
        entry.extend_from_slice(body);
        entry
    }

    fn function_body(clients: &[u16], pattern: u16) -> Vec<u8> {
        let mut body = (clients.len() as u16).to_be_bytes().to_vec();
        for client in clients {
            body.extend_from_slice(&client.to_be_bytes());
        }
        body.extend_from_slice(&0u16.to_be_bytes());
        body.extend_from_slice(&pattern.to_be_bytes());
        body.extend_from_slice(&[0xaa, 0xbb]);
        body
    }

    fn vctp_payload(entries: &[Vec<u8>], top_level: &[u16]) -> Vec<u8> {
        let mut payload = (entries.len() as u32).to_be_bytes().to_vec();
        for entry in entries {
            payload.extend_from_slice(entry);
        }
        payload.extend_from_slice(&(top_level.len() as u16).to_be_bytes());
        for value in top_level {
            payload.extend_from_slice(&value.to_be_bytes());
        }
        payload
    }

    fn read_fixture(conp_type_id: u16, payload: &[u8]) -> Result<Option<u8>> {
        let bytes = RsrcBuilder::new(FileType::Vi)
            .add_section(*b"CONP", 0, conp_type_id.to_be_bytes().to_vec())
            .add_section(*b"VCTP", 0, encode_zlib(payload).unwrap())
            .build()
            .unwrap();
        Rsrc::parse(&bytes).unwrap().connector_pane_pattern()
    }

    #[test]
    fn decodes_a_known_pattern_from_the_real_encoding_relation() {
        for (pattern_code, expected_index) in [(0x78u16, 15u8), (0x108, 33)] {
            let entries = vec![td_entry(FUNCTION_TYPE, &function_body(&[], pattern_code))];
            let payload = vctp_payload(&entries, &[0]);
            assert_eq!(read_fixture(1, &payload).unwrap(), Some(expected_index));
        }
    }

    #[test]
    fn skips_preceding_flat_entries_to_reach_the_right_one() {
        let entries = vec![
            td_entry(0x01, &[0xde, 0xad, 0xbe, 0xef]),
            td_entry(0x05, &[]),
            td_entry(FUNCTION_TYPE, &function_body(&[7, 9], 0x60)),
        ];
        let payload = vctp_payload(&entries, &[2]);
        assert_eq!(
            read_fixture(1, &payload).unwrap(),
            Some((0x60u16 >> 3) as u8)
        );
    }

    #[test]
    fn skips_known_pane_less_type_descriptors() {
        for obj_type in [POLY_VI_TYPE, CLUSTER_TYPE] {
            let payload = vctp_payload(&[td_entry(obj_type, &[])], &[0]);
            assert_eq!(read_fixture(1, &payload).unwrap(), None);
        }
    }

    #[test]
    fn rejects_invalid_conp_ids_types_patterns_and_compression() {
        let entries = vec![td_entry(FUNCTION_TYPE, &function_body(&[], 0x08))];
        let payload = vctp_payload(&entries, &[0]);
        for conp_type_id in [0u16, 2] {
            assert!(read_fixture(conp_type_id, &payload).is_err());
        }

        let non_function = vctp_payload(&[td_entry(0x01, &[0, 0, 0, 0])], &[0]);
        assert!(read_fixture(1, &non_function).is_err());

        let bad_pattern = vctp_payload(
            &[td_entry(FUNCTION_TYPE, &function_body(&[], 36 * 8))],
            &[0],
        );
        assert!(read_fixture(1, &bad_pattern).is_err());

        let mut coded = encode_zlib(&payload).unwrap();
        let last = coded.len() - 1;
        coded[last] ^= 0xff;
        let bytes = RsrcBuilder::new(FileType::Vi)
            .add_section(*b"CONP", 0, 1u16.to_be_bytes().to_vec())
            .add_section(*b"VCTP", 0, coded)
            .build()
            .unwrap();
        assert!(
            Rsrc::parse(&bytes)
                .unwrap()
                .connector_pane_pattern()
                .is_err()
        );
    }

    #[test]
    fn rejects_every_truncated_type_pool_prefix_without_panicking() {
        let entries = vec![
            td_entry(0x01, &[0xde, 0xad, 0xbe, 0xef]),
            td_entry(FUNCTION_TYPE, &function_body(&[7, 9], 0x60)),
        ];
        let payload = vctp_payload(&entries, &[1]);
        assert!(Vctp::parse(payload.clone()).is_ok());
        for len in 0..payload.len() {
            assert!(
                Vctp::parse(payload[..len].to_vec()).is_err(),
                "prefix length {len}"
            );
        }
    }
}
