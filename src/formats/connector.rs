//! Bounded decoding of a VI's connector pane pattern.
//!
//! The pattern selects one of LabVIEW's 36 fixed terminal layouts for the
//! connector pane editor. It is read from the `pattern` field of the
//! "Function" Type Descriptor that the VI's `CONP` block points at, inside
//! the `VCTP` consolidated type pool. Offsets and structures were researched
//! using pylabview; the `CONP`-to-`VCTP`-to-pattern chain and the mapping
//! from raw pattern codes to named layouts came from labview-mcp's harvested
//! connector-pane tables. See THIRD_PARTY_NOTICES.md.

use super::vctp::{self, read_td_header, read_variable};
use super::{invalid, rsrc};
use lv_file_format::SectionRef;
use std::io;

/// `TD_FULL_TYPE.Function`: the Type Descriptor kind describing a connector pane.
const FUNCTION_TYPE: u8 = 0xF0;
const POLY_VI_TYPE: u8 = 0xF2;
const CLUSTER_TYPE: u8 = 0x50;
/// Number of fixed connector pane patterns LabVIEW currently offers.
const PATTERN_COUNT: u16 = 36;

/// Reads the VI's connector pane pattern index (0-35), or `None` for a
/// polymorphic or global VI, which has no connector pane.
///
/// Malformed or out-of-range structures, and pattern codes outside the 36 known
/// layouts, are errors; this never guesses a layout.
pub(super) fn read_pattern(
    conp: SectionRef<'_>,
    type_pool: SectionRef<'_>,
) -> io::Result<Option<u8>> {
    let conp_type_id = read_conp(conp.raw_data())?;
    let decoded = vctp::read_vctp(type_pool)?;
    let (flat_offsets, top_level) = vctp::parse_vctp_lists(&decoded)?;
    let flat_type_id = *conp_type_id
        .checked_sub(1)
        .and_then(|index| top_level.get(index))
        .ok_or_else(|| invalid("connector pane TypeDesc index is out of range"))?;
    let offset = *flat_offsets
        .get(flat_type_id)
        .ok_or_else(|| invalid("connector pane FlatTypeID is out of range"))?;
    let mut cursor = offset;
    let (obj_type, _, _) = read_td_header(&decoded, &mut cursor)?;
    if matches!(obj_type, POLY_VI_TYPE | CLUSTER_TYPE) {
        return Ok(None);
    }
    let pattern = read_function_pattern(&decoded, offset)?;
    let pattern_index = pattern >> 3;
    if pattern_index >= PATTERN_COUNT {
        return Err(invalid(
            "connector pane pattern code does not match any known pattern",
        ));
    }
    Ok(Some(pattern_index as u8))
}

/// Reads the single big-endian type index stored in an uncompressed `CONP` block.
fn read_conp(payload: &[u8]) -> io::Result<usize> {
    if payload.len() != 2 {
        return Err(invalid("unsupported CONP payload size"));
    }
    Ok(u16::from_be_bytes([payload[0], payload[1]]) as usize)
}

/// Reads the Function Type Descriptor at `offset` and returns its raw,
/// undivided 16-bit `pattern` field.
fn read_function_pattern(decoded: &[u8], offset: usize) -> io::Result<u16> {
    let mut cursor = offset;
    let (obj_type, _obj_flags, _obj_len) = read_td_header(decoded, &mut cursor)?;
    if obj_type != FUNCTION_TYPE {
        return Err(invalid("connector pane TypeDesc is not a Function type"));
    }
    let client_count = read_variable(decoded, &mut cursor)?;
    for _ in 0..client_count {
        read_variable(decoded, &mut cursor)?;
    }
    let rest = rsrc::slice(decoded, cursor, 4)?;
    Ok(u16::from_be_bytes([rest[2], rest[3]]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use lv_file_format::{FileType, Rsrc, RsrcBuilder, encode_zlib};

    /// Builds one flat Type Descriptor entry: `[len:u16][flags:u8][type:u8][body]`.
    fn td_entry(obj_type: u8, body: &[u8]) -> Vec<u8> {
        let obj_len = 4 + body.len();
        let mut entry = (obj_len as u16).to_be_bytes().to_vec();
        entry.push(0); // flags
        entry.push(obj_type);
        entry.extend_from_slice(body);
        entry
    }

    /// Builds a Function TypeDesc body: client count, client indices (each
    /// 2 bytes here), `fflags`, `pattern`, and trailing padding we never read.
    fn function_body(clients: &[u16], pattern: u16) -> Vec<u8> {
        let mut body = (clients.len() as u16).to_be_bytes().to_vec();
        for client in clients {
            body.extend_from_slice(&client.to_be_bytes());
        }
        body.extend_from_slice(&0u16.to_be_bytes()); // fflags
        body.extend_from_slice(&pattern.to_be_bytes());
        body.extend_from_slice(&[0xaa, 0xbb]);
        body
    }

    /// Assembles a VCTP decoded payload: flat TD list, then the top-level list.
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

    /// Builds an RSRC container with `CONP` and `VCTP` sections and reads the pattern.
    fn read_fixture(conp_type_id: u16, vctp_payload: &[u8]) -> io::Result<Option<u8>> {
        let bytes = RsrcBuilder::new(FileType::Vi)
            .add_section(*b"CONP", 0, conp_type_id.to_be_bytes().to_vec())
            .add_section(*b"VCTP", 0, encode_zlib(vctp_payload).unwrap())
            .build()
            .unwrap();
        let rsrc = Rsrc::parse(&bytes).unwrap();
        read_pattern(
            rsrc.single_section(b"CONP").unwrap().unwrap(),
            rsrc.single_section(b"VCTP").unwrap().unwrap(),
        )
    }

    #[test]
    fn decodes_a_known_pattern_from_the_real_encoding_relation() {
        // conId 4815 (pattern index 15) carries raw pattern code 0x78 in the
        // harvested table; conId 4833 (index 33) carries 0x108.
        for (pattern_code, expected_index) in [(0x78u16, 15u8), (0x108, 33)] {
            let entries = vec![td_entry(FUNCTION_TYPE, &function_body(&[], pattern_code))];
            let payload = vctp_payload(&entries, &[0]);
            let pattern = read_fixture(1, &payload).unwrap();
            assert_eq!(pattern, Some(expected_index), "{pattern_code:#x}");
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
        let pattern = read_fixture(1, &payload).unwrap();
        assert_eq!(pattern, Some((0x60u16 >> 3) as u8));
    }

    #[test]
    fn skips_known_pane_less_type_descriptors() {
        for obj_type in [POLY_VI_TYPE, CLUSTER_TYPE] {
            let payload = vctp_payload(&[td_entry(obj_type, &[])], &[0]);
            assert_eq!(read_fixture(1, &payload).unwrap(), None);
        }
    }

    #[test]
    fn rejects_out_of_range_or_zero_conp_type_id() {
        let entries = vec![td_entry(FUNCTION_TYPE, &function_body(&[], 0x08))];
        let payload = vctp_payload(&entries, &[0]);
        for conp_type_id in [0u16, 2] {
            assert!(read_fixture(conp_type_id, &payload).is_err());
        }
    }

    #[test]
    fn rejects_a_typedesc_that_is_not_a_function_type() {
        let entries = vec![td_entry(0x01, &[0, 0, 0, 0])];
        let payload = vctp_payload(&entries, &[0]);
        assert!(read_fixture(1, &payload).is_err());
    }

    #[test]
    fn rejects_a_pattern_code_outside_the_36_known_patterns() {
        let entries = vec![td_entry(FUNCTION_TYPE, &function_body(&[], 36 * 8))];
        let payload = vctp_payload(&entries, &[0]);
        assert!(read_fixture(1, &payload).is_err());
    }

    #[test]
    fn rejects_inconsistent_or_truncated_compressed_data() {
        let entries = vec![td_entry(FUNCTION_TYPE, &function_body(&[], 0x08))];
        let payload = vctp_payload(&entries, &[0]);
        let mut coded = encode_zlib(&payload).unwrap();
        let last = coded.len() - 1;
        coded[last] ^= 0xff;
        let bytes = RsrcBuilder::new(FileType::Vi)
            .add_section(*b"CONP", 0, 1u16.to_be_bytes().to_vec())
            .add_section(*b"VCTP", 0, coded)
            .build()
            .unwrap();
        let rsrc = Rsrc::parse(&bytes).unwrap();
        assert!(
            read_pattern(
                rsrc.single_section(b"CONP").unwrap().unwrap(),
                rsrc.single_section(b"VCTP").unwrap().unwrap(),
            )
            .is_err()
        );
    }
}
