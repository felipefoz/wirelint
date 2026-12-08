//! Decoding of flattened LabVIEW path values from source heaps.
//!
//! Components remain bytes: older path encodings are not necessarily UTF-8.
//! Malformed records are analysis errors, not guessed path values.

#[cfg(test)]
use std::io;

/// One scalar path value and the source object that owns it.
#[derive(Clone, Debug)]
pub struct PathValue {
    pub object: Option<super::ObjectId>,
    pub label: Option<Vec<u8>>,
    pub constant: bool,
    pub kind: PathKind,
    pub components: Vec<Vec<u8>>,
}

/// LabVIEW's stored path categories, independent of the scanning host.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PathKind {
    Absolute,
    Relative,
    NotAPath,
    Unc,
}

/// Parses a single complete flattened PTH0, PTH1, or PTH2 value.
#[cfg(test)]
fn decode(data: &[u8], label: Option<Vec<u8>>, constant: bool) -> io::Result<PathValue> {
    let path = lv_file_format::Pth::parse(data).map_err(io::Error::from)?;
    let kind = match path.kind {
        lv_file_format::PathKind::Absolute => PathKind::Absolute,
        lv_file_format::PathKind::Relative => PathKind::Relative,
        lv_file_format::PathKind::NotAPath => PathKind::NotAPath,
        lv_file_format::PathKind::Unc => PathKind::Unc,
    };
    Ok(PathValue {
        object: None,
        label,
        constant,
        kind,
        components: path.components,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_path_kinds_and_rejects_malformed_records() {
        let empty = b"PTH0\0\0\0\x04\0\0\0\0";
        assert_eq!(decode(empty, None, true).unwrap().kind, PathKind::Absolute);
        let not_a_path = b"PTH0\0\0\0\x04\0\x02\0\0";
        assert_eq!(
            decode(not_a_path, None, true).unwrap().kind,
            PathKind::NotAPath
        );
        let relative = b"PTH0\0\0\0\x08\0\x01\0\x01\x03abc";
        assert_eq!(
            decode(relative, None, true).unwrap().components,
            [b"abc".to_vec()]
        );
        let utf8 = b"PTH2\0\0\0\x09rel \0\x03abc";
        assert_eq!(decode(utf8, None, true).unwrap().kind, PathKind::Relative);
        for bad in [
            b"PTH0\0\0\0\x04\0\x01\0\x01".as_slice(),
            b"PTH0\0\0\0\x08\0\x01\0\x01\x05abc",
            b"PTH0\0\0\0\x04\0\x09\0\0",
            b"PTH9\0\0\0\x04\0\0\0\0",
        ] {
            assert!(decode(bad, None, true).is_err());
        }
    }
}
