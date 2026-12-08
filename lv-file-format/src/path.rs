//! Parsing and writing for flattened LabVIEW path records.

use crate::{Error, Reader, Result, Writer};

const MAX_COMPONENTS: usize = 128;

/// The stored encoding used by a LabVIEW path record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PathEncoding {
    Pth0,
    Pth1,
    Pth2,
}

/// The path category encoded independently of the host operating system.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PathKind {
    Absolute,
    Relative,
    NotAPath,
    Unc,
}

/// A parsed flattened LabVIEW path. Component bytes are retained without assuming UTF-8.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Pth {
    pub encoding: PathEncoding,
    pub kind: PathKind,
    pub components: Vec<Vec<u8>>,
    /// Indicates the special zero-length PTH0 record used for an empty absolute path.
    pub zero_length: bool,
}

impl Pth {
    /// Parses one complete PTH0, PTH1, or PTH2 record, rejecting trailing bytes.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let (path, consumed) = Self::parse_prefix(bytes)?;
        if consumed != bytes.len() {
            return Err(Error::malformed("invalid flattened path length"));
        }
        Ok(path)
    }

    /// Parses one path at the start of a byte slice and returns its encoded length.
    pub fn parse_prefix(bytes: &[u8]) -> Result<(Self, usize)> {
        let mut record = Reader::new(bytes);
        let ident = record.take(4)?;
        let encoding = match ident {
            b"PTH0" => PathEncoding::Pth0,
            b"PTH1" => PathEncoding::Pth1,
            b"PTH2" => PathEncoding::Pth2,
            _ => return Err(Error::unsupported("unknown flattened path format")),
        };
        let length = usize::try_from(record.u32()?)
            .map_err(|_| Error::limit("flattened path length exceeds platform limit"))?;
        let zero_length = encoding == PathEncoding::Pth0 && length == 0;
        let body_length = if zero_length { 4 } else { length };
        if body_length < 4 {
            return Err(Error::malformed("invalid flattened path length"));
        }
        let mut body = Reader::new(record.take(body_length)?);
        let (kind, component_count) = match encoding {
            PathEncoding::Pth0 => {
                let kind = decode_pth0_kind(body.u16()?)?;
                let count = usize::from(body.u16()?);
                if count > MAX_COMPONENTS {
                    return Err(Error::limit("too many path components"));
                }
                (kind, Some(count))
            }
            PathEncoding::Pth1 | PathEncoding::Pth2 => {
                let kind = decode_path_kind(body.take(4)?)?;
                (kind, None)
            }
        };

        let mut components = Vec::with_capacity(component_count.unwrap_or(0));
        while body.remaining() > 0 {
            if components.len() == MAX_COMPONENTS {
                return Err(Error::limit("too many path components"));
            }
            components.push(
                if encoding == PathEncoding::Pth0 {
                    body.pascal_u8()?
                } else {
                    body.pascal_u16()?
                }
                .to_vec(),
            );
        }

        if component_count.is_some_and(|count| count != components.len())
            || (kind == PathKind::NotAPath && !components.is_empty())
            || (zero_length && (kind != PathKind::Absolute || !components.is_empty()))
        {
            return Err(Error::malformed("inconsistent flattened path components"));
        }
        Ok((
            Self {
                encoding,
                kind,
                components,
                zero_length,
            },
            record.position(),
        ))
    }

    /// Encodes the path using its original format and component bytes.
    pub fn write(&self) -> Result<Vec<u8>> {
        if self.components.len() > MAX_COMPONENTS {
            return Err(Error::limit("too many path components"));
        }
        if self.kind == PathKind::NotAPath && !self.components.is_empty() {
            return Err(Error::malformed("inconsistent flattened path components"));
        }
        let mut body_writer = Writer::new();
        match self.encoding {
            PathEncoding::Pth0 => {
                body_writer.u16(encode_pth0_kind(self.kind));
                let count = u16::try_from(self.components.len())
                    .map_err(|_| Error::limit("too many PTH0 path components"))?;
                body_writer.u16(count);
                for component in &self.components {
                    body_writer.pascal_u8(component)?;
                }
            }
            PathEncoding::Pth1 | PathEncoding::Pth2 => {
                body_writer.bytes(encode_path_kind(self.kind));
                for component in &self.components {
                    body_writer.pascal_u16(component)?;
                }
            }
        }
        let mut body = body_writer.finish();
        if self.zero_length {
            if self.encoding != PathEncoding::Pth0
                || self.kind != PathKind::Absolute
                || !self.components.is_empty()
            {
                return Err(Error::malformed("invalid zero-length PTH0 path"));
            }
            body.clear();
            body.extend_from_slice(&[0; 4]);
        }
        let body_length = if self.zero_length { 0 } else { body.len() };
        let length =
            u32::try_from(body_length).map_err(|_| Error::limit("flattened path is too long"))?;
        let mut writer = Writer::new();
        writer.bytes(match self.encoding {
            PathEncoding::Pth0 => b"PTH0",
            PathEncoding::Pth1 => b"PTH1",
            PathEncoding::Pth2 => b"PTH2",
        });
        writer.u32(length);
        writer.bytes(&body);
        Ok(writer.finish())
    }
}

fn decode_pth0_kind(value: u16) -> Result<PathKind> {
    match value {
        0 => Ok(PathKind::Absolute),
        1 => Ok(PathKind::Relative),
        2 => Ok(PathKind::NotAPath),
        3 => Ok(PathKind::Unc),
        _ => Err(Error::unsupported("unknown PTH0 path kind")),
    }
}

fn decode_path_kind(value: &[u8]) -> Result<PathKind> {
    match value {
        b"abs " => Ok(PathKind::Absolute),
        b"rel " => Ok(PathKind::Relative),
        b"!pth" => Ok(PathKind::NotAPath),
        b"unc " => Ok(PathKind::Unc),
        _ => Err(Error::unsupported("unknown path kind")),
    }
}

fn encode_pth0_kind(kind: PathKind) -> u16 {
    match kind {
        PathKind::Absolute => 0,
        PathKind::Relative => 1,
        PathKind::NotAPath => 2,
        PathKind::Unc => 3,
    }
}

fn encode_path_kind(kind: PathKind) -> &'static [u8; 4] {
    match kind {
        PathKind::Absolute => b"abs ",
        PathKind::Relative => b"rel ",
        PathKind::NotAPath => b"!pth",
        PathKind::Unc => b"unc ",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_writes_all_supported_path_encodings() {
        for bytes in [
            b"PTH0\0\0\0\x08\0\x01\0\x01\x03abc".as_slice(),
            b"PTH1\0\0\0\x09rel \0\x03abc",
            b"PTH2\0\0\0\x09abs \0\x03abc",
            b"PTH0\0\0\0\0\0\0\0\0",
        ] {
            let parsed = Pth::parse(bytes).unwrap();
            assert_eq!(parsed.write().unwrap(), bytes);
        }
    }

    #[test]
    fn rejects_truncation_and_component_limit_violations() {
        let path = b"PTH0\0\0\0\x08\0\x01\0\x01\x03abc";
        for end in 0..path.len() {
            assert!(Pth::parse(&path[..end]).is_err(), "prefix length {end}");
        }
        let oversized_count = b"PTH0\0\0\0\x04\0\x00\x00\x81";
        assert_eq!(
            Pth::parse(oversized_count),
            Err(Error::limit("too many path components"))
        );
    }

    #[test]
    fn decodes_path_kinds_and_rejects_malformed_records() {
        let empty = b"PTH0\0\0\0\x04\0\0\0\0";
        assert_eq!(Pth::parse(empty).unwrap().kind, PathKind::Absolute);
        let not_a_path = b"PTH0\0\0\0\x04\0\x02\0\0";
        assert_eq!(Pth::parse(not_a_path).unwrap().kind, PathKind::NotAPath);
        let relative = b"PTH0\0\0\0\x08\0\x01\0\x01\x03abc";
        assert_eq!(Pth::parse(relative).unwrap().components, [b"abc".to_vec()]);
        let utf8 = b"PTH2\0\0\0\x09rel \0\x03abc";
        assert_eq!(Pth::parse(utf8).unwrap().kind, PathKind::Relative);
        for bad in [
            b"PTH0\0\0\0\x04\0\x01\0\x01".as_slice(),
            b"PTH0\0\0\0\x08\0\x01\0\x01\x05abc",
            b"PTH0\0\0\0\x04\0\x09\0\0",
            b"PTH9\0\0\0\x04\0\0\0\0",
        ] {
            assert!(Pth::parse(bad).is_err());
        }
    }
}
