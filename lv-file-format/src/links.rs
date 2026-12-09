//! Bounded parsing and writing of LabVIEW link sections (`LIvi`, `LIbd`, `LIfp`, `LIds`).
//!
//! Link list grammar and per-kind layouts were researched using pylabview and
//! lvpm; see `THIRD_PARTY_NOTICES.md`.

use crate::{Error, PathEncoding, Pth, Reader, Result, Version, Writer};

/// Maximum number of link objects or call-node entries accepted in one section.
pub const MAX_LINKS: usize = 100_000;
const MAX_NAME_PARTS: usize = 128;

/// Kinds whose bytes after the shared header hold no position-dependent padding
/// (typed link info, offset lists, trailing owner-path references, self-padded
/// strings, fixed fields), so a [`LinkPayload::Raw`] tail may shift freely.
///
/// The list is ported from lvpm's `NO_PADS` (`src/linkfix.rs`, MIT OR Apache-2.0),
/// which derived it from pylabview's `LVlinkinfo.py`; see `THIRD_PARTY_NOTICES.md`.
pub const NO_PAD_KINDS: &[&[u8; 4]] = &[
    b"VILB", b"VIVI", b"VICC", b"VIPV", b"IUVI", b"TDCC", b"PUPV", b"DSDS", b"BSVR", b"SVVI",
    b"DSSV", b"XNXI", b"VIXN", b"H2CC", b"V2CC", b"NEXF", b"DSEF",
];

/// Which RSRC link-list block to address.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LinkBlock {
    /// VI-level links (`LIvi`).
    Vi,
    /// Block-diagram links (`LIbd`).
    BlockDiagram,
    /// Front-panel links (`LIfp`).
    FrontPanel,
    /// Data-space links (`LIds`).
    DataSpace,
}

impl LinkBlock {
    /// Returns the 4-byte RSRC block identifier.
    pub fn ident(self) -> [u8; 4] {
        match self {
            Self::Vi => *b"LIvi",
            Self::BlockDiagram => *b"LIbd",
            Self::FrontPanel => *b"LIfp",
            Self::DataSpace => *b"LIds",
        }
    }
}

/// Controls how link kinds without a dedicated decoder are handled.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum LinkParseMode {
    /// Reject any link kind that does not have a dedicated decoder.
    #[default]
    Strict,
    /// Scan for the next link-object boundary and preserve unknown tails raw.
    Tolerant,
}

/// Kind-specific tail of a link object after the shared header.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LinkPayload {
    /// `IUVI` static subVI call link (LabVIEW 14.0+).
    SubViCall {
        type_index: u16,
        type_extra: Option<u16>,
        ref_flag: u8,
        ref_metadata: Option<[u8; 24]>,
        typed_flags: u32,
        nodes: Vec<i32>,
        search_path: Pth,
        extra_string: Vec<u8>,
    },
    /// `VILB` owning-library link (no trailing payload after flags).
    LibraryOwner,
    /// Unparsed tail for kinds without a dedicated decoder (only produced in
    /// [`LinkParseMode::Tolerant`]).
    ///
    /// `tail_pos` is the section offset the tail was read at. Padding inside a
    /// tail is relative to the section, so [`LinkSection::write`] refuses to
    /// move a tail of a kind not listed in [`NO_PAD_KINDS`] by anything but a
    /// multiple of four bytes.
    Raw { tail: Vec<u8>, tail_pos: usize },
}

/// One entry in a LabVIEW link section.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LinkObject {
    pub ident: [u8; 4],
    pub qualified_name: Vec<Vec<u8>>,
    pub path: Pth,
    pub flags: u32,
    pub payload: LinkPayload,
}

/// A parsed and writable LabVIEW link section (`LIvi`, `LIbd`, `LIfp`, or `LIds`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LinkSection {
    pub list_ident: [u8; 4],
    /// Pre-2014 qualified-name header bytes, preserved verbatim for round-trip writing.
    pub header_extra: Vec<u8>,
    pub objects: Vec<LinkObject>,
}

struct BasicHeader {
    ident: [u8; 4],
    qualified_name: Vec<Vec<u8>>,
    path: Pth,
    flags: u32,
}

impl LinkSection {
    /// Parses a link section according to the file's saved LabVIEW version and mode.
    pub fn parse(bytes: &[u8], version: Version, mode: LinkParseMode) -> Result<Self> {
        let mut reader = Reader::new(bytes);
        if reader.u16()? != 1 {
            return Err(Error::malformed(
                "link section does not start with root marker",
            ));
        }
        let list_ident: [u8; 4] = reader.take(4)?.try_into().expect("four-byte ident");

        let header_start = reader.position();
        if version.major < 14 {
            let name_len = usize::from(reader.u8()?);
            reader.take(name_len)?;
            if !(name_len + 1).is_multiple_of(2) {
                reader.take(1)?;
            }
            let word_count = usize::from(reader.u16()?);
            let word_bytes = word_count
                .checked_mul(2)
                .ok_or_else(|| Error::malformed("pre-14 link header overflow"))?;
            reader.take(word_bytes)?;
        }
        let header_extra = bytes[header_start..reader.position()].to_vec();

        let count = reader.count(MAX_LINKS)?;
        let mut objects = Vec::with_capacity(count.min(1024));
        let mut total_nodes = 0usize;

        for _ in 0..count {
            if reader.u16()? != 2 {
                return Err(Error::malformed("invalid link list continuation"));
            }
            let basic = parse_basic_at(bytes, &mut reader, version)?;
            let tail_pos = reader.position();
            let payload = match (&basic.ident, version.major) {
                (b"IUVI", 14..) => parse_iuvi_tail(bytes, &mut reader, &mut total_nodes)?,
                (b"VILB", _) => LinkPayload::LibraryOwner,
                _ => match mode {
                    LinkParseMode::Strict => {
                        return Err(Error::unsupported(format!(
                            "unsupported link kind {:?}",
                            String::from_utf8_lossy(&basic.ident)
                        )));
                    }
                    LinkParseMode::Tolerant => {
                        let end = scan_next_boundary(bytes, tail_pos, version)?;
                        let tail = bytes[tail_pos..end].to_vec();
                        reader.take(end - tail_pos)?;
                        LinkPayload::Raw { tail, tail_pos }
                    }
                },
            };
            objects.push(LinkObject {
                ident: basic.ident,
                qualified_name: basic.qualified_name,
                path: basic.path,
                flags: basic.flags,
                payload,
            });
        }

        if reader.u16()? != 3 || reader.remaining() != 0 {
            return Err(Error::malformed(
                "inconsistent link list termination or length",
            ));
        }

        Ok(Self {
            list_ident,
            header_extra,
            objects,
        })
    }

    /// Serializes the link section using section-relative padding for `version`.
    pub fn write(&self, version: Version) -> Result<Vec<u8>> {
        let count = u32::try_from(self.objects.len())
            .map_err(|_| Error::limit("link section object count exceeds u32"))?;
        let mut writer = Writer::new();
        writer.u16(1);
        writer.bytes(&self.list_ident);
        writer.bytes(&self.header_extra);
        writer.u32(count);

        for object in &self.objects {
            writer.u16(2);
            writer.bytes(&object.ident);
            writer.align(4)?;
            let name_count = u32::try_from(object.qualified_name.len())
                .map_err(|_| Error::limit("qualified name count exceeds u32"))?;
            writer.u32(name_count);
            for part in &object.qualified_name {
                writer.pascal_u8(part)?;
            }
            writer.align(2)?;
            writer.bytes(&object.path.write()?);
            if (version.major, version.minor) >= (8, 6) {
                writer.u32(object.flags);
            } else if (version.major, version.minor) == (8, 5) {
                let flag = u8::try_from(object.flags)
                    .map_err(|_| Error::limit("LabVIEW 8.5 link flags must fit in u8"))?;
                writer.u8(flag);
            }

            match &object.payload {
                LinkPayload::SubViCall {
                    type_index,
                    type_extra,
                    ref_flag,
                    ref_metadata,
                    typed_flags,
                    nodes,
                    search_path,
                    extra_string,
                } => {
                    writer.u16(*type_index);
                    if let Some(extra) = type_extra {
                        writer.u16(*extra);
                    }
                    writer.u8(*ref_flag);
                    if let Some(meta) = ref_metadata {
                        writer.bytes(meta);
                    }
                    writer.u32(*typed_flags);
                    let node_count = u32::try_from(nodes.len())
                        .map_err(|_| Error::limit("link node count exceeds u32"))?;
                    writer.u32(node_count);
                    for &uid in nodes {
                        writer.bytes(&uid.to_be_bytes());
                    }
                    writer.bytes(&search_path.write()?);
                    writer.pascal_u8(extra_string)?;
                    if !(extra_string.len() + 1).is_multiple_of(2) {
                        writer.u8(0);
                    }
                }
                LinkPayload::LibraryOwner => {}
                LinkPayload::Raw { tail, tail_pos } => {
                    let moved = writer.position().abs_diff(*tail_pos);
                    if !moved.is_multiple_of(4) && !NO_PAD_KINDS.contains(&&object.ident) {
                        return Err(Error::unsupported(format!(
                            "link kind {:?} moved by {moved} bytes and its padding layout is not known",
                            String::from_utf8_lossy(&object.ident)
                        )));
                    }
                    writer.bytes(tail);
                }
            }
        }

        writer.u16(3);
        Ok(writer.finish())
    }
}

fn parse_basic_at(bytes: &[u8], reader: &mut Reader<'_>, version: Version) -> Result<BasicHeader> {
    let ident: [u8; 4] = reader.take(4)?.try_into().expect("four-byte ident");
    reader.align(4)?;
    let parts = reader.count(MAX_NAME_PARTS)?;
    let mut qualified_name = Vec::with_capacity(parts);
    for _ in 0..parts {
        qualified_name.push(reader.pascal_u8()?.to_vec());
    }
    reader.align(2)?;
    let path = parse_pth0_from_reader(bytes, reader)?;
    let flags = if (version.major, version.minor) >= (8, 6) {
        reader.u32()?
    } else if (version.major, version.minor) == (8, 5) {
        u32::from(reader.u8()?)
    } else {
        0
    };
    Ok(BasicHeader {
        ident,
        qualified_name,
        path,
        flags,
    })
}

fn parse_iuvi_tail(
    bytes: &[u8],
    reader: &mut Reader<'_>,
    total_nodes: &mut usize,
) -> Result<LinkPayload> {
    let type_index = reader.u16()?;
    let type_extra = if type_index & 0x8000 != 0 {
        Some(reader.u16()?)
    } else {
        None
    };
    let ref_flag = reader.u8()?;
    let ref_metadata = if ref_flag == 0xff {
        let meta: [u8; 24] = reader.take(24)?.try_into().expect("24-byte metadata");
        Some(meta)
    } else {
        None
    };
    let typed_flags = reader.u32()?;
    let node_count = reader.count(MAX_LINKS)?;
    *total_nodes = total_nodes
        .checked_add(node_count)
        .ok_or_else(|| Error::limit("link section exceeds total call-node limit"))?;
    if *total_nodes > MAX_LINKS {
        return Err(Error::limit("link section exceeds total call-node limit"));
    }
    let mut nodes = Vec::with_capacity(node_count.min(1024));
    for _ in 0..node_count {
        let raw: [u8; 4] = reader.take(4)?.try_into().expect("four-byte i32");
        nodes.push(i32::from_be_bytes(raw));
    }
    let search_path = parse_pth0_from_reader(bytes, reader)?;
    let extra_string = reader.pascal_u8()?.to_vec();
    if !(extra_string.len() + 1).is_multiple_of(2) {
        reader.take(1)?;
    }
    Ok(LinkPayload::SubViCall {
        type_index,
        type_extra,
        ref_flag,
        ref_metadata,
        typed_flags,
        nodes,
        search_path,
        extra_string,
    })
}

fn parse_pth0_from_reader(bytes: &[u8], reader: &mut Reader<'_>) -> Result<Pth> {
    let remainder = bytes
        .get(reader.position()..)
        .ok_or_else(|| Error::malformed("truncated link path"))?;
    let (path, consumed) = Pth::parse_prefix(remainder)?;
    if path.encoding != PathEncoding::Pth0 {
        return Err(Error::unsupported("unsupported link path encoding"));
    }
    reader.take(consumed)?;
    Ok(path)
}

fn scan_next_boundary(bytes: &[u8], from: usize, version: Version) -> Result<usize> {
    let mut pos = from;
    while pos + 2 <= bytes.len() {
        let marker = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]);
        if marker == 3 && pos + 2 == bytes.len() {
            return Ok(pos);
        }
        if marker == 2
            && pos + 6 <= bytes.len()
            && bytes[pos + 2..pos + 6]
                .iter()
                .all(|b| b.is_ascii_alphanumeric())
        {
            let mut probe = Reader::new(bytes);
            if probe.take(pos + 2).is_ok() && parse_basic_at(bytes, &mut probe, version).is_ok() {
                return Ok(pos);
            }
        }
        pos += 1;
    }
    Err(Error::malformed("link list never terminates"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PathKind;

    const LV24: Version = Version {
        major: 24,
        minor: 0,
        bugfix: 0,
        stage: 4,
        build: 0,
    };

    #[test]
    fn round_trips_iuvi_and_vilb_link_sections_losslessly() {
        let section = LinkSection {
            list_ident: *b"BDHP",
            header_extra: Vec::new(),
            objects: vec![
                LinkObject {
                    ident: *b"IUVI",
                    qualified_name: vec![b"System Exec.vi".to_vec()],
                    path: Pth {
                        encoding: PathEncoding::Pth0,
                        kind: PathKind::Absolute,
                        components: vec![b"<vilib>".to_vec(), b"System Exec.vi".to_vec()],
                        zero_length: false,
                    },
                    flags: 0x10,
                    payload: LinkPayload::SubViCall {
                        type_index: 1,
                        type_extra: None,
                        ref_flag: 0,
                        ref_metadata: None,
                        typed_flags: 0,
                        nodes: vec![9200, 9300],
                        search_path: Pth {
                            encoding: PathEncoding::Pth0,
                            kind: PathKind::Absolute,
                            components: Vec::new(),
                            zero_length: true,
                        },
                        extra_string: Vec::new(),
                    },
                },
                LinkObject {
                    ident: *b"VILB",
                    qualified_name: Vec::new(),
                    path: Pth {
                        encoding: PathEncoding::Pth0,
                        kind: PathKind::Relative,
                        components: vec![Vec::new(), b"owner.lvlib".to_vec()],
                        zero_length: false,
                    },
                    flags: 2,
                    payload: LinkPayload::LibraryOwner,
                },
            ],
        };

        let encoded = section.write(LV24).unwrap();
        let parsed = LinkSection::parse(&encoded, LV24, LinkParseMode::Strict).unwrap();
        assert_eq!(parsed, section);
        assert_eq!(parsed.write(LV24).unwrap(), encoded);
    }

    #[test]
    fn rejects_unknown_kind_in_strict_mode_and_preserves_in_tolerant_mode() {
        let section = LinkSection {
            list_ident: *b"LVIN",
            header_extra: Vec::new(),
            objects: vec![LinkObject {
                ident: *b"VIVI",
                qualified_name: vec![b"helper.vi".to_vec()],
                path: Pth {
                    encoding: PathEncoding::Pth0,
                    kind: PathKind::Relative,
                    components: vec![b"helper.vi".to_vec()],
                    zero_length: false,
                },
                flags: 0,
                payload: LinkPayload::Raw {
                    tail: vec![0xde, 0xad, 0xbe, 0xef],
                    tail_pos: 0,
                },
            }],
        };

        let encoded = section.write(LV24).unwrap();
        assert!(matches!(
            LinkSection::parse(&encoded, LV24, LinkParseMode::Strict),
            Err(Error::Unsupported(_))
        ));
        let tolerant = LinkSection::parse(&encoded, LV24, LinkParseMode::Tolerant).unwrap();
        assert_eq!(tolerant.objects.len(), 1);
        assert_eq!(tolerant.write(LV24).unwrap(), encoded);
    }

    fn owner_link(flags: u32) -> LinkObject {
        LinkObject {
            ident: *b"VILB",
            qualified_name: Vec::new(),
            path: Pth {
                encoding: PathEncoding::Pth0,
                kind: PathKind::Relative,
                components: vec![Vec::new(), b"owner.lvlib".to_vec()],
                zero_length: false,
            },
            flags,
            payload: LinkPayload::LibraryOwner,
        }
    }

    #[test]
    fn round_trips_pre_14_headers_and_version_gated_flag_widths() {
        // Pascal list name (padded to even), then a two-word header.
        let header_extra = vec![4, b'N', b'A', b'M', b'E', 0, 0, 2, 0xab, 0xcd, 0x01, 0x02];
        for (major, minor, flags) in [
            (7, 1, 0),
            (8, 5, 2),
            (8, 6, 2),
            (12, 0, 0x10),
            (24, 0, 0x10),
        ] {
            let version = Version {
                major,
                minor,
                ..LV24
            };
            let section = LinkSection {
                list_ident: *b"LVIN",
                header_extra: if major < 14 {
                    header_extra.clone()
                } else {
                    Vec::new()
                },
                objects: vec![owner_link(flags)],
            };
            let encoded = section.write(version).unwrap();
            let parsed = LinkSection::parse(&encoded, version, LinkParseMode::Strict)
                .unwrap_or_else(|error| panic!("{major}.{minor}: {error}"));
            assert_eq!(parsed, section, "{major}.{minor}");
            assert_eq!(parsed.write(version).unwrap(), encoded, "{major}.{minor}");
        }
    }

    #[test]
    fn rejects_every_truncated_prefix_without_panicking() {
        let known = LinkSection {
            list_ident: *b"BDHP",
            header_extra: Vec::new(),
            objects: vec![owner_link(2), owner_link(2)],
        };
        let encoded = known.write(LV24).unwrap();
        for mode in [LinkParseMode::Strict, LinkParseMode::Tolerant] {
            assert!(LinkSection::parse(&encoded, LV24, mode).is_ok());
            for len in 0..encoded.len() {
                assert!(
                    LinkSection::parse(&encoded[..len], LV24, mode).is_err(),
                    "{mode:?} prefix length {len}"
                );
            }
        }

        let unknown = LinkSection {
            list_ident: *b"LVIN",
            header_extra: Vec::new(),
            objects: vec![
                LinkObject {
                    ident: *b"VIVI",
                    payload: LinkPayload::Raw {
                        tail: vec![0; 8],
                        tail_pos: 0,
                    },
                    ..owner_link(0)
                },
                owner_link(2),
            ],
        };
        let encoded = unknown.write(LV24).unwrap();
        assert!(LinkSection::parse(&encoded, LV24, LinkParseMode::Tolerant).is_ok());
        for len in 0..encoded.len() {
            assert!(
                LinkSection::parse(&encoded[..len], LV24, LinkParseMode::Tolerant).is_err(),
                "tolerant prefix length {len}"
            );
        }
    }

    /// A section holding one object of a kind with no decoder, parsed tolerantly
    /// so its tail carries the position it was read at.
    fn unknown_kind_section(ident: &[u8; 4]) -> LinkSection {
        let known = LinkSection {
            list_ident: *b"LVIN",
            header_extra: Vec::new(),
            objects: vec![LinkObject {
                ident: *b"VIVI",
                payload: LinkPayload::Raw {
                    tail: vec![1, 2, 3, 4, 5, 6, 7, 8],
                    tail_pos: 0,
                },
                ..owner_link(0)
            }],
        };
        let mut encoded = known.write(LV24).unwrap();
        let at = encoded.windows(4).position(|w| w == b"VIVI").unwrap();
        encoded[at..at + 4].copy_from_slice(ident);
        LinkSection::parse(&encoded, LV24, LinkParseMode::Tolerant).unwrap()
    }

    #[test]
    fn refuses_to_shift_an_undecoded_tail_by_a_non_multiple_of_four() {
        let mut section = unknown_kind_section(b"ZZZZ");
        let original = section.write(LV24).unwrap();
        assert_eq!(
            LinkSection::parse(&original, LV24, LinkParseMode::Tolerant)
                .unwrap()
                .write(LV24)
                .unwrap(),
            original,
            "an untouched section must reproduce its bytes"
        );

        // A three-byte name part grows the object by four bytes: still aligned.
        section.objects[0].qualified_name.push(b"abc".to_vec());
        assert!(section.write(LV24).is_ok());

        // A one-byte part grows it by two: the tail's padding would be wrong.
        section.objects[0].qualified_name = vec![b"x".to_vec()];
        assert!(matches!(
            section.write(LV24),
            Err(Error::Unsupported(message)) if message.contains("ZZZZ")
        ));
    }

    #[test]
    fn lets_tails_of_kinds_without_position_padding_shift_freely() {
        // `VIVI` has no decoder but is listed in `NO_PAD_KINDS`.
        assert!(NO_PAD_KINDS.contains(&b"VIVI"));
        let mut section = unknown_kind_section(b"VIVI");
        assert!(matches!(
            section.objects[0].payload,
            LinkPayload::Raw { .. }
        ));
        section.objects[0].qualified_name = vec![b"x".to_vec()];
        assert!(section.write(LV24).is_ok());
    }
}
