//! Bounded reader and lossless writer for LabVIEW RSRC format-3 containers.
//!
//! Format layout and section coding were researched using pylabview, pylavi,
//! and lvpm; see `THIRD_PARTY_NOTICES.md`.

use crate::{Error, Result};
use flate2::Compression;
use flate2::bufread::ZlibDecoder;
use flate2::write::ZlibEncoder;
use std::borrow::Cow;
use std::io::{Read, Write};

const DEFAULT_MAX_BLOCKS: usize = 4_096;
const DEFAULT_MAX_SECTIONS: usize = 65_536;
const DEFAULT_MAX_INFLATED_BYTES: usize = 64 * 1024 * 1024;

/// Allocation and size bounds enforced when parsing untrusted RSRC input.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    pub max_blocks: usize,
    pub max_sections: usize,
    pub max_inflated_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_blocks: DEFAULT_MAX_BLOCKS,
            max_sections: DEFAULT_MAX_SECTIONS,
            max_inflated_bytes: DEFAULT_MAX_INFLATED_BYTES,
        }
    }
}

/// Configuration for parsing an RSRC container.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ParseOptions {
    /// Enforce stricter invariants (data directly after the first header,
    /// info directly after data, 4-byte aligned data size, and identical
    /// header copy).
    pub strict: bool,
    pub limits: Limits,
}

/// The 4-byte resource file type recorded in an RSRC header.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FileType {
    /// Standard VI (`LVIN`).
    Vi,
    /// Control or typedef (`LVCC`).
    Control,
    /// Source-only VI (`sVIN`).
    SourceOnlyVi,
    /// Source-only control or typedef (`sVCC`).
    SourceOnlyControl,
}

impl FileType {
    /// Decodes a supported 4-byte RSRC file type tag.
    pub fn from_bytes(tag: &[u8]) -> Result<Self> {
        match tag {
            b"LVIN" => Ok(Self::Vi),
            b"LVCC" => Ok(Self::Control),
            b"sVIN" => Ok(Self::SourceOnlyVi),
            b"sVCC" => Ok(Self::SourceOnlyControl),
            _ => Err(Error::unsupported(
                "unsupported RSRC signature, version, or file type",
            )),
        }
    }

    /// Returns the 4-byte RSRC file type tag.
    pub fn as_bytes(self) -> [u8; 4] {
        match self {
            Self::Vi => *b"LVIN",
            Self::Control => *b"LVCC",
            Self::SourceOnlyVi => *b"sVIN",
            Self::SourceOnlyControl => *b"sVCC",
        }
    }

    /// Reports whether this resource is a VI (rather than a control).
    pub fn is_vi(self) -> bool {
        matches!(self, Self::Vi | Self::SourceOnlyVi)
    }
}

/// Payload encoding applied to a section's stored bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Coding {
    /// Uncompressed payload bytes.
    Raw,
    /// 4-byte big-endian uncompressed length followed by a zlib stream.
    Zlib,
}

/// Encodes a payload with a 4-byte uncompressed length prefix and zlib stream.
pub fn encode_zlib(payload: &[u8]) -> Result<Vec<u8>> {
    let uncompressed_len = u32::try_from(payload.len())
        .map_err(|_| Error::limit("payload exceeds 32-bit RSRC length"))?;
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(payload)
        .map_err(|_| Error::malformed("failed to compress zlib section"))?;
    let compressed = encoder
        .finish()
        .map_err(|_| Error::malformed("failed to finish zlib section"))?;
    let mut coded = Vec::with_capacity(4 + compressed.len());
    coded.extend_from_slice(&uncompressed_len.to_be_bytes());
    coded.extend_from_slice(&compressed);
    Ok(coded)
}

#[derive(Clone, Copy, Debug)]
struct ParsedBlock {
    ident: [u8; 4],
    section_start: usize,
    section_count: usize,
}

#[derive(Clone, Copy, Debug)]
struct ParsedSection {
    ident: [u8; 4],
    index: u32,
    name_offset: u32,
    data_offset: usize,
    data_len: usize,
    /// Offset inside `Rsrc::info` where this section's 4-byte `data_offset` sits.
    off_field: usize,
}

/// A borrowed view over a parsed RSRC format-3 container.
pub struct Rsrc<'a> {
    raw: &'a [u8],
    header: [u8; 32],
    file_type: FileType,
    info: &'a [u8],
    data: &'a [u8],
    blocks: Vec<ParsedBlock>,
    sections: Vec<ParsedSection>,
    limits: Limits,
}

impl<'a> Rsrc<'a> {
    /// Parses an RSRC format-3 container with default strictness and limits.
    pub fn parse(bytes: &'a [u8]) -> Result<Self> {
        Self::parse_with_options(bytes, ParseOptions::default())
    }

    /// Parses an RSRC format-3 container using explicit options and bounds.
    pub fn parse_with_options(bytes: &'a [u8], options: ParseOptions) -> Result<Self> {
        let first_header = slice(bytes, 0, 32)?;
        let mut header_offset = 0usize;
        let header = loop {
            let header = slice(bytes, header_offset, 32)?;
            if &header[..6] != b"RSRC\r\n"
                || &header[6..8] != b"\0\x03"
                || &header[12..16] != b"LBVW"
            {
                return Err(Error::unsupported(
                    "unsupported RSRC signature, version, or file type",
                ));
            }
            let _ = FileType::from_bytes(&header[8..12])?;

            if header[..16] != first_header[..16] || header[20..] != first_header[20..] {
                return Err(Error::malformed("inconsistent RSRC headers"));
            }
            let next = number(header, 16)?;
            if next == header_offset {
                break header;
            }
            if next < header_offset.saturating_add(32) {
                return Err(Error::malformed("invalid RSRC header chain"));
            }
            header_offset = next;
        };

        let file_type = FileType::from_bytes(&header[8..12])?;
        let info_size = number(header, 20)?;
        let info_region = slice(bytes, header_offset, info_size)?;
        let data_offset = number(header, 24)?;
        if data_offset < 32 {
            return Err(Error::malformed("RSRC data overlaps the file header"));
        }
        let data_size = number(header, 28)?;
        let data = slice(bytes, data_offset, data_size)?;
        if data_offset
            .checked_add(data.len())
            .is_none_or(|end| end > header_offset)
        {
            return Err(Error::malformed("RSRC data overlaps resource metadata"));
        }

        if options.strict {
            if data_offset != 32 {
                return Err(Error::malformed("strict RSRC requires data offset 32"));
            }
            if !data.len().is_multiple_of(4) {
                return Err(Error::malformed(
                    "strict RSRC requires 4-byte aligned data size",
                ));
            }
            if data_offset + data.len() != header_offset {
                return Err(Error::malformed(
                    "strict RSRC requires metadata directly after data",
                ));
            }
            if header != first_header {
                return Err(Error::malformed(
                    "strict RSRC requires identical header copies",
                ));
            }
        }

        let list_header = slice(info_region, 32, 20)?;
        if number(list_header, 8)? != 32 {
            return Err(Error::unsupported(
                "unsupported RSRC block-info header size",
            ));
        }
        let table_offset = number(list_header, 12)?;
        if table_offset < 52 {
            return Err(Error::malformed("invalid RSRC block table offset"));
        }
        let table = slice(
            info_region,
            table_offset,
            info_region.len().saturating_sub(table_offset),
        )?;
        let block_count = number(table, 0)?
            .checked_add(1)
            .ok_or_else(|| Error::malformed("RSRC block count overflow"))?;
        if block_count > options.limits.max_blocks {
            return Err(Error::limit("RSRC block count exceeds limit"));
        }
        let table_size = block_count
            .checked_mul(12)
            .and_then(|size| size.checked_add(4))
            .ok_or_else(|| Error::malformed("RSRC block table size overflow"))?;
        slice(table, 0, table_size)?;

        let info = &info_region[32..];
        let table_in_info = table_offset - 32;
        let mut blocks = Vec::with_capacity(block_count);
        let mut sections = Vec::new();
        for block_entry in table[4..table_size].as_chunks::<12>().0 {
            let ident: [u8; 4] = block_entry[..4].try_into().expect("four-byte ident");
            let section_count = number(block_entry, 4)?
                .checked_add(1)
                .ok_or_else(|| Error::malformed("RSRC section count overflow"))?;
            let section_offset = number(block_entry, 8)?;
            if section_offset < table_size {
                return Err(Error::malformed("RSRC section overlaps the block table"));
            }
            if sections.len().saturating_add(section_count) > options.limits.max_sections {
                return Err(Error::limit("RSRC section count exceeds limit"));
            }
            let section_table_size = section_count
                .checked_mul(20)
                .ok_or_else(|| Error::malformed("RSRC section table size overflow"))?;
            let section_entries = slice(table, section_offset, section_table_size)?;
            let section_start = sections.len();
            for (slot, entry) in section_entries.as_chunks::<20>().0.iter().enumerate() {
                let index = u32::from_be_bytes(entry[0..4].try_into().expect("u32"));
                let name_offset = u32::from_be_bytes(entry[4..8].try_into().expect("u32"));
                let record_offset = number(entry, 12)?;
                let record_len = number(data, record_offset)?;
                let payload_offset = record_offset
                    .checked_add(4)
                    .ok_or_else(|| Error::malformed("RSRC range overflow"))?;
                slice(data, payload_offset, record_len)?;
                let off_field = table_in_info + section_offset + slot * 20 + 12;
                sections.push(ParsedSection {
                    ident,
                    index,
                    name_offset,
                    data_offset: payload_offset,
                    data_len: record_len,
                    off_field,
                });
            }
            blocks.push(ParsedBlock {
                ident,
                section_start,
                section_count,
            });
        }

        let mut header_copy = [0u8; 32];
        header_copy.copy_from_slice(header);
        Ok(Self {
            raw: bytes,
            header: header_copy,
            file_type,
            info,
            data,
            blocks,
            sections,
            limits: options.limits,
        })
    }

    /// Returns the parsed resource file type.
    pub fn file_type(&self) -> FileType {
        self.file_type
    }

    /// Reports whether this resource is a VI (rather than a control).
    pub fn is_vi(&self) -> bool {
        self.file_type.is_vi()
    }

    /// Iterates over all blocks in block-table order.
    pub fn blocks(&self) -> impl Iterator<Item = BlockRef<'_, 'a>> {
        self.blocks.iter().map(|block| BlockRef {
            rsrc: self,
            block: *block,
        })
    }

    /// Looks up a unique block by its 4-byte identifier.
    ///
    /// Returns `Ok(None)` if absent and `Err(Error::Malformed(_))` if more than
    /// one block carries `ident`.
    pub fn block(&self, ident: &[u8; 4]) -> Result<Option<BlockRef<'_, 'a>>> {
        let mut found = None;
        for block in &self.blocks {
            if &block.ident == ident {
                if found.is_some() {
                    return Err(Error::malformed(format!(
                        "duplicate {} block",
                        String::from_utf8_lossy(ident)
                    )));
                }
                found = Some(BlockRef {
                    rsrc: self,
                    block: *block,
                });
            }
        }
        Ok(found)
    }

    /// Looks up a unique single-section (index 0) block by its 4-byte identifier.
    pub fn single_section(&self, ident: &[u8; 4]) -> Result<Option<SectionRef<'a>>> {
        let Some(block) = self.block(ident)? else {
            return Ok(None);
        };
        block.single_section().map(Some)
    }

    /// Looks up a unique section `(ident, index)`.
    pub fn section(&self, ident: &[u8; 4], index: u32) -> Result<Option<SectionRef<'a>>> {
        let Some(block) = self.block(ident)? else {
            return Ok(None);
        };
        block.section(index)
    }

    /// Reads the required `LVSR` save record.
    pub fn lvsr(&self) -> Result<crate::Lvsr> {
        let section = self
            .single_section(b"LVSR")?
            .ok_or_else(|| Error::malformed("missing LVSR save record"))?;
        crate::Lvsr::parse(section.raw_data())
    }

    /// Reads the optional `BDPW` block-diagram password metadata.
    pub fn bdpw(&self) -> Result<Option<crate::Bdpw>> {
        let Some(section) = self.single_section(b"BDPW")? else {
            return Ok(None);
        };
        crate::Bdpw::parse(section.raw_data()).map(Some)
    }

    /// Reads the first string from `STRG` section 0 (the VI description),
    /// using the `LVSR` version to select the format-4+ or pre-4 layout.
    pub fn description(&self) -> Result<Option<&'a [u8]>> {
        let Some(block) = self.block(b"STRG")? else {
            return Ok(None);
        };
        let section = block
            .section(0)?
            .ok_or_else(|| Error::malformed("missing STRG section 0"))?;
        let version = self.lvsr()?.version()?;
        crate::parse_strg_description(section.raw_data(), version)
    }

    /// Inflates and parses the optional `VCTP` consolidated type pool.
    pub fn vctp(&self) -> Result<Option<crate::Vctp>> {
        let Some(section) = self.single_section(b"VCTP")? else {
            return Ok(None);
        };
        let decoded = section.decode(Coding::Zlib)?.into_owned();
        crate::Vctp::parse(decoded).map(Some)
    }

    /// Reads the optional `DTHP` heap type slice.
    pub fn dthp(&self) -> Result<Option<crate::Dthp>> {
        let Some(section) = self.single_section(b"DTHP")? else {
            return Ok(None);
        };
        crate::Dthp::parse(section.raw_data()).map(Some)
    }

    /// Resolves the VI's connector pane pattern index (0..36) from `CONP` and `VCTP`,
    /// or returns `Ok(None)` for polymorphic and global VIs.
    pub fn connector_pane_pattern(&self) -> Result<Option<u8>> {
        let conp = self
            .single_section(b"CONP")?
            .ok_or_else(|| Error::malformed("missing CONP connector pane block"))?;
        let type_id = crate::parse_conp_type_id(conp.raw_data())?;
        let vctp = self
            .vctp()?
            .ok_or_else(|| Error::malformed("missing VCTP consolidated type pool block"))?;
        vctp.connector_pane_pattern(type_id)
    }

    /// Inflates and strips the length prefix of the optional `BDHb` block-diagram
    /// heap, rejecting unsupported `BDHP` or `BDHc` heap variants.
    pub fn block_diagram_heap(&self) -> Result<Option<Vec<u8>>> {
        if self.block(b"BDHP")?.is_some() || self.block(b"BDHc")?.is_some() {
            return Err(Error::unsupported("unsupported block diagram heap format"));
        }
        let Some(section) = self.single_section(b"BDHb")? else {
            return Ok(None);
        };
        crate::heap::decode_heap_section("BDHb", section).map(Some)
    }

    /// Inflates and strips the length prefix of the optional `FPHb` front-panel
    /// heap, rejecting unsupported `FPHP` or `FPHc` heap variants.
    pub fn front_panel_heap(&self) -> Result<Option<Vec<u8>>> {
        if self.block(b"FPHP")?.is_some() || self.block(b"FPHc")?.is_some() {
            return Err(Error::unsupported("unsupported front-panel heap format"));
        }
        let Some(section) = self.single_section(b"FPHb")? else {
            return Ok(None);
        };
        crate::heap::decode_heap_section("FPHb", section).map(Some)
    }

    /// Parses the structural [`DiagramGraph`](crate::DiagramGraph) from `BDHb`,
    /// returning `Ok(None)` when the resource has no block-diagram heap.
    pub fn diagram_graph(&self) -> Result<Option<crate::DiagramGraph>> {
        let Some(heap) = self.block_diagram_heap()? else {
            return Ok(None);
        };
        crate::DiagramGraph::parse(&heap).map(Some)
    }

    /// Parses one link section (`LIvi`, `LIbd`, `LIfp`, or `LIds`) using the
    /// file's `LVSR` version and the requested [`LinkParseMode`](crate::LinkParseMode).
    pub fn link_section(
        &self,
        block: crate::LinkBlock,
        mode: crate::LinkParseMode,
    ) -> Result<Option<crate::LinkSection>> {
        let Some(section) = self.section(&block.ident(), 0)? else {
            return Ok(None);
        };
        let version = self.lvsr()?.version()?;
        crate::LinkSection::parse(section.raw_data(), version, mode).map(Some)
    }

    /// Converts this borrowed container into an owned, editable container.
    pub fn into_owned(self) -> OwnedRsrc {
        let mut ordered: Vec<(usize, OwnedSection)> = self
            .sections
            .iter()
            .map(|section| {
                let record_offset = section.data_offset - 4;
                (
                    record_offset,
                    OwnedSection {
                        ident: section.ident,
                        index: section.index,
                        off_field: section.off_field,
                        data: self.data
                            [section.data_offset..section.data_offset + section.data_len]
                            .to_vec(),
                    },
                )
            })
            .collect();
        ordered.sort_by_key(|(offset, _)| *offset);
        OwnedRsrc {
            original: Some(self.raw.to_vec()),
            header: self.header,
            file_type: self.file_type,
            info: self.info.to_vec(),
            sections: ordered.into_iter().map(|(_, section)| section).collect(),
        }
    }
}

/// A borrowed reference to one block entry in an [`Rsrc`] container.
#[derive(Clone, Copy)]
pub struct BlockRef<'r, 'a> {
    rsrc: &'r Rsrc<'a>,
    block: ParsedBlock,
}

impl<'r, 'a> BlockRef<'r, 'a> {
    /// Returns this block's 4-byte identifier.
    pub fn ident(&self) -> [u8; 4] {
        self.block.ident
    }

    /// Returns the number of sections in this block.
    pub fn section_count(&self) -> usize {
        self.block.section_count
    }

    /// Iterates over all sections in this block.
    pub fn sections(&self) -> impl Iterator<Item = SectionRef<'a>> + use<'a, 'r> {
        let end = self.block.section_start + self.block.section_count;
        let rsrc = self.rsrc;
        rsrc.sections[self.block.section_start..end]
            .iter()
            .map(|section| SectionRef {
                ident: section.ident,
                index: section.index,
                name_offset: section.name_offset,
                raw: &rsrc.data[section.data_offset..section.data_offset + section.data_len],
                max_inflated_bytes: rsrc.limits.max_inflated_bytes,
            })
    }

    /// Returns the unique section with the given index, rejecting duplicates.
    pub fn section(&self, index: u32) -> Result<Option<SectionRef<'a>>> {
        let mut found = None;
        for section in self.sections() {
            if section.index == index {
                if found.is_some() {
                    return Err(Error::malformed(format!(
                        "duplicate {} section {index}",
                        String::from_utf8_lossy(&self.block.ident)
                    )));
                }
                found = Some(section);
            }
        }
        Ok(found)
    }

    /// Returns this block's sole section, requiring exactly one section at index 0.
    pub fn single_section(&self) -> Result<SectionRef<'a>> {
        if self.block.section_count != 1 {
            return Err(Error::unsupported(format!(
                "unsupported {} section count",
                String::from_utf8_lossy(&self.block.ident)
            )));
        }
        let section = self
            .sections()
            .next()
            .ok_or_else(|| Error::malformed("missing RSRC section"))?;
        if section.index != 0 {
            return Err(Error::unsupported(format!(
                "unsupported {} section index",
                String::from_utf8_lossy(&self.block.ident)
            )));
        }
        Ok(section)
    }
}

/// A borrowed reference to one section's stored payload in an [`Rsrc`] container.
#[derive(Clone, Copy, Debug)]
pub struct SectionRef<'a> {
    ident: [u8; 4],
    index: u32,
    name_offset: u32,
    raw: &'a [u8],
    max_inflated_bytes: usize,
}

impl<'a> SectionRef<'a> {
    /// Returns the owning block's 4-byte identifier.
    pub fn ident(&self) -> [u8; 4] {
        self.ident
    }

    /// Returns the section index within its block.
    pub fn index(&self) -> u32 {
        self.index
    }

    /// Returns the section name offset (`0xFFFF_FFFF` when unnamed).
    pub fn name_offset(&self) -> u32 {
        self.name_offset
    }

    /// Returns the raw stored section bytes (excluding the 4-byte record length).
    pub fn raw_data(&self) -> &'a [u8] {
        self.raw
    }

    /// Decodes the section payload according to `coding`.
    pub fn decode(&self, coding: Coding) -> Result<Cow<'a, [u8]>> {
        match coding {
            Coding::Raw => Ok(Cow::Borrowed(self.raw)),
            Coding::Zlib => {
                let expected = number(self.raw, 0)?;
                if expected > self.max_inflated_bytes {
                    return Err(Error::limit("inflated section exceeds size limit"));
                }
                let compressed = self
                    .raw
                    .get(4..)
                    .ok_or_else(|| Error::malformed("truncated zlib section"))?;
                let mut decoder = ZlibDecoder::new(compressed);
                let mut decoded = Vec::new();
                decoder
                    .by_ref()
                    .take((expected as u64) + 1)
                    .read_to_end(&mut decoded)
                    .map_err(|_| Error::malformed("invalid zlib section data"))?;
                if decoded.len() != expected || decoder.total_in() as usize != compressed.len() {
                    return Err(Error::malformed("inconsistent zlib section length"));
                }
                Ok(Cow::Owned(decoded))
            }
        }
    }
}

/// An owned, editable section in an [`OwnedRsrc`] container.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OwnedSection {
    ident: [u8; 4],
    index: u32,
    off_field: usize,
    data: Vec<u8>,
}

impl OwnedSection {
    /// Returns the owning block's 4-byte identifier.
    pub fn ident(&self) -> [u8; 4] {
        self.ident
    }

    /// Returns the section index within its block.
    pub fn index(&self) -> u32 {
        self.index
    }

    /// Returns the raw section payload bytes.
    pub fn data(&self) -> &[u8] {
        &self.data
    }

    /// Replaces the raw section payload bytes.
    pub fn set_data(&mut self, data: Vec<u8>) {
        self.data = data;
    }
}

/// An owned, writable RSRC format-3 container that preserves untouched sections
/// and the block-info table byte for byte.
#[derive(Clone, Debug)]
pub struct OwnedRsrc {
    original: Option<Vec<u8>>,
    header: [u8; 32],
    file_type: FileType,
    info: Vec<u8>,
    sections: Vec<OwnedSection>,
}

impl OwnedRsrc {
    /// Parses an RSRC container into an owned, writable representation.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        Rsrc::parse(bytes).map(Rsrc::into_owned)
    }

    /// Returns the resource file type.
    pub fn file_type(&self) -> FileType {
        self.file_type
    }

    /// Returns all sections in file data order.
    pub fn sections(&self) -> &[OwnedSection] {
        &self.sections
    }

    /// Finds the first section matching `(ident, index)`.
    pub fn section(&self, ident: &[u8; 4], index: u32) -> Option<&OwnedSection> {
        self.sections
            .iter()
            .find(|section| &section.ident == ident && section.index == index)
    }

    /// Finds a mutable reference to the first section matching `(ident, index)`.
    pub fn section_mut(&mut self, ident: &[u8; 4], index: u32) -> Option<&mut OwnedSection> {
        let index_pos = self
            .sections
            .iter()
            .position(|section| &section.ident == ident && section.index == index)?;
        self.original = None;
        self.sections.get_mut(index_pos)
    }

    /// Serializes the container.
    ///
    /// When no section has been modified, the original parsed bytes are
    /// reproduced verbatim. Otherwise sections are repacked with 4-byte
    /// alignment and updated data offsets.
    pub fn write(&self) -> Result<Vec<u8>> {
        if let Some(original) = &self.original {
            return Ok(original.clone());
        }
        self.write_repacked()
    }

    /// Repacks the data region with 4-byte alignment and updates section data
    /// offsets in the info table, regardless of whether sections were edited.
    pub fn write_repacked(&self) -> Result<Vec<u8>> {
        let mut info = self.info.clone();
        let mut data = Vec::new();
        for section in &self.sections {
            while !data.len().is_multiple_of(4) {
                data.push(0);
            }
            let data_offset = u32::try_from(data.len())
                .map_err(|_| Error::limit("RSRC data region exceeds 32-bit offset"))?;
            let payload_len = u32::try_from(section.data.len())
                .map_err(|_| Error::limit("RSRC section exceeds 32-bit length"))?;
            let field = info
                .get_mut(section.off_field..section.off_field + 4)
                .ok_or_else(|| Error::malformed("RSRC section offset field out of range"))?;
            field.copy_from_slice(&data_offset.to_be_bytes());
            data.extend_from_slice(&payload_len.to_be_bytes());
            data.extend_from_slice(&section.data);
        }
        while !data.len().is_multiple_of(4) {
            data.push(0);
        }
        let info_offset = u32::try_from(32usize.saturating_add(data.len()))
            .map_err(|_| Error::limit("RSRC info offset exceeds 32-bit range"))?;
        let info_size = u32::try_from(32usize.saturating_add(info.len()))
            .map_err(|_| Error::limit("RSRC info size exceeds 32-bit range"))?;
        let data_size = u32::try_from(data.len())
            .map_err(|_| Error::limit("RSRC data size exceeds 32-bit range"))?;

        let mut head = self.header;
        head[16..20].copy_from_slice(&info_offset.to_be_bytes());
        head[20..24].copy_from_slice(&info_size.to_be_bytes());
        head[24..28].copy_from_slice(&32u32.to_be_bytes());
        head[28..32].copy_from_slice(&data_size.to_be_bytes());

        let mut out = Vec::with_capacity(64 + data.len() + info.len());
        out.extend_from_slice(&head);
        out.extend_from_slice(&data);
        out.extend_from_slice(&head);
        out.extend_from_slice(&info);
        Ok(out)
    }
}

struct BuilderBlock {
    ident: [u8; 4],
    sections: Vec<(u32, Vec<u8>)>,
}

struct BuiltBlock {
    ident: [u8; 4],
    sections: Vec<(u32, u32)>,
}

/// Builder for constructing synthetic RSRC format-3 containers.
pub struct RsrcBuilder {
    file_type: FileType,
    blocks: Vec<BuilderBlock>,
}

impl RsrcBuilder {
    /// Creates an empty builder for the given LabVIEW resource file type.
    pub fn new(file_type: FileType) -> Self {
        Self {
            file_type,
            blocks: Vec::new(),
        }
    }

    /// Adds a section to the named block, creating the block if needed.
    pub fn add_section(mut self, ident: [u8; 4], index: u32, data: Vec<u8>) -> Self {
        if let Some(block) = self.blocks.iter_mut().find(|block| block.ident == ident) {
            block.sections.push((index, data));
        } else {
            self.blocks.push(BuilderBlock {
                ident,
                sections: vec![(index, data)],
            });
        }
        self
    }

    /// Serializes the built container into valid RSRC format-3 bytes.
    pub fn build(self) -> Result<Vec<u8>> {
        if self.blocks.is_empty() {
            return Err(Error::malformed(
                "RSRC container requires at least one block",
            ));
        }
        let mut data = Vec::new();
        let mut block_sections = Vec::with_capacity(self.blocks.len());
        for block in self.blocks {
            let mut entries = Vec::with_capacity(block.sections.len());
            for (index, payload) in block.sections {
                while !data.len().is_multiple_of(4) {
                    data.push(0);
                }
                let data_offset = u32::try_from(data.len())
                    .map_err(|_| Error::limit("RSRC data region exceeds 32-bit offset"))?;
                let payload_len = u32::try_from(payload.len())
                    .map_err(|_| Error::limit("RSRC section exceeds 32-bit length"))?;
                data.extend_from_slice(&payload_len.to_be_bytes());
                data.extend_from_slice(&payload);
                entries.push((index, data_offset));
            }
            block_sections.push(BuiltBlock {
                ident: block.ident,
                sections: entries,
            });
        }
        while !data.len().is_multiple_of(4) {
            data.push(0);
        }

        let block_count = block_sections.len();
        let total_sections: usize = block_sections.iter().map(|b| b.sections.len()).sum();
        let table_header_size = 52usize;
        let block_table_size = 4 + 12 * block_count;
        let table_size = block_table_size + 20 * total_sections;
        let info_size = table_header_size + table_size;
        let info_offset = 32 + data.len();

        let mut head = [0u8; 32];
        head[..8].copy_from_slice(b"RSRC\r\n\0\x03");
        head[8..12].copy_from_slice(&self.file_type.as_bytes());
        head[12..16].copy_from_slice(b"LBVW");
        head[16..20].copy_from_slice(&(info_offset as u32).to_be_bytes());
        head[20..24].copy_from_slice(&(info_size as u32).to_be_bytes());
        head[24..28].copy_from_slice(&32u32.to_be_bytes());
        head[28..32].copy_from_slice(&(data.len() as u32).to_be_bytes());

        let mut info = vec![0u8; info_size - 32];
        // BlockInfoListHeader at info[0..20] (which is info_region[32..52]):
        info[8..12].copy_from_slice(&32u32.to_be_bytes());
        info[12..16].copy_from_slice(&(table_header_size as u32).to_be_bytes());
        info[16..20].copy_from_slice(&(info_size as u32).to_be_bytes());

        let table_base = 20usize;
        info[table_base..table_base + 4].copy_from_slice(&((block_count - 1) as u32).to_be_bytes());

        let mut section_offset = block_table_size;
        for (i, block) in block_sections.iter().enumerate() {
            let block_pos = table_base + 4 + 12 * i;
            info[block_pos..block_pos + 4].copy_from_slice(&block.ident);
            info[block_pos + 4..block_pos + 8]
                .copy_from_slice(&((block.sections.len() - 1) as u32).to_be_bytes());
            info[block_pos + 8..block_pos + 12]
                .copy_from_slice(&(section_offset as u32).to_be_bytes());
            for (j, &(index, data_offset)) in block.sections.iter().enumerate() {
                let sec_pos = table_base + section_offset + 20 * j;
                info[sec_pos..sec_pos + 4].copy_from_slice(&index.to_be_bytes());
                info[sec_pos + 4..sec_pos + 8].copy_from_slice(&u32::MAX.to_be_bytes());
                info[sec_pos + 12..sec_pos + 16].copy_from_slice(&data_offset.to_be_bytes());
            }
            section_offset += 20 * block.sections.len();
        }

        let mut out = Vec::with_capacity(64 + data.len() + info.len());
        out.extend_from_slice(&head);
        out.extend_from_slice(&data);
        out.extend_from_slice(&head);
        out.extend_from_slice(&info);
        Ok(out)
    }
}

fn slice(bytes: &[u8], offset: usize, length: usize) -> Result<&[u8]> {
    let end = offset
        .checked_add(length)
        .ok_or_else(|| Error::malformed("RSRC range overflow"))?;
    bytes
        .get(offset..end)
        .ok_or_else(|| Error::malformed("RSRC range is outside its containing region"))
}

fn number(bytes: &[u8], offset: usize) -> Result<usize> {
    let word = slice(bytes, offset, 4)?;
    usize::try_from(u32::from_be_bytes([word[0], word[1], word[2], word[3]]))
        .map_err(|_| Error::limit("RSRC offset is too large for this platform"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_parses_and_round_trips_losslessly() {
        let lvsr = vec![0x24; 68];
        let coded = encode_zlib(b"hello labview heap").unwrap();
        let bytes = RsrcBuilder::new(FileType::Vi)
            .add_section(*b"LVSR", 0, lvsr.clone())
            .add_section(*b"BDHb", 0, coded)
            .build()
            .unwrap();

        let parsed = Rsrc::parse_with_options(
            &bytes,
            ParseOptions {
                strict: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(parsed.is_vi());
        assert_eq!(
            parsed.single_section(b"LVSR").unwrap().unwrap().raw_data(),
            lvsr.as_slice()
        );
        assert_eq!(
            parsed
                .single_section(b"BDHb")
                .unwrap()
                .unwrap()
                .decode(Coding::Zlib)
                .unwrap()
                .as_ref(),
            b"hello labview heap"
        );

        let rewritten = parsed.into_owned().write().unwrap();
        assert_eq!(rewritten, bytes);
    }

    #[test]
    fn edits_one_section_while_preserving_other_sections() {
        let bytes = RsrcBuilder::new(FileType::Vi)
            .add_section(*b"LVSR", 0, vec![1, 2, 3, 4])
            .add_section(*b"STRG", 0, b"old".to_vec())
            .build()
            .unwrap();

        let mut owned = OwnedRsrc::parse(&bytes).unwrap();
        owned
            .section_mut(b"STRG", 0)
            .unwrap()
            .set_data(b"updated description".to_vec());
        let rewritten = owned.write().unwrap();

        let reparsed = Rsrc::parse(&rewritten).unwrap();
        assert_eq!(
            reparsed
                .single_section(b"LVSR")
                .unwrap()
                .unwrap()
                .raw_data(),
            &[1, 2, 3, 4]
        );
        assert_eq!(
            reparsed
                .single_section(b"STRG")
                .unwrap()
                .unwrap()
                .raw_data(),
            b"updated description"
        );
    }

    #[test]
    fn repacking_an_edit_keeps_untouched_sections_and_their_decoded_content() {
        let heap = b"heap payload that is long enough to compress".repeat(8);
        let bytes = RsrcBuilder::new(FileType::Vi)
            .add_section(*b"LVSR", 0, vec![0x24; 68])
            .add_section(*b"BDHb", 0, encode_zlib(&heap).unwrap())
            .add_section(*b"STRG", 0, b"old".to_vec())
            .add_section(*b"LIvi", 0, vec![1, 2, 3])
            .add_section(*b"LIvi", 1, vec![4, 5, 6, 7, 8])
            .build()
            .unwrap();

        let mut owned = OwnedRsrc::parse(&bytes).unwrap();
        owned
            .section_mut(b"STRG", 0)
            .unwrap()
            .set_data(b"a much longer replacement description".to_vec());
        let rewritten = owned.write().unwrap();
        assert_ne!(rewritten, bytes);

        let reparsed = Rsrc::parse_with_options(
            &rewritten,
            ParseOptions {
                strict: true,
                ..Default::default()
            },
        )
        .unwrap();
        let original = Rsrc::parse(&bytes).unwrap();
        for (ident, index) in [(b"LVSR", 0), (b"BDHb", 0), (b"LIvi", 0), (b"LIvi", 1)] {
            let before = original.section(ident, index).unwrap().unwrap();
            let after = reparsed.section(ident, index).unwrap().unwrap();
            assert_eq!(after.raw_data(), before.raw_data(), "{ident:?} {index}");
        }
        assert_eq!(
            reparsed
                .single_section(b"BDHb")
                .unwrap()
                .unwrap()
                .decode(Coding::Zlib)
                .unwrap()
                .as_ref(),
            heap.as_slice()
        );
        assert_eq!(
            reparsed
                .single_section(b"STRG")
                .unwrap()
                .unwrap()
                .raw_data(),
            b"a much longer replacement description"
        );
    }

    #[test]
    fn rejects_every_truncated_prefix_without_panicking() {
        let bytes = RsrcBuilder::new(FileType::Control)
            .add_section(*b"LVSR", 0, vec![0; 68])
            .build()
            .unwrap();
        for len in 0..bytes.len() {
            assert!(Rsrc::parse(&bytes[..len]).is_err(), "prefix length {len}");
        }
    }

    #[test]
    fn enforces_limits_and_zlib_length_checks() {
        let mut bad_zlib = encode_zlib(b"abc").unwrap();
        bad_zlib[3] = 4; // claim 4 uncompressed bytes instead of 3
        let bytes = RsrcBuilder::new(FileType::Vi)
            .add_section(*b"BDHb", 0, bad_zlib)
            .build()
            .unwrap();
        let parsed = Rsrc::parse(&bytes).unwrap();
        assert!(
            parsed
                .single_section(b"BDHb")
                .unwrap()
                .unwrap()
                .decode(Coding::Zlib)
                .is_err()
        );

        let limited = Rsrc::parse_with_options(
            &bytes,
            ParseOptions {
                strict: false,
                limits: Limits {
                    max_blocks: 0,
                    ..Default::default()
                },
            },
        );
        assert!(matches!(limited, Err(Error::Limit(_))));
    }
}
