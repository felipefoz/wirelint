//! Minimal bounded RSRC format-3 reader for VI settings and analysis facts.
//!
//! Offsets and bit semantics were researched using pylabview; see
//! THIRD_PARTY_NOTICES.md. No compiled-code blocks are interpreted or executed.

use super::{FactOptions, FileFacts, Version, invalid};
use lv_file_format::{LinkBlock, LinkParseMode, PathKind, Rsrc};
use std::io;
use std::path::PathBuf;

#[cfg(test)]
pub(super) fn read_facts(
    bytes: &[u8],
    read_version: bool,
    read_description: bool,
) -> io::Result<FileFacts> {
    read_facts_with_password(bytes, read_version, read_description, false)
}

/// Extracts VI settings and requested description/password facts.
///
/// Only format 3, LBVW-created VI/control resources with one LVSR section are
/// supported. Missing, ambiguous, or out-of-bounds requested records return
/// an error.
#[cfg(test)]
pub(super) fn read_facts_with_password(
    bytes: &[u8],
    read_version: bool,
    read_description: bool,
    read_password: bool,
) -> io::Result<FileFacts> {
    read_facts_with_options(
        bytes,
        FactOptions {
            version: read_version,
            description: read_description,
            password: read_password,
            ..Default::default()
        },
    )
    .map(|(facts, _)| facts)
}

#[cfg(test)]
pub(super) fn read_facts_with_connector_pane_pattern(
    bytes: &[u8],
    read_connector_pane_pattern: bool,
) -> io::Result<FileFacts> {
    read_facts_with_options(
        bytes,
        FactOptions {
            connector_pane_pattern: read_connector_pane_pattern,
            ..Default::default()
        },
    )
    .map(|(facts, _)| facts)
}

/// Resolves directives in both source heaps after validating resource boundaries.
pub(super) fn read_directives(bytes: &[u8]) -> io::Result<Vec<super::Directive>> {
    let rsrc = Rsrc::parse(bytes).map_err(io::Error::from)?;
    if !rsrc.is_vi() {
        return Ok(Vec::new());
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut directives = Vec::new();
    let mut panel = None;
    let mut panel_targets = std::collections::BTreeSet::new();
    for block in rsrc.blocks() {
        let source = match &block.ident() {
            b"BDHb" => super::SourceHeap::Diagram,
            b"FPHb" => super::SourceHeap::FrontPanel,
            b"BDHP" | b"BDHc" | b"FPHP" | b"FPHc" => {
                return Err(invalid("unsupported heap format for bookmark extraction"));
            }
            _ => continue,
        };
        if !seen.insert(source) {
            return Err(invalid("duplicate source heap for bookmark extraction"));
        }
        let name = source.name();
        let section = block.single_section().map_err(io::Error::from)?;
        let heap = super::heap::read_heap(name, section)?;
        let parsed = super::suppression::parse(&heap, source)
            .map_err(|error| invalid(format!("{name} bookmark: {error}")))?;
        if source == super::SourceHeap::Diagram {
            panel_targets.extend(
                parsed
                    .iter()
                    .filter_map(|directive| directive.object)
                    .filter(|object| object.heap == super::SourceHeap::FrontPanel)
                    .map(|object| object.uid),
            );
        }
        directives.extend(parsed);
        if source == super::SourceHeap::FrontPanel {
            panel = Some(heap);
        }
    }
    if !panel_targets.is_empty() {
        super::suppression::validate_panel_targets(
            panel
                .as_deref()
                .ok_or_else(|| invalid("missing front-panel heap for bookmark target"))?,
            &panel_targets,
        )?;
    }
    Ok(directives)
}

/// Reads scalar path objects from the saved source heaps, not compiled data.
pub(super) fn read_path_values(bytes: &[u8]) -> io::Result<Vec<super::PathValue>> {
    let rsrc = Rsrc::parse(bytes).map_err(io::Error::from)?;
    if !rsrc.is_vi() {
        return Ok(Vec::new());
    }
    let mut paths = Vec::new();
    let mut diagram_seen = false;
    let mut panel_seen = false;
    for block in rsrc.blocks() {
        let is_diagram = match &block.ident() {
            b"BDHb" => {
                if std::mem::replace(&mut diagram_seen, true) {
                    return Err(invalid("duplicate BDHb block diagram"));
                }
                true
            }
            b"FPHb" => {
                if std::mem::replace(&mut panel_seen, true) {
                    return Err(invalid("duplicate FPHb front-panel heap"));
                }
                false
            }
            b"BDHP" | b"BDHc" | b"FPHP" | b"FPHc" => {
                return Err(invalid("unsupported heap format for path usage"));
            }
            _ => continue,
        };
        let section = block.single_section().map_err(io::Error::from)?;
        paths.extend(super::heap::read_paths(section, is_diagram)?);
    }
    if !panel_seen {
        return Err(invalid("missing FPHb front-panel heap for path usage"));
    }
    Ok(paths)
}

/// Reads a VI's saved source topology independently of rule fact extraction.
///
/// `None` means no source diagram is available, not an empty or safe graph.
/// Controls, unsupported heap variants, duplicate heaps and malformed resources
/// return `InvalidData`. Graph issues remain available to the caller.
pub(super) fn read_diagram_graph(bytes: &[u8]) -> io::Result<Option<super::DiagramGraph>> {
    let rsrc = Rsrc::parse(bytes).map_err(io::Error::from)?;
    if !rsrc.is_vi() {
        return Err(invalid("diagram graph requires a VI resource"));
    }
    rsrc.diagram_graph()
        .map_err(|error| invalid(format!("BDHb graph: {error}")))
}

/// Reads static call links; `None` indicates a non-VI resource.
pub(super) fn read_call_links(
    bytes: &[u8],
) -> io::Result<Option<Vec<super::call_links::CallLink>>> {
    let rsrc = Rsrc::parse(bytes).map_err(io::Error::from)?;
    if !rsrc.is_vi() {
        return Ok(None);
    }
    let links = rsrc.single_section(b"LIbd").map_err(io::Error::from)?;
    let Some(links) = links else {
        return Ok(Some(Vec::new()));
    };
    let version = rsrc
        .lvsr()
        .and_then(|lvsr| lvsr.version())
        .map_err(io::Error::from)?;
    if version.major < 14 {
        return Err(invalid(
            "LIbd call analysis requires saved LabVIEW 14.0 or newer",
        ));
    }
    let links = super::call_links::parse(links.raw_data())
        .map_err(|error| invalid(format!("LIbd call links: {error}")))?;
    let mut nodes = std::collections::BTreeSet::new();
    for link in &links {
        for &uid in &link.nodes {
            if !nodes.insert(uid) {
                return Err(invalid("duplicate call-node identity in LIbd"));
            }
        }
    }
    Ok(Some(links))
}

/// Extracts requested VI/control analysis facts and block-diagram bookmarks.
pub(super) fn read_facts_with_options(
    bytes: &[u8],
    options: FactOptions,
) -> io::Result<(FileFacts, Vec<Vec<u8>>)> {
    let rsrc = Rsrc::parse(bytes).map_err(io::Error::from)?;
    let is_vi = rsrc.is_vi();
    let lvsr = rsrc.lvsr().map_err(io::Error::from)?;
    let separate_compiled_code = lvsr.separate_compiled_code();
    let debugging_enabled = is_vi.then(|| lvsr.debugging_enabled());
    let has_breakpoints = is_vi.then(|| lvsr.has_breakpoints());
    let auto_error_handling =
        (is_vi && !lvsr.is_global() && !lvsr.is_polymorphic()).then(|| lvsr.auto_error_handling());

    let file_version = if options.version || options.description || options.default_strings {
        Some(lvsr.version().map_err(io::Error::from)?)
    } else {
        None
    };
    let saved_version = options
        .version
        .then_some(file_version)
        .flatten()
        .map(|version| Version {
            major: version.major,
            minor: version.minor,
        });

    let (bookmarks, terminal_icon_styles, diagram_string_values) = if is_vi {
        if rsrc.block(b"BDHP").map_err(io::Error::from)?.is_some()
            || rsrc.block(b"BDHc").map_err(io::Error::from)?.is_some()
        {
            return Err(invalid(
                "unsupported block diagram heap format for bookmark extraction",
            ));
        }
        if let Some(section) = rsrc.single_section(b"BDHb").map_err(io::Error::from)? {
            let diagram = super::heap::read_bdhb(section, options.default_strings)?;
            (
                diagram.bookmarks,
                Some(diagram.terminal_icon_styles),
                diagram.string_constants,
            )
        } else {
            (Vec::new(), Some(Vec::new()), Vec::new())
        }
    } else {
        (Vec::new(), None, Vec::new())
    };

    let has_password = if options.password && is_vi {
        Some(
            rsrc.bdpw()
                .map_err(io::Error::from)?
                .is_some_and(|bdpw| bdpw.has_password()),
        )
    } else {
        None
    };

    let has_description = if options.description {
        Some(
            rsrc.description()
                .map_err(io::Error::from)?
                .is_some_and(|text| {
                    text.iter()
                        .any(|byte| !byte.is_ascii_whitespace() && *byte != 0xca)
                }),
        )
    } else {
        None
    };

    let linked_library = if options.orphaned_vi && is_vi {
        match rsrc.block(b"LIvi").map_err(io::Error::from)? {
            Some(_) => read_vi_library_link(&rsrc)?,
            None => None,
        }
    } else {
        None
    };

    let connector_pane_pattern = if options.connector_pane_pattern && is_vi {
        rsrc.connector_pane_pattern().map_err(io::Error::from)?
    } else {
        None
    };

    let default_string_values = if options.default_strings && is_vi {
        if rsrc.block(b"FPHP").map_err(io::Error::from)?.is_some()
            || rsrc.block(b"FPHc").map_err(io::Error::from)?.is_some()
        {
            return Err(invalid(
                "unsupported front-panel heap format for default-value extraction",
            ));
        }
        let fphb = rsrc
            .single_section(b"FPHb")
            .map_err(io::Error::from)?
            .ok_or_else(|| invalid("missing FPHb front-panel heap"))?;
        let controls = super::heap::read_fphb(fphb)?;
        if controls.is_empty() {
            Some(Vec::new())
        } else {
            let version = file_version
                .ok_or_else(|| invalid("missing LVSR version for default-value decoding"))?;
            let dthp = rsrc
                .dthp()
                .map_err(io::Error::from)?
                .ok_or_else(|| invalid("missing DTHP heap type slice"))?;
            let types = rsrc
                .vctp()
                .map_err(|error| invalid(format!("VCTP type pool: {error}")))?
                .ok_or_else(|| invalid("missing VCTP consolidated type pool"))?;
            // Controls are independent; the rule intentionally skips values
            // it cannot decode, as specified by decision 0030.
            Some(
                lv_file_format::read_default_strings(&types, dthp, &controls, version)
                    .map_err(io::Error::from)?
                    .values,
            )
        }
    } else {
        None
    };

    Ok((
        FileFacts {
            path_values: None,
            call_inputs: Default::default(),
            separate_compiled_code,
            has_description,
            saved_version,
            debugging_enabled,
            has_breakpoints,
            auto_error_handling,
            has_password,
            linked_library,
            library_members: None,
            orphaned_vi: None,
            has_mutation_history: None,
            terminal_icon_styles,
            connector_pane_pattern,
            default_string_values,
            diagram_string_values: (options.default_strings && is_vi)
                .then_some(diagram_string_values),
        },
        bookmarks,
    ))
}

/// Reads the owning `.lvlib` path from the VI's `VILB` entry in its `LIvi` table.
///
/// Real `LIvi` tables also hold kinds with no dedicated decoder (`VIVI`, `VIPI`),
/// so the table is read in tolerant mode and only the `VILB` objects are used.
/// Zero entries, or one that is not a non-empty relative path, mean no owner;
/// more than one `VILB` entry is ambiguous and is an error.
fn read_vi_library_link(rsrc: &Rsrc<'_>) -> io::Result<Option<PathBuf>> {
    let Some(table) = rsrc
        .link_section(LinkBlock::Vi, LinkParseMode::Tolerant)
        .map_err(|error| invalid(format!("LIvi links: {error}")))?
    else {
        return Err(invalid("missing LIvi section 0"));
    };
    let mut owners = table.objects.iter().filter(|link| &link.ident == b"VILB");
    let Some(owner) = owners.next() else {
        return Ok(None);
    };
    if owners.next().is_some() {
        return Err(invalid("multiple VILB entries in LIvi"));
    }
    if owner.path.kind != PathKind::Relative || owner.path.components.is_empty() {
        return Ok(None);
    }
    // An empty component ascends one level from the VI's folder.
    Ok(Some(
        owner
            .path
            .components
            .iter()
            .map(|component| {
                if component.is_empty() {
                    "..".to_owned()
                } else {
                    super::path_component_text(component)
                }
            })
            .collect(),
    ))
}

/// Returns a bounded byte range, rejecting overflow and truncated resources.
pub(super) fn slice(bytes: &[u8], offset: usize, length: usize) -> io::Result<&[u8]> {
    let end = offset
        .checked_add(length)
        .ok_or_else(|| invalid("RSRC range overflow"))?;
    bytes
        .get(offset..end)
        .ok_or_else(|| invalid("RSRC range is outside its containing region"))
}

/// Reads one big-endian unsigned word as a checked host offset.
pub(super) fn number(bytes: &[u8], offset: usize) -> io::Result<usize> {
    let word = slice(bytes, offset, 4)?;
    usize::try_from(u32::from_be_bytes([word[0], word[1], word[2], word[3]]))
        .map_err(|_| invalid("RSRC offset is too large for this platform"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a synthetic two-block RSRC with an unrelated block before LVSR.
    fn fixture(flags: u32) -> Vec<u8> {
        let data_size = 72;
        let info_offset = 32 + data_size;
        let info_size = 52 + 4 + 24 + 40;
        let mut bytes = vec![0; info_offset + info_size];
        for base in [0, info_offset] {
            bytes[base..base + 16].copy_from_slice(b"RSRC\r\n\0\x03LVINLBVW");
            put(&mut bytes, base + 16, info_offset as u32);
            put(&mut bytes, base + 20, info_size as u32);
            put(&mut bytes, base + 24, 32);
            put(&mut bytes, base + 28, data_size as u32);
        }
        put(&mut bytes, 32, 68);
        put(&mut bytes, 36, 0x15008000);
        put(&mut bytes, 44, flags);
        put(&mut bytes, info_offset + 40, 32);
        put(&mut bytes, info_offset + 44, 52);
        put(&mut bytes, info_offset + 48, info_size as u32);
        let table = info_offset + 52;
        put(&mut bytes, table, 1);
        bytes[table + 4..table + 8].copy_from_slice(b"TEST");
        put(&mut bytes, table + 12, 28);
        bytes[table + 16..table + 20].copy_from_slice(b"LVSR");
        put(&mut bytes, table + 24, 48);
        put(&mut bytes, table + 48 + 4, u32::MAX);
        bytes
    }

    fn fixture_with_bdpw(hashes: &[u8]) -> Vec<u8> {
        let data_size = 72 + 4 + hashes.len();
        let info_offset = 32 + data_size;
        let info_size = 52 + 4 + 24 + 40;
        let mut bytes = vec![0; info_offset + info_size];
        for base in [0, info_offset] {
            bytes[base..base + 16].copy_from_slice(b"RSRC\r\n\0\x03LVINLBVW");
            put(&mut bytes, base + 16, info_offset as u32);
            put(&mut bytes, base + 20, info_size as u32);
            put(&mut bytes, base + 24, 32);
            put(&mut bytes, base + 28, data_size as u32);
        }
        put(&mut bytes, 32, 68);
        put(&mut bytes, 36, 0x15008000);
        put(&mut bytes, 44, 1 << 10);
        let bdpw_record = 32 + 72;
        put(&mut bytes, bdpw_record, hashes.len() as u32);
        bytes[bdpw_record + 4..bdpw_record + 4 + hashes.len()].copy_from_slice(hashes);

        put(&mut bytes, info_offset + 40, 32);
        put(&mut bytes, info_offset + 44, 52);
        put(&mut bytes, info_offset + 48, info_size as u32);
        let table = info_offset + 52;
        put(&mut bytes, table, 1);
        bytes[table + 4..table + 8].copy_from_slice(b"LVSR");
        put(&mut bytes, table + 12, 28);
        bytes[table + 16..table + 20].copy_from_slice(b"BDPW");
        put(&mut bytes, table + 24, 48);
        put(&mut bytes, table + 40 + 4, u32::MAX);
        put(&mut bytes, table + 48 + 4, u32::MAX);
        put(&mut bytes, table + 48 + 12, 72);
        bytes
    }

    /// Adds a format-4+ STRG section containing its first string.
    fn fixture_with_strg(flags: u32, description: &[u8]) -> Vec<u8> {
        let strg_payload_size = 4 + description.len();
        let data_size = 72 + 4 + strg_payload_size;
        let info_size = 52 + 4 + 36 + 60;
        let info_offset = 32 + data_size;
        let mut bytes = vec![0; info_offset + info_size];
        for base in [0, info_offset] {
            bytes[base..base + 16].copy_from_slice(b"RSRC\r\n\0\x03LVINLBVW");
            put(&mut bytes, base + 16, info_offset as u32);
            put(&mut bytes, base + 20, info_size as u32);
            put(&mut bytes, base + 24, 32);
            put(&mut bytes, base + 28, data_size as u32);
        }
        put(&mut bytes, 32, 68);
        put(&mut bytes, 36, 0x20008000);
        put(&mut bytes, 44, flags);
        let strg_record = 32 + 72;
        put(&mut bytes, strg_record, strg_payload_size as u32);
        put(&mut bytes, strg_record + 4, description.len() as u32);
        bytes[strg_record + 8..strg_record + 8 + description.len()].copy_from_slice(description);

        put(&mut bytes, info_offset + 40, 32);
        put(&mut bytes, info_offset + 44, 52);
        put(&mut bytes, info_offset + 48, info_size as u32);
        let table = info_offset + 52;
        put(&mut bytes, table, 2);
        bytes[table + 4..table + 8].copy_from_slice(b"TEST");
        put(&mut bytes, table + 12, 40);
        bytes[table + 16..table + 20].copy_from_slice(b"LVSR");
        put(&mut bytes, table + 24, 60);
        bytes[table + 28..table + 32].copy_from_slice(b"STRG");
        put(&mut bytes, table + 36, 80);
        for section in [table + 40, table + 60, table + 80] {
            put(&mut bytes, section + 4, u32::MAX);
        }
        put(&mut bytes, table + 92, 72);
        bytes
    }

    fn fixture_with_default_strings(diagram_value: Option<&[u8]>) -> Vec<u8> {
        fn node(heap: &mut Vec<u8>, tag: i32, scope: u8, class: Option<i16>, content: &[u8]) {
            let tag = (tag + 31) as u16;
            let size = if content.is_empty() { 0 } else { 6 };
            heap.push(
                (size << 5) | (u8::from(class.is_some()) << 4) | (scope << 2) | (tag >> 8) as u8,
            );
            heap.push(tag as u8);
            if let Some(class) = class {
                heap.extend_from_slice(&[1, 0xfe]);
                heap.extend_from_slice(&class.to_be_bytes());
            }
            if !content.is_empty() {
                heap.push(content.len() as u8);
                heap.extend_from_slice(content);
            }
        }
        let mut vi_payload = vec![0; 68];
        vi_payload[..4].copy_from_slice(&0x1400_8000u32.to_be_bytes());
        let vctp_payload = {
            let mut payload = 1u32.to_be_bytes().to_vec();
            payload.extend_from_slice(&[0, 8, 0, 0x30, 0xff, 0xff, 0xff, 0xff]);
            payload.extend_from_slice(&[0, 1, 0, 0]);
            payload
        };
        let mut heap = Vec::new();
        node(&mut heap, -6, 0, Some(18), &[]);
        node(&mut heap, 283, 1, None, &[1]);
        node(&mut heap, 52, 0, Some(81), &[]);
        node(&mut heap, 194, 0, None, &[]);
        node(&mut heap, -6, 0, Some(10), &[]);
        node(&mut heap, 192, 1, None, &[16]);
        node(&mut heap, 270, 0, Some(1), &[]);
        node(&mut heap, 3, 1, None, b"Password");
        node(&mut heap, 270, 2, None, &[]);
        node(&mut heap, -6, 2, None, &[]);
        node(&mut heap, 194, 2, None, &[]);
        node(&mut heap, 52, 2, None, &[]);
        node(&mut heap, 571, 1, None, b"\0\0\0\x08hunter22");
        node(&mut heap, -6, 2, None, &[]);
        let mut fphb_payload = (heap.len() as u32).to_be_bytes().to_vec();
        fphb_payload.extend_from_slice(&heap);
        let mut heap = Vec::new();
        node(&mut heap, -7, 0, Some(27), &[]);
        node(&mut heap, 48, 0, Some(19), &[]);
        node(&mut heap, 52, 0, Some(81), &[]);
        node(&mut heap, 194, 0, None, &[]);
        node(&mut heap, -6, 0, Some(10), &[]);
        node(&mut heap, 192, 1, None, &[16]);
        node(&mut heap, 270, 0, Some(1), &[]);
        node(&mut heap, 3, 1, None, b"API Key");
        node(&mut heap, 270, 2, None, &[]);
        node(&mut heap, -6, 2, None, &[]);
        node(&mut heap, 194, 2, None, &[]);
        node(&mut heap, 52, 2, None, &[]);
        if let Some(value) = diagram_value {
            node(&mut heap, 589, 1, None, value);
        }
        node(&mut heap, 48, 2, None, &[]);
        node(&mut heap, -7, 2, None, &[]);
        let mut bdhb_payload = (heap.len() as u32).to_be_bytes().to_vec();
        bdhb_payload.extend_from_slice(&heap);
        let mut dthp_payload = vec![0, 1, 0, 1];
        let records = [
            {
                let mut record = (vi_payload.len() as u32).to_be_bytes().to_vec();
                record.append(&mut vi_payload);
                record
            },
            {
                let coded = zlib_coded(&fphb_payload);
                let mut record = (coded.len() as u32).to_be_bytes().to_vec();
                record.extend_from_slice(&coded);
                record
            },
            {
                let mut record = (dthp_payload.len() as u32).to_be_bytes().to_vec();
                record.append(&mut dthp_payload);
                record
            },
            {
                let coded = zlib_coded(&vctp_payload);
                let mut record = (coded.len() as u32).to_be_bytes().to_vec();
                record.extend_from_slice(&coded);
                record
            },
            {
                let coded = zlib_coded(&bdhb_payload);
                let mut record = (coded.len() as u32).to_be_bytes().to_vec();
                record.extend_from_slice(&coded);
                record
            },
        ];
        let mut data = Vec::new();
        let mut data_offsets = Vec::new();
        for record in records {
            data_offsets.push(data.len());
            data.extend_from_slice(&record);
        }

        let table_header_size = 52;
        let block_count = 5;
        let table_size = 4 + 12 * block_count + 20 * block_count;
        let info_size = table_header_size + table_size;
        let info_offset = 32 + data.len();
        let mut bytes = vec![0; info_offset + info_size];
        for base in [0, info_offset] {
            bytes[base..base + 16].copy_from_slice(b"RSRC\r\n\0\x03LVINLBVW");
            put(&mut bytes, base + 16, info_offset as u32);
            put(&mut bytes, base + 20, info_size as u32);
            put(&mut bytes, base + 24, 32);
            put(&mut bytes, base + 28, data.len() as u32);
        }
        bytes[32..32 + data.len()].copy_from_slice(&data);
        put(&mut bytes, info_offset + 40, 32);
        put(&mut bytes, info_offset + 44, table_header_size as u32);
        put(&mut bytes, info_offset + 48, info_size as u32);
        let table = info_offset + table_header_size;
        put(&mut bytes, table, (block_count - 1) as u32);
        let names = [b"LVSR", b"FPHb", b"DTHP", b"VCTP", b"BDHb"];
        for index in 0..block_count {
            let block = table + 4 + 12 * index;
            bytes[block..block + 4].copy_from_slice(names[index]);
            put(
                &mut bytes,
                block + 8,
                (4 + 12 * block_count + 20 * index) as u32,
            );
            let section = table + 4 + 12 * block_count + 20 * index;
            put(&mut bytes, section + 12, data_offsets[index] as u32);
        }
        bytes
    }

    /// Zlib-codes a payload the way `BLOCK_CODING.ZLIB` sections are stored:
    /// a 4-byte decompressed length, then a raw zlib stream.
    fn zlib_coded(payload: &[u8]) -> Vec<u8> {
        use flate2::Compression;
        use flate2::write::ZlibEncoder;
        use std::io::Write;

        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(payload).unwrap();
        let compressed = encoder.finish().unwrap();
        let mut coded = (payload.len() as u32).to_be_bytes().to_vec();
        coded.extend_from_slice(&compressed);
        coded
    }

    /// Builds a one-entry VCTP payload (flat `Function` TypeDesc, then a
    /// one-entry top-level list) carrying the given raw connector pane pattern.
    fn connector_pane_vctp_payload(pattern: u16) -> Vec<u8> {
        let mut function_body = 0u16.to_be_bytes().to_vec(); // zero clients
        function_body.extend_from_slice(&0u16.to_be_bytes()); // fflags
        function_body.extend_from_slice(&pattern.to_be_bytes());

        let mut entry = ((4 + function_body.len()) as u16).to_be_bytes().to_vec();
        entry.push(0); // flags
        entry.push(0xF0); // TD_FULL_TYPE::Function
        entry.extend_from_slice(&function_body);

        let mut payload = 1u32.to_be_bytes().to_vec(); // one flat TypeDesc
        payload.extend_from_slice(&entry);
        payload.extend_from_slice(&1u16.to_be_bytes()); // one top-level entry
        payload.extend_from_slice(&0u16.to_be_bytes()); // -> FlatTypeID 0
        payload
    }

    /// Builds a VI/control RSRC with an `LVSR` block and, after it, `CONP`
    /// (pointing at type index 1) and `VCTP` blocks describing one connector
    /// pane pattern.
    fn fixture_with_connector_pane(pattern: u16) -> Vec<u8> {
        let conp_payload = 1u16.to_be_bytes();
        let vctp_coded = zlib_coded(&connector_pane_vctp_payload(pattern));

        let conp_data_offset = 72;
        let vctp_data_offset = conp_data_offset + 4 + conp_payload.len();
        let data_size = vctp_data_offset + 4 + vctp_coded.len();
        let info_size = 52 + 4 + 36 + 60;
        let info_offset = 32 + data_size;
        let mut bytes = vec![0; info_offset + info_size];
        for base in [0, info_offset] {
            bytes[base..base + 16].copy_from_slice(b"RSRC\r\n\0\x03LVINLBVW");
            put(&mut bytes, base + 16, info_offset as u32);
            put(&mut bytes, base + 20, info_size as u32);
            put(&mut bytes, base + 24, 32);
            put(&mut bytes, base + 28, data_size as u32);
        }
        put(&mut bytes, 32, 68);
        put(&mut bytes, 36, 0x20008000);

        let conp_abs = 32 + conp_data_offset;
        put(&mut bytes, conp_abs, conp_payload.len() as u32);
        bytes[conp_abs + 4..conp_abs + 4 + conp_payload.len()].copy_from_slice(&conp_payload);

        let vctp_abs = 32 + vctp_data_offset;
        put(&mut bytes, vctp_abs, vctp_coded.len() as u32);
        bytes[vctp_abs + 4..vctp_abs + 4 + vctp_coded.len()].copy_from_slice(&vctp_coded);

        put(&mut bytes, info_offset + 40, 32);
        put(&mut bytes, info_offset + 44, 52);
        put(&mut bytes, info_offset + 48, info_size as u32);
        let table = info_offset + 52;
        put(&mut bytes, table, 2);
        bytes[table + 4..table + 8].copy_from_slice(b"LVSR");
        put(&mut bytes, table + 12, 40);
        bytes[table + 16..table + 20].copy_from_slice(b"CONP");
        put(&mut bytes, table + 24, 60);
        bytes[table + 28..table + 32].copy_from_slice(b"VCTP");
        put(&mut bytes, table + 36, 80);
        put(&mut bytes, table + 60 + 12, conp_data_offset as u32);
        put(&mut bytes, table + 80 + 12, vctp_data_offset as u32);
        bytes
    }

    fn put(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
    }

    #[test]
    fn reads_the_flag_not_the_presence_of_compiled_blocks() {
        for flags in [0, 1 << 9, 1 << 10, u32::MAX] {
            assert_eq!(
                read_facts(&fixture(flags), true, false)
                    .unwrap()
                    .separate_compiled_code,
                flags & (1 << 10) != 0
            );
        }
        for extension in ["vi", "VIT", "vim", "ctl"] {
            assert!(
                super::super::read_facts(
                    std::path::Path::new(&format!("file.{extension}")),
                    &fixture(1 << 10),
                    true,
                    false,
                    false,
                )
                .unwrap()
                .separate_compiled_code
            );
        }
    }

    #[test]
    fn reads_vi_control_and_template_resource_types() {
        for kind in [b"LVIN", b"LVCC", b"sVIN", b"sVCC"] {
            let mut bytes = fixture(1 << 10);
            for offset in [8, 104 + 8] {
                bytes[offset..offset + 4].copy_from_slice(kind);
            }
            assert!(
                read_facts(&bytes, true, false)
                    .unwrap()
                    .separate_compiled_code
            );
        }
    }

    #[test]
    fn reads_debug_capable_bit_without_conflating_other_instrument_state_bits() {
        for (state, expected) in [
            (0, false),
            (1 << 9, true),
            (1 << 30, false),
            (0x40000200, true),
            (!(1 << 9), false),
        ] {
            for kind in [b"LVIN", b"sVIN", b"LVCC", b"sVCC"] {
                let mut bytes = fixture(1 << 10);
                put(&mut bytes, 36 + 24, state);
                for offset in [8, 104 + 8] {
                    bytes[offset..offset + 4].copy_from_slice(kind);
                }
                assert_eq!(
                    read_facts(&bytes, false, false).unwrap().debugging_enabled,
                    matches!(kind, b"LVIN" | b"sVIN").then_some(expected),
                    "{kind:?}, {state:#x}"
                );
            }
        }
    }

    #[test]
    fn reads_breakpoints_set_flag_without_conflating_other_instrument_state_bits() {
        for (state, expected) in [
            (0, false),
            (1 << 9, false),
            (0x2000_0000, true),
            (0x4000_0000, false),
        ] {
            for kind in [b"LVIN", b"sVIN", b"LVCC", b"sVCC"] {
                let mut bytes = fixture(1 << 10);
                put(&mut bytes, 36 + 24, state);
                for offset in [8, 104 + 8] {
                    bytes[offset..offset + 4].copy_from_slice(kind);
                }
                assert_eq!(
                    read_facts(&bytes, false, false).unwrap().has_breakpoints,
                    matches!(kind, b"LVIN" | b"sVIN").then_some(expected),
                    "{kind:?}, {state:#x}"
                );
            }
        }
    }

    #[test]
    fn reads_auto_error_handling_flag_only_for_vi_resources() {
        for (flags, expected) in [(0, false), (1 << 10, false), (0x2000_0000, true)] {
            for kind in [b"LVIN", b"sVIN", b"LVCC", b"sVCC"] {
                let mut bytes = fixture(flags);
                for offset in [8, 104 + 8] {
                    bytes[offset..offset + 4].copy_from_slice(kind);
                }
                assert_eq!(
                    read_facts(&bytes, false, false)
                        .unwrap()
                        .auto_error_handling,
                    matches!(kind, b"LVIN" | b"sVIN").then_some(expected),
                    "{kind:?}, {flags:#x}"
                );
            }
        }
    }

    #[test]
    fn skips_auto_error_handling_for_global_and_polymorphic_vi_types() {
        for vi_type in [0_u16, 1, 2, 4, 11, 12] {
            for enabled in [false, true] {
                let mut bytes = fixture(if enabled { 0x2000_0000 } else { 0 });
                bytes[36 + 34..36 + 36].copy_from_slice(&vi_type.to_be_bytes());
                assert_eq!(
                    read_facts(&bytes, false, false)
                        .unwrap()
                        .auto_error_handling,
                    (!matches!(vi_type, 4 | 11)).then_some(enabled),
                    "VI type {vi_type}, enabled {enabled}"
                );
            }
        }
    }

    #[test]
    fn reads_password_presence_from_bdpw_hashes_only_for_vi_resources() {
        let empty_password_hash = [
            0xd4, 0x1d, 0x8c, 0xd9, 0x8f, 0x00, 0xb2, 0x04, 0xe9, 0x80, 0x09, 0x98, 0xec, 0xf8,
            0x42, 0x7e,
        ];
        let password_hash = [0x01; 16];
        assert_eq!(
            read_facts_with_password(&fixture(0), false, false, true)
                .unwrap()
                .has_password,
            Some(false)
        );
        assert_eq!(
            read_facts_with_password(&fixture_with_bdpw(&empty_password_hash), false, false, true)
                .unwrap()
                .has_password,
            Some(false)
        );
        assert_eq!(
            read_facts_with_password(&fixture_with_bdpw(&password_hash), false, false, true)
                .unwrap()
                .has_password,
            Some(true)
        );

        for kind in [b"LVIN", b"sVIN", b"LVCC", b"sVCC"] {
            let mut bytes = fixture_with_bdpw(&password_hash);
            for offset in [8, 124 + 8] {
                bytes[offset..offset + 4].copy_from_slice(kind);
            }
            assert_eq!(
                read_facts_with_password(&bytes, false, false, true)
                    .unwrap()
                    .has_password,
                matches!(kind, b"LVIN" | b"sVIN").then_some(true),
                "{kind:?}"
            );
        }
    }

    #[test]
    fn rejects_malformed_bdpw_only_when_password_check_is_requested() {
        let malformed = fixture_with_bdpw(&[0x01; 15]);
        assert!(read_facts_with_password(&malformed, false, false, true).is_err());
        assert!(read_facts_with_password(&malformed, false, false, false).is_ok());
    }

    #[test]
    fn rejects_every_truncated_prefix_without_panicking() {
        let bytes = fixture(1 << 10);
        for length in 0..bytes.len() {
            assert!(read_facts(&bytes[..length], true, false).is_err());
        }
    }

    #[test]
    fn rejects_missing_ambiguous_and_invalid_resource_records() {
        let original = fixture(1 << 10);
        let table = 104 + 52;
        for (offset, value) in [
            (16, u32::MAX),
            (20, 1),
            (24, 0),
            (28, u32::MAX),
            (104 + 16, 0),
            (104 + 44, u32::MAX),
            (table, u32::MAX),
            (table + 16, u32::from_be_bytes(*b"NONE")),
            (table + 4, u32::from_be_bytes(*b"LVSR")),
            (table + 20, 1),
            (table + 24, 0),
            (table + 48, 1),
            (table + 60, u32::MAX),
            (32, 11),
            (32, u32::MAX),
        ] {
            let mut bytes = original.clone();
            put(&mut bytes, offset, value);
            assert!(read_facts(&bytes, true, false).is_err(), "offset {offset}");
        }
        let mut unsupported = original;
        unsupported[7] = 2;
        assert!(read_facts(&unsupported, true, false).is_err());
    }

    #[test]
    fn reads_version_digits_from_the_save_record() {
        for (word, expected) in [
            (
                0x19008000,
                Version {
                    major: 19,
                    minor: 0,
                },
            ),
            (
                0x20008000,
                Version {
                    major: 20,
                    minor: 0,
                },
            ),
            (
                0x21318000,
                Version {
                    major: 21,
                    minor: 3,
                },
            ),
        ] {
            let mut bytes = fixture(0);
            put(&mut bytes, 36, word);
            assert_eq!(
                read_facts(&bytes, true, false).unwrap().saved_version,
                Some(expected)
            );
        }
        let mut bytes = fixture(0);
        put(&mut bytes, 36, 0x2a008000);
        assert!(read_facts(&bytes, true, false).is_err());
        assert!(read_facts(&bytes, false, false).is_ok());
    }

    #[test]
    fn reads_vi_description_from_the_first_strg_string() {
        assert_eq!(
            read_facts(&fixture_with_strg(0, b"VI description"), false, true)
                .unwrap()
                .has_description,
            Some(true)
        );
        for description in [b"".as_slice(), b" \t\r\n", b"\xca"] {
            assert_eq!(
                read_facts(&fixture_with_strg(0, description), false, true)
                    .unwrap()
                    .has_description,
                Some(false)
            );
        }
        assert_eq!(
            read_facts(&fixture(0), false, true)
                .unwrap()
                .has_description,
            Some(false)
        );
    }

    #[test]
    fn rejects_malformed_strg_but_skips_it_when_the_rule_is_inactive() {
        let mut bytes = fixture_with_strg(0, b"description");
        let description_length = 32 + 72 + 4;
        put(&mut bytes, description_length, u32::MAX);
        assert!(read_facts(&bytes, false, true).is_err());
        assert_eq!(
            read_facts(&bytes, false, false).unwrap().has_description,
            None
        );
    }

    /// Encodes one `LIvi` link object: marker, ident, empty name, PTH0, flags, tail.
    fn link_object(ident: &[u8; 4], path_kind: u16, parts: &[&str], tail: &[u8]) -> Vec<u8> {
        let mut object = 2u16.to_be_bytes().to_vec();
        object.extend_from_slice(ident);
        object.extend_from_slice(&0u32.to_be_bytes());
        object.extend_from_slice(b"PTH0");
        let size: usize = parts.iter().map(|part| 1 + part.len()).sum();
        object.extend_from_slice(&u32::try_from(4 + size).unwrap().to_be_bytes());
        object.extend_from_slice(&path_kind.to_be_bytes());
        object.extend_from_slice(&u16::try_from(parts.len()).unwrap().to_be_bytes());
        for part in parts {
            object.push(u8::try_from(part.len()).unwrap());
            object.extend_from_slice(part.as_bytes());
        }
        object.extend_from_slice(&2u32.to_be_bytes());
        object.extend_from_slice(tail);
        object
    }

    /// Wraps link objects in the list grammar of a version-14-and-newer table.
    fn link_table(objects: &[Vec<u8>]) -> Vec<u8> {
        let mut table = 1u16.to_be_bytes().to_vec();
        table.extend_from_slice(b"LVIN");
        table.extend_from_slice(&u32::try_from(objects.len()).unwrap().to_be_bytes());
        for (index, object) in objects.iter().enumerate() {
            // Idents are 4-byte aligned within the section, so an object followed
            // by another must be a multiple of four bytes long.
            if index + 1 < objects.len() {
                assert_eq!(object.len() % 4, 0, "fixture object breaks ident alignment");
            }
            table.extend_from_slice(object);
        }
        table.extend_from_slice(&3u16.to_be_bytes());
        table
    }

    fn linked_library(link_section: &[u8]) -> io::Result<Option<PathBuf>> {
        let bytes = crate::test_support::vi_with_link_section(link_section);
        super::super::read_facts_with_options(
            std::path::Path::new("member.vi"),
            &bytes,
            FactOptions {
                orphaned_vi: true,
                ..Default::default()
            },
        )
        .map(|facts| facts.0.linked_library)
    }

    #[test]
    fn finds_the_owning_library_beside_link_kinds_without_a_decoder() {
        // The VIVI tail is opaque; the tolerant scan must stop at the next object.
        let table = link_table(&[
            link_object(b"VIVI", 0, &["a"], &[0; 4]),
            link_object(b"VILB", 1, &["", "Owner.lvlib"], &[]),
        ]);
        assert_eq!(
            linked_library(&table).unwrap(),
            Some(PathBuf::from("..").join("Owner.lvlib"))
        );
    }

    #[test]
    fn ignores_absolute_or_empty_owner_paths_and_tables_without_an_owner() {
        for table in [
            link_table(&[link_object(b"VILB", 0, &["C:", "Owner.lvlib"], &[])]),
            link_table(&[link_object(b"VILB", 1, &[], &[])]),
            link_table(&[]),
        ] {
            assert_eq!(linked_library(&table).unwrap(), None);
        }
    }

    #[test]
    fn rejects_ambiguous_or_malformed_owner_tables() {
        let owner = || link_object(b"VILB", 1, &["", "Owner1.lvlib"], &[]);
        let error = linked_library(&link_table(&[owner(), owner()])).unwrap_err();
        assert!(error.to_string().contains("multiple VILB"), "{error}");
        let mut truncated = link_table(&[owner()]);
        truncated.truncate(truncated.len() - 6);
        assert!(linked_library(&truncated).is_err());
    }

    #[test]
    fn reads_relative_owning_library_from_the_vi_link_table() {
        let orphaned_options = FactOptions {
            orphaned_vi: true,
            ..Default::default()
        };
        let facts = super::super::read_facts_with_options(
            std::path::Path::new("orphan-vi.vi"),
            &crate::test_support::vi_with_library_link("orphaned-example.lvlib"),
            orphaned_options,
        )
        .unwrap();
        assert_eq!(
            facts.0.linked_library,
            Some(PathBuf::from("..").join("orphaned-example.lvlib"))
        );
        assert_eq!(
            super::super::read_facts_with_options(
                std::path::Path::new("ordinary.vi"),
                &fixture(1 << 10),
                orphaned_options,
            )
            .unwrap()
            .0
            .linked_library,
            None
        );
    }

    #[test]
    fn reads_connector_pane_pattern_only_when_requested_and_only_for_vi_resources() {
        let bytes = fixture_with_connector_pane(0x78); // conId 4815, pattern index 15
        assert_eq!(
            read_facts_with_connector_pane_pattern(&bytes, true)
                .unwrap()
                .connector_pane_pattern,
            Some(15)
        );
        assert_eq!(
            read_facts_with_connector_pane_pattern(&bytes, false)
                .unwrap()
                .connector_pane_pattern,
            None
        );
        let mut control_bytes = bytes;
        let info_offset = u32::from_be_bytes(control_bytes[16..20].try_into().unwrap()) as usize;
        for offset in [8, info_offset + 8] {
            control_bytes[offset..offset + 4].copy_from_slice(b"LVCC");
        }
        assert_eq!(
            read_facts_with_connector_pane_pattern(&control_bytes, true)
                .unwrap()
                .connector_pane_pattern,
            None
        );
    }

    #[test]
    fn rejects_missing_connector_pane_blocks_only_when_requested() {
        let bytes = fixture(1 << 10);
        assert!(read_facts_with_connector_pane_pattern(&bytes, true).is_err());
        assert!(read_facts_with_connector_pane_pattern(&bytes, false).is_ok());
    }

    #[test]
    fn rejects_duplicate_connector_pane_blocks() {
        let mut bytes = fixture_with_connector_pane(0x08);
        let info_offset = u32::from_be_bytes(bytes[16..20].try_into().unwrap()) as usize;
        let table = info_offset + 52;
        bytes[table + 28..table + 32].copy_from_slice(b"CONP");
        assert!(read_facts_with_connector_pane_pattern(&bytes, true).is_err());
    }

    #[test]
    fn reads_default_strings_only_when_requested() {
        let bytes = fixture_with_default_strings(Some(b"\0\0\0\x08abc12345"));
        assert!(
            super::super::read_facts_with_options(
                std::path::Path::new("ordinary.vi"),
                &bytes,
                FactOptions::default(),
            )
            .is_ok()
        );
        let facts = super::super::read_facts_with_options(
            std::path::Path::new("defaults.vi"),
            &bytes,
            FactOptions {
                default_strings: true,
                ..Default::default()
            },
        )
        .unwrap()
        .0;
        assert_eq!(
            facts.default_string_values,
            Some(vec![super::super::DefaultStringValue {
                object: None,
                type_index: 1,
                field_path: Vec::new(),
                labels: vec![b"Password".to_vec()],
                bytes: b"hunter22".to_vec(),
            }])
        );
        assert_eq!(
            facts.diagram_string_values,
            Some(vec![super::super::DiagramStringConstant {
                object: None,
                label: Some(b"API Key".to_vec()),
                bytes: b"abc12345".to_vec(),
            }])
        );
        let finding = crate::rules::sast::BUILT_INS[0]
            .check(&facts, None)
            .unwrap();
        assert!(finding.contains("\"Password\" (credential-named control)"));
        assert!(finding.contains("and 1 other value"));
        assert!(!finding.contains("hunter22"));
        assert!(!finding.contains("abc12345"));
        assert!(
            super::super::read_facts_with_options(
                std::path::Path::new("ordinary.vi"),
                &fixture(0),
                FactOptions::default(),
            )
            .unwrap()
            .0
            .default_string_values
            .is_none()
        );
    }

    #[test]
    fn invalid_diagram_constant_is_an_error_only_when_requested() {
        let bytes = fixture_with_default_strings(None);
        let read = |requested| {
            super::super::read_facts_with_options(
                std::path::Path::new("defaults.vi"),
                &bytes,
                FactOptions {
                    default_strings: requested,
                    ..Default::default()
                },
            )
        };
        assert!(read(false).is_ok());
        let error = read(true).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("string constant has no ConstValue")
        );
    }

    #[test]
    fn round_trips_every_real_binary_fixture_losslessly() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("fixtures");
        let files = crate::scan::discover_files(&root, &[]).unwrap();
        let mut checked = 0usize;
        let mut blocks_removed = 0usize;
        let mut password_blocks = 0usize;
        let mut source_only_true = 0usize;
        let mut source_only_false = 0usize;
        let mut source_only_reinserted = 0usize;
        let mut stale_hash_2 = 0usize;
        for path in files {
            let Some(ext) = path.extension().and_then(|value| value.to_str()) else {
                continue;
            };
            if !["vi", "vit", "vim", "ctl"]
                .iter()
                .any(|candidate| ext.eq_ignore_ascii_case(candidate))
            {
                continue;
            }
            let bytes = std::fs::read(root.join(&path)).unwrap();
            let parsed = lv_file_format::Rsrc::parse(&bytes)
                .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
            let original_sections: Vec<([u8; 4], u32, Vec<u8>)> = parsed
                .blocks()
                .flat_map(|block| {
                    block.sections().map(|section| {
                        (
                            section.ident(),
                            section.index(),
                            section.raw_data().to_vec(),
                        )
                    })
                })
                .collect();
            let owned = parsed.into_owned();
            assert_eq!(
                owned.write().unwrap(),
                bytes,
                "untouched write mismatch for {}",
                path.display()
            );
            let repacked = owned
                .write_repacked()
                .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
            let reparsed = lv_file_format::Rsrc::parse(&repacked)
                .unwrap_or_else(|error| panic!("{}: reparse failed: {error}", path.display()));
            let reparsed_sections: Vec<([u8; 4], u32, Vec<u8>)> = reparsed
                .blocks()
                .flat_map(|block| {
                    block.sections().map(|section| {
                        (
                            section.ident(),
                            section.index(),
                            section.raw_data().to_vec(),
                        )
                    })
                })
                .collect();
            assert_eq!(
                reparsed_sections,
                original_sections,
                "repacked section content mismatch for {}",
                path.display()
            );
            let version = reparsed.lvsr().unwrap().version().unwrap();
            for block_kind in [
                lv_file_format::LinkBlock::Vi,
                lv_file_format::LinkBlock::BlockDiagram,
            ] {
                if let Some(section) = reparsed.section(&block_kind.ident(), 0).unwrap() {
                    let parsed_links = lv_file_format::LinkSection::parse(
                        section.raw_data(),
                        version,
                        lv_file_format::LinkParseMode::Tolerant,
                    )
                    .unwrap_or_else(|error| {
                        panic!(
                            "{} {:?} link parse failed: {error}",
                            path.display(),
                            block_kind
                        )
                    });
                    let rewritten_links = parsed_links.write(version).unwrap();
                    assert_eq!(
                        rewritten_links,
                        section.raw_data(),
                        "{} {:?} link round-trip mismatch",
                        path.display(),
                        block_kind
                    );
                }
            }
            // Block-list edits as an editing tool performs them, on a real file:
            // drop blocks (stand-ins for compiled code), add one, and check that
            // everything else survives and the result parses again.
            let removable = [*b"VICD", *b"DFDS", *b"TM80"];
            let mut edited = lv_file_format::OwnedRsrc::parse(&bytes).unwrap();
            let removed = edited
                .remove_blocks(&removable)
                .unwrap_or_else(|error| panic!("{}: remove_blocks: {error}", path.display()));
            edited
                .add_block(*b"ZZZZ", vec![1, 2, 3])
                .unwrap_or_else(|error| panic!("{}: add_block: {error}", path.display()));
            let edited_bytes = edited.write().unwrap();
            let reparsed = lv_file_format::Rsrc::parse(&edited_bytes)
                .unwrap_or_else(|error| panic!("{}: edited file: {error}", path.display()));
            let expected = original_sections
                .iter()
                .filter(|(ident, _, _)| !removable.contains(ident))
                .count();
            blocks_removed += removed;
            assert_eq!(
                original_sections.len() - expected,
                removed,
                "{}",
                path.display()
            );
            for (ident, index, data) in &original_sections {
                let found = reparsed.section(ident, *index).unwrap();
                if removable.contains(ident) {
                    assert!(found.is_none(), "{} kept {ident:?}", path.display());
                } else {
                    assert_eq!(
                        found.map(|section| section.raw_data()),
                        Some(data.as_slice()),
                        "{} changed {ident:?}",
                        path.display()
                    );
                }
            }
            assert_eq!(
                reparsed
                    .single_section(b"ZZZZ")
                    .unwrap()
                    .unwrap()
                    .raw_data(),
                [1, 2, 3]
            );
            // VITS source-only tag (decision 0050, Part 2). Every fixture holds the
            // tag, true in most and false in `embedded.vi`, so this is the real-file
            // test of both encodings. A false tag is set true and cleared again, which
            // must restore the block. A true tag is stripped and re-added, which must
            // give back the block when the tag was first.
            let tag = lv_file_format::SOURCE_ONLY_TAG;
            let original_vits = lv_file_format::OwnedRsrc::parse(&bytes)
                .unwrap()
                .section(b"VITS", 0)
                .unwrap()
                .data()
                .to_vec();
            let mut tagged = lv_file_format::OwnedRsrc::parse(&bytes).unwrap();
            let held_true = !tagged
                .set_vi_tag(tag, true)
                .unwrap_or_else(|error| panic!("{}: VITS tag: {error}", path.display()));
            if held_true {
                source_only_true += 1;
                // Name length, name, variant length (version word and 17-byte record).
                let entry_length = 4 + tag.len() + 4 + 4 + 17;
                let first_and_sized = original_vits.get(4..8) == Some(&[0, 0, 0, 20][..])
                    && original_vits.get(8..8 + tag.len()) == Some(tag)
                    && original_vits.get(8 + tag.len()..12 + tag.len()) == Some(&[0, 0, 0, 21][..]);
                if first_and_sized {
                    let count = u32::from_be_bytes(original_vits[..4].try_into().unwrap());
                    let mut stripped = (count - 1).to_be_bytes().to_vec();
                    stripped.extend_from_slice(&original_vits[4 + entry_length..]);
                    let mut rsrc = lv_file_format::OwnedRsrc::parse(&bytes).unwrap();
                    rsrc.section_mut(b"VITS", 0).unwrap().set_data(stripped);
                    assert!(rsrc.set_vi_tag(tag, true).unwrap(), "{}", path.display());
                    assert_eq!(
                        rsrc.section(b"VITS", 0).unwrap().data(),
                        original_vits.as_slice(),
                        "{} reinserted tag differs",
                        path.display()
                    );
                    source_only_reinserted += 1;
                }
            } else {
                source_only_false += 1;
                assert!(tagged.set_vi_tag(tag, false).unwrap(), "{}", path.display());
                assert_eq!(
                    tagged.section(b"VITS", 0).unwrap().data(),
                    original_vits.as_slice(),
                    "{} clearing the tag did not restore the block",
                    path.display()
                );
            }
            // BDPW integrity hashes: the stored values of a LabVIEW-saved file must
            // verify against the documented formulas, and recomputing them after
            // an LVSR edit must verify again on the written file. One fixture had
            // its heap text edited outside LabVIEW (decision 0050), which leaves
            // `hash_2` stale; it must be refused, not repaired.
            let mut original = lv_file_format::OwnedRsrc::parse(&bytes).unwrap();
            let verified = original.verify_password_hashes();
            if path.ends_with("suppressed-control-command.vi") {
                assert!(
                    matches!(&verified, Err(lv_file_format::Error::Malformed(message))
                        if message.contains("hash_2")),
                    "{}: {verified:?}",
                    path.display()
                );
                stale_hash_2 += 1;
            } else if let Some(salt) =
                verified.unwrap_or_else(|error| panic!("{}: BDPW: {error}", path.display()))
            {
                password_blocks += 1;
                let before = original.section(b"BDPW", 0).unwrap().data().to_vec();
                let mut record = original.section(b"LVSR", 0).unwrap().data().to_vec();
                lv_file_format::Lvsr::patch_vi_flags2(&mut record, |flags| flags ^ (1 << 10))
                    .unwrap();
                original.section_mut(b"LVSR", 0).unwrap().set_data(record);
                original.refresh_password_hashes(&salt).unwrap();
                let after = original.section(b"BDPW", 0).unwrap().data().to_vec();
                assert_eq!(after[..16], before[..16], "{} password", path.display());
                assert_ne!(after[16..32], before[16..32], "{} hash_1", path.display());
                let written = original.write().unwrap();
                let reread = lv_file_format::OwnedRsrc::parse(&written).unwrap();
                assert_eq!(
                    reread
                        .verify_password_hashes()
                        .unwrap_or_else(|error| panic!("{}: after edit: {error}", path.display())),
                    Some(salt),
                    "{}",
                    path.display()
                );
            }
            checked += 1;
        }
        assert!(checked > 0, "expected real binary fixtures");
        assert!(blocks_removed > 0, "no fixture held a removable block");
        assert!(password_blocks > 0, "no fixture held a BDPW block");
        assert!(
            source_only_true > 0,
            "no fixture held the source-only tag as true"
        );
        assert!(
            source_only_false > 0,
            "no fixture held the source-only tag as false"
        );
        assert!(
            source_only_reinserted > 0,
            "no fixture could strip and re-add the tag"
        );
        assert_eq!(stale_hash_2, 1, "the known stale fixture was not seen");
    }
}
