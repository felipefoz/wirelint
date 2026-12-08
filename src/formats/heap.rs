//! WireLint adapter over `lv_file_format::heap` plus directive arrow resolution.

pub(super) mod graph;
pub(crate) mod suppression;

use super::{PathKind, PathValue, invalid};
pub(super) use lv_file_format::ControlDefault;
pub use lv_file_format::DiagramStringConstant;
#[cfg(test)]
use lv_file_format::heap::tags::{
    ARRAY_ELEMENT, BD_CONST_DCO, CONST_VALUE, DDO, DEFAULT_DATA, DIAGRAM, FP_DCO, FP_TERM,
    ICON_STYLE_FLAG, LABEL, NAME_LABEL, NODE_LIST, OBJ_FLAGS, PART_ID, PARTS_LIST, STD_PATH,
    STD_STRING, TEXT, TEXT_HAIR, TEXT_RECORD, TYPE_DESC, Z_PLANE_LIST,
};
#[cfg(test)]
use lv_file_format::heap::type_id;
use lv_file_format::{SectionRef, SourceHeap};
use std::io;

/// Facts obtained from one block-diagram heap.
pub(super) struct DiagramHeapFacts {
    pub bookmarks: Vec<Vec<u8>>,
    pub terminal_icon_styles: Vec<bool>,
    pub string_constants: Vec<DiagramStringConstant>,
}

/// Reads the sole compressed BDHb section, rejecting malformed or oversized heaps.
pub(super) fn read_bdhb(
    section: SectionRef<'_>,
    read_constants: bool,
) -> io::Result<DiagramHeapFacts> {
    let heap = read_heap("BDHb", section)?;
    let parsed = lv_file_format::heap::parse_diagram_heap(&heap, read_constants)
        .map_err(|error| invalid(format!("BDHb heap: {error}")))?;
    Ok(DiagramHeapFacts {
        bookmarks: parsed
            .free_labels
            .into_iter()
            .filter(|label| label.starts_with(b"#"))
            .collect(),
        terminal_icon_styles: parsed.terminal_icon_styles,
        string_constants: parsed.string_constants,
    })
}

/// Reads front-panel controls' flattened defaults and type IDs from `FPHb`.
pub(super) fn read_fphb(section: SectionRef<'_>) -> io::Result<Vec<ControlDefault>> {
    let heap = read_heap("FPHb", section)?;
    lv_file_format::heap::parse_front_panel_defaults(&heap)
        .map_err(|error| invalid(format!("FPHb heap: {error}")))
}

/// Decompresses one version-b heap section and strips its length prefix.
pub(super) fn read_heap(name: &str, section: SectionRef<'_>) -> io::Result<Vec<u8>> {
    lv_file_format::heap::decode_heap_section(name, section).map_err(io::Error::from)
}

/// Extracts scalar path constants or front-panel defaults from a source heap.
pub(super) fn read_paths(section: SectionRef<'_>, diagram: bool) -> io::Result<Vec<PathValue>> {
    let source = if diagram {
        SourceHeap::Diagram
    } else {
        SourceHeap::FrontPanel
    };
    let name = source.name();
    let heap = read_heap(name, section)?;
    parse_paths(&heap, diagram).map_err(|error| invalid(format!("{name} path usage: {error}")))
}

fn parse_paths(bytes: &[u8], diagram: bool) -> io::Result<Vec<PathValue>> {
    let source = if diagram {
        SourceHeap::Diagram
    } else {
        SourceHeap::FrontPanel
    };
    let parsed = lv_file_format::heap::parse_heap_paths(bytes, source).map_err(io::Error::from)?;
    Ok(parsed
        .into_iter()
        .map(|entry| PathValue {
            object: entry.object,
            label: entry.label,
            constant: entry.constant,
            kind: match entry.path.kind {
                lv_file_format::PathKind::Absolute => PathKind::Absolute,
                lv_file_format::PathKind::Relative => PathKind::Relative,
                lv_file_format::PathKind::NotAPath => PathKind::NotAPath,
                lv_file_format::PathKind::Unc => PathKind::Unc,
            },
            components: entry.path.components,
        })
        .collect())
}

#[cfg(test)]
fn parse_heap(bytes: &[u8]) -> io::Result<(Vec<Vec<u8>>, Vec<bool>)> {
    let parsed = lv_file_format::heap::parse_diagram_heap(bytes, false).map_err(io::Error::from)?;
    Ok((
        parsed
            .free_labels
            .into_iter()
            .filter(|label| label.starts_with(b"#"))
            .collect(),
        parsed.terminal_icon_styles,
    ))
}

#[cfg(test)]
fn parse_diagram_strings(bytes: &[u8]) -> io::Result<Vec<DiagramStringConstant>> {
    lv_file_format::heap::parse_diagram_heap(bytes, true)
        .map(|parsed| parsed.string_constants)
        .map_err(io::Error::from)
}

#[cfg(test)]
fn parse_front_panel(bytes: &[u8]) -> io::Result<Vec<ControlDefault>> {
    lv_file_format::heap::parse_front_panel_defaults(bytes).map_err(io::Error::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(heap: &mut Vec<u8>, tag: i32, scope: u8, class: Option<i16>, content: &[u8]) {
        node_with_uid(heap, tag, scope, class, None, content);
    }

    pub(super) fn node_with_uid(
        heap: &mut Vec<u8>,
        tag: i32,
        scope: u8,
        class: Option<i16>,
        uid: Option<i16>,
        content: &[u8],
    ) {
        let tag = (tag + 31) as u16;
        let size = if content.is_empty() { 0 } else { 6 };
        let attributes = class.is_some() || uid.is_some();
        heap.push((size << 5) | (u8::from(attributes) << 4) | (scope << 2) | (tag >> 8) as u8);
        heap.push(tag as u8);
        if attributes {
            heap.push(u8::from(class.is_some()) + u8::from(uid.is_some()));
        }
        if let Some(class) = class {
            heap.push(0xfe);
            heap.extend_from_slice(&class.to_be_bytes());
        }
        if let Some(uid) = uid {
            heap.push(0xfd);
            heap.extend_from_slice(&uid.to_be_bytes());
        }
        if !content.is_empty() {
            heap.push(content.len() as u8);
            heap.extend_from_slice(content);
        }
    }

    fn label(heap: &mut Vec<u8>, parent: i32, text: &[u8]) {
        node(heap, parent, 0, None, &[]);
        node(heap, ARRAY_ELEMENT, 0, Some(LABEL as i16), &[]);
        node(heap, TEXT_RECORD, 0, Some(TEXT_HAIR as i16), &[]);
        node(heap, TEXT, 1, None, text);
        node(heap, TEXT_RECORD, 2, None, &[]);
        node(heap, ARRAY_ELEMENT, 2, None, &[]);
        node(heap, parent, 2, None, &[]);
    }

    fn terminal(heap: &mut Vec<u8>, object_flags: u32) {
        node(heap, ARRAY_ELEMENT, 0, Some(FP_TERM as i16), &[]);
        node(heap, OBJ_FLAGS, 1, None, &object_flags.to_be_bytes());
        node(heap, ARRAY_ELEMENT, 2, None, &[]);
    }

    #[test]
    fn reads_only_diagram_free_labels_including_nested_diagrams() {
        let mut heap = Vec::new();
        node(&mut heap, -7, 0, Some(DIAGRAM as i16), &[]);
        label(
            &mut heap,
            Z_PLANE_LIST,
            b"#wirelint-ignore file-description",
        );
        label(&mut heap, 200, b"#wirelint-ignore no-breakpoints");
        label(&mut heap, NODE_LIST, b"not #a-bookmark");
        node(&mut heap, 63, 0, None, &[]);
        node(&mut heap, ARRAY_ELEMENT, 0, Some(DIAGRAM as i16), &[]);
        label(&mut heap, Z_PLANE_LIST, b"#other");
        node(&mut heap, ARRAY_ELEMENT, 2, None, &[]);
        node(&mut heap, 63, 2, None, &[]);
        node(&mut heap, -7, 2, None, &[]);
        let (bookmarks, terminal_icon_styles) = parse_heap(&heap).unwrap();
        assert_eq!(
            bookmarks,
            vec![
                b"#wirelint-ignore file-description".to_vec(),
                b"#other".to_vec()
            ]
        );
        assert!(terminal_icon_styles.is_empty());
        heap.pop();
        assert!(parse_heap(&heap).is_err());
    }

    #[test]
    fn reads_terminal_icon_styles_in_order_alongside_bookmarks() {
        let mut heap = Vec::new();
        node(&mut heap, -7, 0, Some(DIAGRAM as i16), &[]);
        label(
            &mut heap,
            Z_PLANE_LIST,
            b"#wirelint-ignore file-description",
        );
        terminal(&mut heap, 0x0402_0040); // icon style, matches the confirmed sample bit
        terminal(&mut heap, 0x0002_0040); // data-type style, bit clear
        terminal(&mut heap, 0x0400_0000); // icon style, no other bits set
        node(&mut heap, -7, 2, None, &[]);
        let (bookmarks, terminal_icon_styles) = parse_heap(&heap).unwrap();
        assert_eq!(
            bookmarks,
            vec![b"#wirelint-ignore file-description".to_vec()]
        );
        assert_eq!(terminal_icon_styles, vec![true, false, true]);
    }

    #[test]
    fn ignores_obj_flags_outside_a_terminal_array_element() {
        let mut heap = Vec::new();
        node(&mut heap, -7, 0, Some(DIAGRAM as i16), &[]);
        node(
            &mut heap,
            OBJ_FLAGS,
            1,
            None,
            &ICON_STYLE_FLAG.to_be_bytes(),
        );
        node(&mut heap, ARRAY_ELEMENT, 0, Some(LABEL as i16), &[]);
        node(
            &mut heap,
            OBJ_FLAGS,
            1,
            None,
            &ICON_STYLE_FLAG.to_be_bytes(),
        );
        node(&mut heap, ARRAY_ELEMENT, 2, None, &[]);
        node(&mut heap, -7, 2, None, &[]);
        let (_, terminal_icon_styles) = parse_heap(&heap).unwrap();
        assert!(terminal_icon_styles.is_empty());
    }

    #[test]
    fn rejects_oversized_terminal_obj_flags() {
        let mut heap = Vec::new();
        node(&mut heap, ARRAY_ELEMENT, 0, Some(FP_TERM as i16), &[]);
        node(&mut heap, OBJ_FLAGS, 1, None, &[0, 0, 0, 0, 1]);
        node(&mut heap, ARRAY_ELEMENT, 2, None, &[]);
        assert!(parse_heap(&heap).is_err());
    }

    #[test]
    fn rejects_invalid_heap_scopes_and_lengths() {
        assert!(parse_heap(&[0x08, 24]).is_err());
        assert!(parse_heap(&[0x04, 24, 0x00]).is_err());
        assert!(parse_heap(&[0xa4, 24]).is_err());
    }

    fn control(heap: &mut Vec<u8>, type_id: &[u8], default: Option<&[u8]>, nested: &[u8]) {
        node(heap, ARRAY_ELEMENT, 0, Some(FP_DCO as i16), &[]);
        node(heap, TYPE_DESC, 1, None, type_id);
        node(heap, 52, 0, None, &[]);
        node(heap, TYPE_DESC, 1, None, &[0x63]);
        node(heap, DEFAULT_DATA, 1, None, b"ddo-level, not the control");
        heap.extend_from_slice(nested);
        node(heap, 52, 2, None, &[]);
        if let Some(default) = default {
            node(heap, DEFAULT_DATA, 1, None, default);
        }
        node(heap, ARRAY_ELEMENT, 2, None, &[]);
    }

    #[test]
    fn reads_direct_default_data_of_each_front_panel_control() {
        let mut inner = Vec::new();
        control(&mut inner, &[0x07], Some(b"\0\0\0\x02in"), &[]);
        let mut heap = Vec::new();
        node(&mut heap, 54, 0, None, &[]);
        control(&mut heap, &[0x0a], Some(b"\0\0\0\x02pw"), &[]);
        control(&mut heap, &[0x01], None, &[]);
        control(&mut heap, &[0x01, 0x05], Some(b"\0\0\0\x03out"), &inner);
        node(&mut heap, 54, 2, None, &[]);
        assert_eq!(
            parse_front_panel(&heap).unwrap(),
            vec![
                ControlDefault {
                    object: None,
                    type_id: 10,
                    label: None,
                    data: b"\0\0\0\x02pw".to_vec(),
                },
                ControlDefault {
                    object: None,
                    type_id: 7,
                    label: None,
                    data: b"\0\0\0\x02in".to_vec(),
                },
                ControlDefault {
                    object: None,
                    type_id: 261,
                    label: None,
                    data: b"\0\0\0\x03out".to_vec(),
                },
            ]
        );
    }

    #[test]
    fn reads_only_each_controls_own_name_label() {
        fn part(heap: &mut Vec<u8>, id: u8, text: &[u8]) {
            node(heap, ARRAY_ELEMENT, 0, Some(LABEL as i16), &[]);
            node(heap, TEXT_RECORD, 0, Some(TEXT_HAIR as i16), &[]);
            node(heap, TEXT, 1, None, text);
            node(heap, TEXT_RECORD, 2, None, &[]);
            node(heap, PART_ID, 1, None, &[id]);
            node(heap, ARRAY_ELEMENT, 2, None, &[]);
        }
        fn named_control(heap: &mut Vec<u8>, name: &[u8], nested: &[u8]) {
            node(heap, ARRAY_ELEMENT, 0, Some(FP_DCO as i16), &[]);
            node(heap, TYPE_DESC, 1, None, &[1]);
            node(heap, DDO, 0, Some(81), &[]);
            node(heap, PARTS_LIST, 0, None, &[]);
            part(heap, 82, b"Password caption");
            part(heap, NAME_LABEL as u8, name);
            node(heap, PARTS_LIST, 2, None, &[]);
            heap.extend_from_slice(nested);
            node(heap, DDO, 2, None, &[]);
            node(heap, DEFAULT_DATA, 1, None, b"value");
            node(heap, ARRAY_ELEMENT, 2, None, &[]);
        }
        let mut nested = Vec::new();
        named_control(&mut nested, b"Inner", &[]);
        let mut heap = Vec::new();
        named_control(&mut heap, b"Password", &nested);
        named_control(&mut heap, b"Username", &[]);
        let controls = parse_front_panel(&heap).unwrap();
        assert_eq!(
            controls
                .iter()
                .map(|c| c.label.as_deref())
                .collect::<Vec<_>>(),
            vec![
                Some(&b"Inner"[..]),
                Some(&b"Password"[..]),
                Some(&b"Username"[..])
            ]
        );
    }

    fn diagram_constant(heap: &mut Vec<u8>, class: i16, name: Option<&[u8]>, data: Option<&[u8]>) {
        node(heap, 48, 0, Some(BD_CONST_DCO as i16), &[]);
        node(heap, DDO, 0, Some(class), &[]);
        node(heap, PARTS_LIST, 0, None, &[]);
        for (id, text) in [
            (82, b"Password caption".as_slice()),
            (16, name.unwrap_or(b"")),
        ] {
            if text.is_empty() {
                continue;
            }

            node(heap, ARRAY_ELEMENT, 0, Some(LABEL as i16), &[]);
            node(heap, PART_ID, 1, None, &[id]);
            node(heap, TEXT_RECORD, 0, Some(TEXT_HAIR as i16), &[]);
            node(heap, TEXT, 1, None, text);
            node(heap, TEXT_RECORD, 2, None, &[]);
            node(heap, ARRAY_ELEMENT, 2, None, &[]);
        }
        node(heap, PARTS_LIST, 2, None, &[]);
        node(heap, DDO, 2, None, &[]);
        if let Some(data) = data {
            node(heap, CONST_VALUE, 1, None, data);
        }
        node(heap, 48, 2, None, &[]);
    }

    #[test]
    fn path_constants_exclude_fixed_nodes_and_reject_missing_values() {
        let mut heap = Vec::new();
        let empty = b"PTH0\0\0\0\x04\0\0\0\0";
        diagram_constant(&mut heap, STD_PATH as i16, Some(b"literal"), Some(empty));
        diagram_constant(&mut heap, 78, None, Some(empty));
        diagram_constant(&mut heap, 78, None, Some(b"PTH0\0\0\0\x04\0\x02\0\0"));
        let values = parse_paths(&heap, true).unwrap();
        assert_eq!(values.len(), 1);
        assert_eq!(values[0].label.as_deref(), Some(b"literal".as_slice()));
        let mut missing = Vec::new();
        diagram_constant(&mut missing, STD_PATH as i16, None, None);
        assert!(parse_paths(&missing, true).is_err());
    }

    #[test]
    fn reads_labeled_and_unlabeled_string_constants_in_nested_diagrams() {
        let mut heap = Vec::new();
        node(&mut heap, -7, 0, Some(DIAGRAM as i16), &[]);
        diagram_constant(
            &mut heap,
            STD_STRING as i16,
            Some(b"Password"),
            Some(b"\0\0\0\x06secret"),
        );
        node(&mut heap, 63, 0, None, &[]);
        node(&mut heap, ARRAY_ELEMENT, 0, Some(DIAGRAM as i16), &[]);
        diagram_constant(&mut heap, STD_STRING as i16, None, Some(b"\0\0\0\x05token"));
        diagram_constant(&mut heap, 80, Some(b"Password"), Some(b"\0\0\0\x05value"));
        node(&mut heap, ARRAY_ELEMENT, 2, None, &[]);
        node(&mut heap, 63, 2, None, &[]);
        node(&mut heap, -7, 2, None, &[]);
        assert_eq!(
            parse_diagram_strings(&heap).unwrap(),
            vec![
                DiagramStringConstant {
                    object: None,
                    label: Some(b"Password".to_vec()),
                    bytes: b"secret".to_vec()
                },
                DiagramStringConstant {
                    object: None,
                    label: None,
                    bytes: b"token".to_vec()
                },
            ]
        );
    }

    #[test]
    fn rejects_missing_or_malformed_string_constant_values() {
        for data in [
            None,
            Some(&b"\0\0\0\x05abc"[..]),
            Some(&b"\0\0\0\x01ab"[..]),
        ] {
            let mut heap = Vec::new();
            diagram_constant(&mut heap, STD_STRING as i16, None, data);
            assert!(parse_diagram_strings(&heap).is_err());
        }
        let mut heap = Vec::new();
        diagram_constant(&mut heap, 80, None, None);
        assert!(parse_diagram_strings(&heap).unwrap().is_empty());
    }

    #[test]
    fn rejects_ambiguous_control_name_labels() {
        let mut heap = Vec::new();
        node(&mut heap, ARRAY_ELEMENT, 0, Some(FP_DCO as i16), &[]);
        node(&mut heap, DDO, 0, Some(81), &[]);
        node(&mut heap, PARTS_LIST, 0, None, &[]);
        for text in [b"First".as_slice(), b"Second".as_slice()] {
            node(&mut heap, ARRAY_ELEMENT, 0, Some(LABEL as i16), &[]);
            node(&mut heap, PART_ID, 1, None, &[NAME_LABEL as u8]);
            node(&mut heap, TEXT_RECORD, 0, Some(TEXT_HAIR as i16), &[]);
            node(&mut heap, TEXT, 1, None, text);
            node(&mut heap, TEXT_RECORD, 2, None, &[]);
            node(&mut heap, ARRAY_ELEMENT, 2, None, &[]);
        }
        node(&mut heap, PARTS_LIST, 2, None, &[]);
        node(&mut heap, DDO, 2, None, &[]);
        node(&mut heap, ARRAY_ELEMENT, 2, None, &[]);
        assert!(parse_front_panel(&heap).is_err());
    }

    #[test]
    fn rejects_defaults_without_a_valid_type_id() {
        let mut heap = Vec::new();
        node(&mut heap, ARRAY_ELEMENT, 0, Some(FP_DCO as i16), &[]);
        node(&mut heap, DEFAULT_DATA, 1, None, b"value");
        node(&mut heap, ARRAY_ELEMENT, 2, None, &[]);
        assert!(parse_front_panel(&heap).is_err());
        for content in [&[][..], &[0xff], &[0, 0, 0, 0, 1]] {
            assert!(type_id(content).is_err(), "{content:?}");
        }
        assert_eq!(type_id(&[0x7f, 0xff]).unwrap(), 0x7fff);
    }
}
