//! Bounded decoding of version-b LabVIEW object heaps (`BDHb`, `FPHb`) and
//! structural block-diagram graphs.
//!
//! Offsets and tag numbers were researched using pylabview and labview-mcp;
//! see `THIRD_PARTY_NOTICES.md`.

pub mod graph;

use crate::{Coding, Error, Pth, Result, SectionRef};

/// Well-known version-b heap tag and class identifiers.
pub mod tags {
    pub const ARRAY_ELEMENT: i32 = -6;
    pub const CLASS: i32 = -2;
    pub const UID: i32 = -3;
    pub const DIAGRAM: i32 = 27;
    pub const LABEL: i32 = 10;
    pub const TEXT_HAIR: i32 = 1;
    pub const NODE_LIST: i32 = 164;
    pub const Z_PLANE_LIST: i32 = 303;
    pub const TEXT_RECORD: i32 = 270;
    pub const TEXT: i32 = 3;
    pub const DDO: i32 = 52;
    pub const PARTS_LIST: i32 = 194;
    pub const PART_ID: i32 = 192;
    /// `PARTID.NAME_LABEL`, distinct from captions and other label parts.
    pub const NAME_LABEL: u32 = 16;
    /// `SL__fPTerm`: a front-panel control/indicator's terminal on the block diagram.
    pub const FP_TERM: i32 = 22;
    /// `OF__objFlags`: the terminal's object-flags field, including its display style.
    pub const OBJ_FLAGS: i32 = 172;
    /// `SL__fPDCO`: a front-panel control or indicator object in the FPHb heap.
    pub const FP_DCO: i32 = 18;
    /// `SL__bDConstDCO`: a block-diagram constant object.
    pub const BD_CONST_DCO: i32 = 19;
    /// `SL__stdString`: string display object.
    pub const STD_STRING: i32 = 81;
    /// `SL__stdPath`: path display object.
    pub const STD_PATH: i32 = 91;
    /// `OF__typeDesc`: a heap TypeID field.
    pub const TYPE_DESC: i32 = 283;
    /// `OF__DefaultData`: an object's default value in flattened form.
    pub const DEFAULT_DATA: i32 = 571;
    /// `OF__ConstValue`: the flattened value stored on a diagram constant.
    pub const CONST_VALUE: i32 = 589;
    /// Terminal object-flags bit selecting icon-style display; clear is data-type style.
    pub const ICON_STYLE_FLAG: u32 = 0x0400_0000;
}

use tags::*;

/// UID namespace of a saved source object.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum SourceHeap {
    Diagram,
    FrontPanel,
}

impl SourceHeap {
    /// Native resource block name (`BDHb` or `FPHb`).
    pub fn name(self) -> &'static str {
        match self {
            Self::Diagram => "BDHb",
            Self::FrontPanel => "FPHb",
        }
    }
}

/// A source object's identity; names and coordinates are not identifiers.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct ObjectId {
    pub heap: SourceHeap,
    pub uid: i32,
}

/// One node header decoded from a version-b heap stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HeapNode {
    pub tag: i32,
    pub class: Option<i32>,
    pub uid: Option<i32>,
}

/// How a heap node relates to the scope stack.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Scope {
    /// Opens a scope; following nodes are its children until its `Close`.
    Open,
    /// A field without children.
    Leaf,
    /// Closes the most recently opened scope.
    Close,
}

/// Facts obtained from one block-diagram heap.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DiagramHeapFacts {
    /// Raw text of all diagram-owned free labels (including nested diagrams).
    pub free_labels: Vec<Vec<u8>>,
    /// Each front-panel terminal's icon-style flag (`objFlags` bit 26), in heap order.
    pub terminal_icon_styles: Vec<bool>,
    /// Scalar string constants stored in the block-diagram heap.
    pub string_constants: Vec<DiagramStringConstant>,
}

/// A scalar string constant stored on a VI's block diagram.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DiagramStringConstant {
    pub object: Option<ObjectId>,
    pub label: Option<Vec<u8>>,
    pub bytes: Vec<u8>,
}

/// One front-panel control's flattened default value and heap TypeID.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ControlDefault {
    pub object: Option<ObjectId>,
    pub type_id: usize,
    pub label: Option<Vec<u8>>,
    pub data: Vec<u8>,
}

/// One scalar path constant or front-panel control default extracted from a heap.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HeapPathValue {
    pub object: Option<ObjectId>,
    pub label: Option<Vec<u8>>,
    pub constant: bool,
    pub path: Pth,
}

/// Decompresses one version-b heap section (`BDHb` or `FPHb`) and strips its
/// leading 4-byte heap length prefix.
pub fn decode_heap_section(name: &str, section: SectionRef<'_>) -> Result<Vec<u8>> {
    let mut decoded = section
        .decode(Coding::Zlib)
        .map(|bytes| bytes.into_owned())
        .map_err(|error| Error::malformed(format!("{name} heap: {error}")))?;
    let length = number(&decoded, 0)?;
    if length != decoded.len().saturating_sub(4) {
        return Err(Error::malformed(format!("inconsistent {name} heap length")));
    }
    decoded.drain(..4);
    Ok(decoded)
}

/// Tokenizes a version-b heap and validates its scope nesting, calling `visit`
/// with the enclosing scopes, the node, its scope kind, and its content.
/// For `Close`, the parents exclude the node being closed.
pub fn walk_heap<'a, E>(
    bytes: &'a [u8],
    mut visit: impl FnMut(&[HeapNode], HeapNode, Scope, &'a [u8]) -> std::result::Result<(), E>,
) -> std::result::Result<(), E>
where
    E: From<Error>,
{
    let mut cursor = 0;
    let mut stack: Vec<HeapNode> = Vec::new();
    while cursor < bytes.len() {
        let header = take(bytes, &mut cursor, 2)?;
        let size = header[0] >> 5;
        let attributes = header[0] & 0x10 != 0;
        let scope = (header[0] >> 2) & 3;
        let raw_tag = (((header[0] & 3) as i32) << 8) | header[1] as i32;
        let tag = if raw_tag == 1023 {
            signed(bytes, &mut cursor, 4)?
        } else {
            raw_tag - 31
        };
        let mut class = None;
        let mut uid = None;
        if attributes {
            let count = unsigned_variable(bytes, &mut cursor)?;
            for _ in 0..count {
                let id = signed_variable(bytes, &mut cursor)?;
                let value = signed_short_variable(bytes, &mut cursor)?;
                if id == CLASS && class.replace(value).is_some() {
                    return Err(Error::malformed("duplicate heap class attribute").into());
                }
                if id == UID && uid.replace(value).is_some() {
                    return Err(Error::malformed("duplicate heap UID attribute").into());
                }
            }
        }
        let length = match size {
            0 | 7 => 0,
            1..=4 => size as usize,
            6 => unsigned_variable(bytes, &mut cursor)?,
            _ => return Err(Error::unsupported("unsupported heap value size").into()),
        };
        let content = take(bytes, &mut cursor, length)?;
        let node = HeapNode { tag, class, uid };
        match scope {
            0 => {
                visit(&stack, node, Scope::Open, content)?;
                stack.push(node);
            }
            1 => visit(&stack, node, Scope::Leaf, content)?,
            2 => {
                let parent = stack
                    .pop()
                    .ok_or_else(|| Error::malformed("unmatched heap closing tag"))?;
                if parent.tag != tag {
                    return Err(Error::malformed("mismatched heap closing tag").into());
                }
                visit(&stack, parent, Scope::Close, &[])?;
            }
            _ => return Err(Error::unsupported("unsupported heap scope").into()),
        }
    }
    if !stack.is_empty() {
        return Err(Error::malformed("unclosed heap scope").into());
    }
    Ok(())
}

/// Parses free labels, terminal display styles, and optional string constants
/// from a decompressed `BDHb` heap.
pub fn parse_diagram_heap(bytes: &[u8], read_constants: bool) -> Result<DiagramHeapFacts> {
    let mut free_labels = Vec::new();
    let mut terminal_icon_styles = Vec::new();
    walk_heap(bytes, |stack, node, scope, content| -> Result<()> {
        if scope == Scope::Close {
            return Ok(());
        }
        if node.tag == TEXT && stack.len() >= 4 {
            let parents = &stack[stack.len() - 4..];
            if parents[0].class == Some(DIAGRAM)
                && matches!(parents[1].tag, NODE_LIST | Z_PLANE_LIST)
                && parents[2].tag == ARRAY_ELEMENT
                && parents[2].class == Some(LABEL)
                && parents[3].tag == TEXT_RECORD
                && parents[3].class == Some(TEXT_HAIR)
            {
                free_labels.push(content.to_vec());
            }
        }
        if node.tag == OBJ_FLAGS
            && stack
                .last()
                .is_some_and(|parent| parent.tag == ARRAY_ELEMENT && parent.class == Some(FP_TERM))
        {
            terminal_icon_styles.push(object_flags(content)? & ICON_STYLE_FLAG != 0);
        }
        Ok(())
    })?;
    let string_constants = if read_constants {
        parse_diagram_strings(bytes)?
    } else {
        Vec::new()
    };
    Ok(DiagramHeapFacts {
        free_labels,
        terminal_icon_styles,
        string_constants,
    })
}

/// Collects direct defaults and name labels of front-panel controls from a
/// decompressed `FPHb` heap.
pub fn parse_front_panel_defaults(bytes: &[u8]) -> Result<Vec<ControlDefault>> {
    struct OpenControl {
        uid: Option<i32>,
        depth: usize,
        type_id: Option<usize>,
        data: Option<Vec<u8>>,
        name: NameLabel,
    }
    let mut open: Vec<OpenControl> = Vec::new();
    let mut defaults = Vec::new();
    walk_heap(bytes, |stack, node, scope, content| -> Result<()> {
        let is_control = node.tag == ARRAY_ELEMENT && node.class == Some(FP_DCO);
        match scope {
            Scope::Open if is_control => open.push(OpenControl {
                uid: node.uid,
                depth: stack.len(),
                type_id: None,
                data: None,
                name: NameLabel::default(),
            }),
            Scope::Close if is_control => {
                let control = open
                    .pop()
                    .ok_or_else(|| Error::malformed("unmatched FPHb control scope"))?;
                if let Some(data) = control.data {
                    let type_id = control
                        .type_id
                        .ok_or_else(|| Error::malformed("FPHb control default has no typeDesc"))?;
                    defaults.push(ControlDefault {
                        object: control.uid.map(|uid| ObjectId {
                            heap: SourceHeap::FrontPanel,
                            uid,
                        }),
                        type_id,
                        label: control.name.label,
                        data,
                    });
                }
            }
            _ => {
                let Some(control) = open.last_mut() else {
                    return Ok(());
                };
                let parents = &stack[control.depth..];
                control.name.visit(parents, node, scope, content)?;
                if parents.len() == 1 && matches!(scope, Scope::Open | Scope::Leaf) {
                    if node.tag == TYPE_DESC && control.type_id.is_none() {
                        control.type_id = Some(type_id(content)?);
                    } else if node.tag == DEFAULT_DATA
                        && control.data.replace(content.to_vec()).is_some()
                    {
                        return Err(Error::malformed("duplicate FPHb control DefaultData"));
                    }
                }
            }
        }
        Ok(())
    })?;
    Ok(defaults)
}

/// Collects scalar `stdPath` constants (`Diagram`) or control defaults
/// (`FrontPanel`) from a decompressed source heap.
pub fn parse_heap_paths(bytes: &[u8], heap: SourceHeap) -> Result<Vec<HeapPathValue>> {
    struct OpenPath {
        uid: Option<i32>,
        depth: usize,
        class: Option<i32>,
        ddo_seen: bool,
        duplicate_ddo: bool,
        data: Option<Vec<u8>>,
        duplicate_data: bool,
        name: NameLabel,
    }
    let diagram = heap == SourceHeap::Diagram;
    let target = if diagram { BD_CONST_DCO } else { FP_DCO };
    let field = if diagram { CONST_VALUE } else { DEFAULT_DATA };
    let mut open: Vec<OpenPath> = Vec::new();
    let mut paths = Vec::new();
    walk_heap(bytes, |stack, node, scope, content| -> Result<()> {
        if node.class == Some(target) && scope == Scope::Open {
            open.push(OpenPath {
                uid: node.uid,
                depth: stack.len(),
                class: None,
                ddo_seen: false,
                duplicate_ddo: false,
                data: None,
                duplicate_data: false,
                name: NameLabel::default(),
            });
        } else if node.class == Some(target) && scope == Scope::Close {
            let object = open
                .pop()
                .ok_or_else(|| Error::malformed("unmatched path object"))?;
            if object.class == Some(STD_PATH) {
                if object.duplicate_data || object.duplicate_ddo {
                    return Err(Error::malformed("duplicate path DDO or value"));
                }
                match object.data {
                    Some(data) => {
                        let path = Pth::parse(&data)?;
                        paths.push(HeapPathValue {
                            object: object.uid.map(|uid| ObjectId { heap, uid }),
                            label: object.name.label,
                            constant: diagram,
                            path,
                        });
                    }
                    None if diagram => {
                        return Err(Error::malformed("path constant has no ConstValue"));
                    }
                    None => {}
                }
            }
        } else if let Some(object) = open.last_mut() {
            let parents = &stack[object.depth..];
            if parents.len() == 1 && scope == Scope::Open && node.tag == DDO {
                if object.ddo_seen {
                    object.duplicate_ddo = true;
                } else {
                    object.ddo_seen = true;
                    object.class = node.class;
                }
            } else if parents.len() == 1
                && matches!(scope, Scope::Open | Scope::Leaf)
                && node.tag == field
                && object.data.replace(content.to_vec()).is_some()
            {
                object.duplicate_data = true;
            }
            if object.class == Some(STD_PATH) {
                object.name.visit(parents, node, scope, content)?;
            }
        }
        Ok(())
    })?;
    Ok(paths)
}

/// Reads a terminal's `objFlags` field as a big-endian unsigned integer.
pub fn object_flags(content: &[u8]) -> Result<u32> {
    if content.len() > 4 {
        return Err(Error::malformed("oversized BDHb terminal objFlags field"));
    }
    let mut bytes = [0; 4];
    bytes[4 - content.len()..].copy_from_slice(content);
    Ok(u32::from_be_bytes(bytes))
}

#[derive(Default)]
struct LabelPart {
    part_id: Option<u32>,
    text: Option<Vec<u8>>,
}

#[derive(Default)]
struct NameLabel {
    label: Option<Vec<u8>>,
    part: Option<LabelPart>,
}

impl NameLabel {
    /// Reads only the name-label part directly owned by the object's DDO.
    fn visit(
        &mut self,
        parents: &[HeapNode],
        node: HeapNode,
        scope: Scope,
        content: &[u8],
    ) -> Result<()> {
        if matches!(scope, Scope::Open | Scope::Close)
            && node.tag == ARRAY_ELEMENT
            && node.class == Some(LABEL)
            && parents.len() == 3
            && parents[1].tag == DDO
            && parents[2].tag == PARTS_LIST
        {
            if scope == Scope::Open {
                self.part = Some(LabelPart::default());
            } else if let Some(part) = self.part.take()
                && part.part_id == Some(NAME_LABEL)
                && let Some(text) = part.text
                && self.label.replace(text).is_some()
            {
                return Err(Error::malformed("duplicate object name label"));
            }
        } else if let Some(part) = self.part.as_mut()
            && matches!(scope, Scope::Open | Scope::Leaf)
        {
            if parents.len() == 4 && node.tag == PART_ID {
                if content.len() > 4 {
                    return Err(Error::malformed("oversized label partID"));
                }
                let mut bytes = [0; 4];
                bytes[4 - content.len()..].copy_from_slice(content);
                if part.part_id.replace(u32::from_be_bytes(bytes)).is_some() {
                    return Err(Error::malformed("duplicate label partID"));
                }
            } else if parents.len() == 5
                && parents[4].tag == TEXT_RECORD
                && parents[4].class == Some(TEXT_HAIR)
                && node.tag == TEXT
                && part.text.replace(content.to_vec()).is_some()
            {
                return Err(Error::malformed("duplicate label text"));
            }
        }
        Ok(())
    }
}

fn parse_diagram_strings(bytes: &[u8]) -> Result<Vec<DiagramStringConstant>> {
    struct OpenConstant<'a> {
        uid: Option<i32>,
        depth: usize,
        ddo_class: Option<i32>,
        ddo_seen: bool,
        duplicate_ddo: bool,
        data: Option<&'a [u8]>,
        duplicate_data: bool,
        name: NameLabel,
    }
    let mut open: Vec<OpenConstant> = Vec::new();
    let mut strings = Vec::new();
    walk_heap(bytes, |stack, node, scope, content| -> Result<()> {
        if node.class == Some(BD_CONST_DCO) && scope == Scope::Open {
            open.push(OpenConstant {
                uid: node.uid,
                depth: stack.len(),
                ddo_class: None,
                ddo_seen: false,
                duplicate_ddo: false,
                data: None,
                duplicate_data: false,
                name: NameLabel::default(),
            });
        } else if node.class == Some(BD_CONST_DCO) && scope == Scope::Close {
            let constant = open
                .pop()
                .ok_or_else(|| Error::malformed("unmatched diagram constant"))?;
            if constant.ddo_class == Some(STD_STRING) {
                if constant.duplicate_ddo || constant.duplicate_data {
                    return Err(Error::malformed(
                        "duplicate string constant DDO or ConstValue",
                    ));
                }
                let data = constant
                    .data
                    .ok_or_else(|| Error::malformed("string constant has no ConstValue"))?;
                let mut cursor = 0;
                let value = read_flattened_string(data, &mut cursor)?;
                if cursor != data.len() {
                    return Err(Error::malformed(
                        "string constant has trailing ConstValue data",
                    ));
                }
                strings.push(DiagramStringConstant {
                    object: constant.uid.map(|uid| ObjectId {
                        heap: SourceHeap::Diagram,
                        uid,
                    }),
                    label: constant.name.label,
                    bytes: value.to_vec(),
                });
            }
        } else if let Some(constant) = open.last_mut() {
            let parents = &stack[constant.depth..];
            if parents.len() == 1 && scope == Scope::Open && node.tag == DDO {
                if constant.ddo_seen {
                    constant.duplicate_ddo = true;
                } else {
                    constant.ddo_seen = true;
                    constant.ddo_class = node.class;
                }
            } else if parents.len() == 1
                && matches!(scope, Scope::Open | Scope::Leaf)
                && node.tag == CONST_VALUE
            {
                if constant.data.is_some() {
                    constant.duplicate_data = true;
                } else {
                    constant.data = Some(content);
                }
            }
            if constant.ddo_class == Some(STD_STRING) {
                constant.name.visit(parents, node, scope, content)?;
            }
        }
        Ok(())
    })?;
    Ok(strings)
}

fn read_flattened_string<'a>(bytes: &'a [u8], cursor: &mut usize) -> Result<&'a [u8]> {
    let length = number(bytes, *cursor)?;
    let start = cursor
        .checked_add(4)
        .ok_or_else(|| Error::malformed("heap range overflow"))?;
    let value = slice(bytes, start, length)?;
    *cursor = start + length;
    Ok(value)
}

/// Reads a heap TypeID field: a signed big-endian integer of 1 to 4 bytes that
/// must be positive.
pub fn type_id(content: &[u8]) -> Result<usize> {
    if content.is_empty() || content.len() > 4 {
        return Err(Error::unsupported("unsupported heap TypeID width"));
    }
    let mut bytes = if content[0] & 0x80 != 0 {
        [0xff; 4]
    } else {
        [0; 4]
    };
    bytes[4 - content.len()..].copy_from_slice(content);
    usize::try_from(i32::from_be_bytes(bytes))
        .ok()
        .filter(|value| *value > 0)
        .ok_or_else(|| Error::malformed("heap TypeID must be positive"))
}

fn slice(bytes: &[u8], offset: usize, length: usize) -> Result<&[u8]> {
    let end = offset
        .checked_add(length)
        .ok_or_else(|| Error::malformed("heap range overflow"))?;
    bytes
        .get(offset..end)
        .ok_or_else(|| Error::malformed("heap range is outside its containing region"))
}

fn number(bytes: &[u8], offset: usize) -> Result<usize> {
    let word = slice(bytes, offset, 4)?;
    usize::try_from(u32::from_be_bytes([word[0], word[1], word[2], word[3]]))
        .map_err(|_| Error::limit("heap offset is too large for this platform"))
}

fn take<'a>(bytes: &'a [u8], cursor: &mut usize, length: usize) -> Result<&'a [u8]> {
    let value = slice(bytes, *cursor, length)?;
    *cursor += length;
    Ok(value)
}

fn signed(bytes: &[u8], cursor: &mut usize, length: usize) -> Result<i32> {
    let value = take(bytes, cursor, length)?;
    Ok(match length {
        1 => i8::from_be_bytes([value[0]]) as i32,
        2 => i16::from_be_bytes([value[0], value[1]]) as i32,
        4 => i32::from_be_bytes(value.try_into().unwrap()),
        _ => unreachable!(),
    })
}

fn unsigned_variable(bytes: &[u8], cursor: &mut usize) -> Result<usize> {
    let first = take(bytes, cursor, 1)?[0];
    let value = match first {
        255 => u16::from_be_bytes(take(bytes, cursor, 2)?.try_into().unwrap()) as u32,
        254 => u32::from_be_bytes(take(bytes, cursor, 4)?.try_into().unwrap()),
        _ => first as u32,
    };
    usize::try_from(value).map_err(|_| Error::limit("heap value is too large"))
}

fn signed_variable(bytes: &[u8], cursor: &mut usize) -> Result<i32> {
    match signed(bytes, cursor, 1)? {
        -128 => signed(bytes, cursor, 2),
        -127 => signed(bytes, cursor, 4),
        value => Ok(value),
    }
}

fn signed_short_variable(bytes: &[u8], cursor: &mut usize) -> Result<i32> {
    match signed(bytes, cursor, 2)? {
        -32768 => signed(bytes, cursor, 4),
        value => Ok(value),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FileType, Rsrc, RsrcBuilder, encode_zlib};

    fn node(
        heap: &mut Vec<u8>,
        tag: i32,
        scope: u8,
        class: Option<i16>,
        uid: Option<i16>,
        content: &[u8],
    ) {
        let tag = (tag + 31) as u16;
        let size = if content.is_empty() { 0 } else { 6 };
        let attrs = u8::from(class.is_some()) + u8::from(uid.is_some());
        heap.push((size << 5) | (u8::from(attrs > 0) << 4) | (scope << 2) | (tag >> 8) as u8);
        heap.push(tag as u8);
        if attrs > 0 {
            heap.push(attrs);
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

    #[test]
    fn decodes_bdhb_heap_and_diagram_graph_through_rsrc() {
        let mut heap = Vec::new();
        node(&mut heap, -7, 0, Some(DIAGRAM as i16), Some(1), &[]);
        node(&mut heap, NODE_LIST, 0, None, None, &[]);
        node(&mut heap, ARRAY_ELEMENT, 0, Some(LABEL as i16), None, &[]);
        node(&mut heap, TEXT_RECORD, 0, Some(TEXT_HAIR as i16), None, &[]);
        node(&mut heap, TEXT, 1, None, None, b"plain note");
        node(&mut heap, TEXT_RECORD, 2, None, None, &[]);
        node(&mut heap, ARRAY_ELEMENT, 2, None, None, &[]);
        node(
            &mut heap,
            ARRAY_ELEMENT,
            0,
            Some(FP_TERM as i16),
            Some(10),
            &[],
        );
        node(
            &mut heap,
            OBJ_FLAGS,
            1,
            None,
            None,
            &ICON_STYLE_FLAG.to_be_bytes(),
        );
        node(&mut heap, ARRAY_ELEMENT, 2, None, None, &[]);
        node(&mut heap, NODE_LIST, 2, None, None, &[]);
        node(&mut heap, -7, 2, None, None, &[]);

        let mut payload = (heap.len() as u32).to_be_bytes().to_vec();
        payload.extend_from_slice(&heap);
        let bytes = RsrcBuilder::new(FileType::Vi)
            .add_section(*b"BDHb", 0, encode_zlib(&payload).unwrap())
            .build()
            .unwrap();
        let rsrc = Rsrc::parse(&bytes).unwrap();
        let decoded = rsrc.block_diagram_heap().unwrap().unwrap();
        let facts = parse_diagram_heap(&decoded, false).unwrap();
        assert_eq!(facts.free_labels, vec![b"plain note".to_vec()]);
        assert_eq!(facts.terminal_icon_styles, vec![true]);
        // An empty heap has no facts; every other proper prefix is truncated.
        assert!(
            parse_diagram_heap(&[], false)
                .unwrap()
                .free_labels
                .is_empty()
        );
        for len in 1..decoded.len() {
            assert!(
                parse_diagram_heap(&decoded[..len], false).is_err(),
                "prefix length {len}"
            );
        }

        let graph = rsrc.diagram_graph().unwrap().unwrap();
        assert_eq!(graph.containing_diagram(10), Some(1));
        assert!(graph.issues.is_empty());
    }
}
