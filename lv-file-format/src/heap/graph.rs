//! Bounded structural graph of a version-b block-diagram heap.
//!
//! Definitions are keyed by saved UIDs; classless references never replace
//! definitions. Signals retain all ends and their saved state. Structural
//! issues are explicit: this graph does not establish execution, terminal
//! direction, transfer functions, or trust.

use super::tags::{ARRAY_ELEMENT, BD_CONST_DCO, DDO, DIAGRAM, FP_TERM, OBJ_FLAGS};
use super::{Scope, object_flags, walk_heap};
use crate::{Error, Result};
use std::collections::{BTreeMap, BTreeSet};

const TERM: i32 = 21;
const SIGNAL: i32 = 23;
const DCO: i32 = 48;
const PARAM_IDX: i32 = 189;
const PARM_INDEX: i32 = 191;
const PRIM_RES_ID: i32 = 203;
const SIGNAL_LIST: i32 = 233;
const STATE: i32 = 246;
const TERM_LIST: i32 = 268;
const CONST_VALUE: i32 = 589;
pub const MAX_OBJECTS: usize = 100_000;
pub const MAX_ENDPOINTS: usize = 100_000;
pub const MAX_DEPTH: usize = 256;

/// Saved object definitions and wire nets, with unresolved topology kept visible.
#[derive(Debug)]
pub struct DiagramGraph {
    pub objects: BTreeMap<i32, GraphObject>,
    pub signals: BTreeMap<i32, Signal>,
    pub issues: Vec<GraphIssue>,
}

/// One heap object; numeric identities and flags have no inferred semantics.
#[derive(Debug)]
pub struct GraphObject {
    pub class: i32,
    pub parent: Option<i32>,
    pub flags: Option<u32>,
    pub dco: Option<i32>,
    pub primitive_id: Option<i32>,
    pub call_slot: Option<i32>,
    pub primitive_slot: Option<i32>,
    /// Flattened source value for a diagram constant, if present.
    pub constant_value: Option<Vec<u8>>,
    /// Direct display-object class for a constant; duplicate fields are ambiguous.
    pub constant_display: Option<i32>,
    pub ambiguous_constant_display: bool,
}

/// A saved signal is a net with any number of endpoints, not a pairwise edge.
#[derive(Debug)]
pub struct Signal {
    pub diagram: i32,
    pub terminals: Vec<i32>,
    pub state: Option<i32>,
}

/// Evidence that prevents interpreting a saved net as fully resolved topology.
#[derive(Debug, Eq, PartialEq)]
pub enum GraphIssue {
    TooFewEndpoints {
        signal: i32,
    },
    UnresolvedTerminal {
        signal: i32,
        terminal: i32,
    },
    NonTerminalEndpoint {
        signal: i32,
        object: i32,
    },
    CrossDiagramEndpoint {
        signal: i32,
        terminal: i32,
    },
    DuplicateEndpoint {
        signal: i32,
        terminal: i32,
    },
    SharedTerminal {
        terminal: i32,
        first: i32,
        second: i32,
    },
}

impl DiagramGraph {
    /// Parses a decompressed `BDHb` heap and validates references after all
    /// definitions are read.
    ///
    /// Malformed identities, ambiguous fields, excessive size/depth and invalid
    /// heap nesting return an error. Unresolved signal endpoints are retained
    /// with issues rather than dropped or interpreted as safe.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let mut graph = Self {
            objects: BTreeMap::new(),
            signals: BTreeMap::new(),
            issues: Vec::new(),
        };
        let mut term_lists = BTreeSet::new();
        let mut endpoint_count = 0;
        let mut root_diagrams = 0;
        walk_heap(bytes, |stack, node, scope, content| -> Result<()> {
            if stack.len() > MAX_DEPTH || (scope == Scope::Open && stack.len() == MAX_DEPTH) {
                return Err(Error::limit("diagram graph exceeds the nesting limit"));
            }
            if scope == Scope::Close {
                return Ok(());
            }
            if let Some(class) = node.class {
                if matches!(class, DIAGRAM | TERM | FP_TERM | SIGNAL) && node.uid.is_none() {
                    return Err(Error::malformed("diagram graph object is missing its UID"));
                }
                if let Some(uid) = node.uid {
                    if graph.objects.len() == MAX_OBJECTS {
                        return Err(Error::limit("diagram graph exceeds the object limit"));
                    }
                    let enclosing_diagram = stack
                        .iter()
                        .rev()
                        .find(|p| p.class == Some(DIAGRAM))
                        .and_then(|p| p.uid);
                    if class == DIAGRAM && enclosing_diagram.is_none() {
                        root_diagrams += 1;
                    }
                    let object = GraphObject {
                        class,
                        parent: stack
                            .iter()
                            .rev()
                            .find(|p| p.class.is_some() && p.uid.is_some())
                            .and_then(|p| p.uid),
                        flags: None,
                        dco: None,
                        primitive_id: None,
                        call_slot: None,
                        primitive_slot: None,
                        constant_value: None,
                        constant_display: None,
                        ambiguous_constant_display: false,
                    };
                    if graph.objects.insert(uid, object).is_some() {
                        return Err(Error::malformed("duplicate diagram graph object UID"));
                    }
                    if class == SIGNAL {
                        if stack.last().is_none_or(|p| p.tag != SIGNAL_LIST) {
                            return Err(Error::malformed(
                                "diagram signal is outside its signal list",
                            ));
                        }
                        graph.signals.insert(
                            uid,
                            Signal {
                                diagram: enclosing_diagram.ok_or_else(|| {
                                    Error::malformed("signal has no owning diagram")
                                })?,
                                terminals: Vec::new(),
                                state: None,
                            },
                        );
                    }
                }
            }
            if let Some(parent) = stack.last().filter(|p| p.class.is_some())
                && let Some(uid) = parent.uid
                && let Some(object) = graph.objects.get_mut(&uid)
            {
                if parent.class == Some(BD_CONST_DCO)
                    && node.tag == DDO
                    && matches!(scope, Scope::Open | Scope::Leaf)
                {
                    if object.constant_display.is_some() {
                        object.ambiguous_constant_display = true;
                    } else {
                        object.constant_display = Some(node.class.unwrap_or(-1));
                    }
                }
                if node.tag == DCO {
                    set_once(
                        &mut object.dco,
                        node.uid
                            .ok_or_else(|| Error::malformed("DCO reference is missing its UID"))?,
                    )?;
                }
                if scope == Scope::Leaf {
                    if parent.class == Some(BD_CONST_DCO) && node.tag == CONST_VALUE {
                        set_once(&mut object.constant_value, content.to_vec())?;
                    }
                    if node.tag == OBJ_FLAGS {
                        set_once(&mut object.flags, object_flags(content)?)?;
                    }
                    let field = match node.tag {
                        PRIM_RES_ID => Some(&mut object.primitive_id),
                        PARAM_IDX => Some(&mut object.call_slot),
                        PARM_INDEX => Some(&mut object.primitive_slot),
                        _ => None,
                    };
                    if let Some(field) = field {
                        set_once(field, integer(content)?)?;
                    }
                    if parent.class == Some(SIGNAL) && node.tag == STATE {
                        set_once(
                            &mut graph.signals.get_mut(&uid).unwrap().state,
                            integer(content)?,
                        )?;
                    }
                }
                if parent.class == Some(SIGNAL) && node.tag == TERM_LIST && !term_lists.insert(uid)
                {
                    return Err(Error::malformed("duplicate signal terminal list"));
                }
            }
            if node.tag == ARRAY_ELEMENT && stack.len() >= 2 {
                let parents = &stack[stack.len() - 2..];
                if parents[0].class == Some(SIGNAL) && parents[1].tag == TERM_LIST {
                    let uid = node
                        .uid
                        .ok_or_else(|| Error::malformed("signal endpoint is missing its UID"))?;
                    endpoint_count += 1;
                    if endpoint_count > MAX_ENDPOINTS {
                        return Err(Error::limit("diagram graph exceeds the endpoint limit"));
                    }
                    graph
                        .signals
                        .get_mut(&parents[0].uid.unwrap())
                        .unwrap()
                        .terminals
                        .push(uid);
                }
            }
            Ok(())
        })?;
        if root_diagrams != 1 {
            return Err(Error::malformed("expected one root diagram in graph heap"));
        }
        for uid in graph.signals.keys() {
            if !term_lists.contains(uid) {
                return Err(Error::malformed("signal is missing its terminal list"));
            }
        }
        graph.validate_endpoints();
        Ok(graph)
    }

    /// Resolves diagram ownership through saved containment, never wire order.
    pub fn containing_diagram(&self, uid: i32) -> Option<i32> {
        let mut current = uid;
        loop {
            let object = self.objects.get(&current)?;
            if object.class == DIAGRAM {
                return Some(current);
            }
            current = object.parent?;
        }
    }

    /// Checks endpoint identities without inferring direction from list order.
    fn validate_endpoints(&mut self) {
        let mut owners = BTreeMap::new();
        for (&uid, signal) in &self.signals {
            if signal.terminals.len() < 2 {
                self.issues
                    .push(GraphIssue::TooFewEndpoints { signal: uid });
            }
            let mut seen = BTreeSet::new();
            for &terminal in &signal.terminals {
                if !seen.insert(terminal) {
                    self.issues.push(GraphIssue::DuplicateEndpoint {
                        signal: uid,
                        terminal,
                    });
                    continue;
                }
                if let Some(&first) = owners.get(&terminal) {
                    self.issues.push(GraphIssue::SharedTerminal {
                        terminal,
                        first,
                        second: uid,
                    });
                } else {
                    owners.insert(terminal, uid);
                }
                match self.objects.get(&terminal) {
                    None => self.issues.push(GraphIssue::UnresolvedTerminal {
                        signal: uid,
                        terminal,
                    }),
                    Some(object) if !matches!(object.class, TERM | FP_TERM) => {
                        self.issues.push(GraphIssue::NonTerminalEndpoint {
                            signal: uid,
                            object: terminal,
                        });
                    }
                    Some(_) if self.containing_diagram(terminal) != Some(signal.diagram) => {
                        self.issues.push(GraphIssue::CrossDiagramEndpoint {
                            signal: uid,
                            terminal,
                        });
                    }
                    Some(_) => {}
                }
            }
        }
    }
}

/// Decodes the signed, variable-width scalar representation used by heap integers.
fn integer(content: &[u8]) -> Result<i32> {
    if content.len() > 4 {
        return Err(Error::malformed("oversized diagram graph integer"));
    }
    let fill = if content.first().is_some_and(|byte| byte & 0x80 != 0) {
        0xff
    } else {
        0
    };
    let mut bytes = [fill; 4];
    bytes[4 - content.len()..].copy_from_slice(content);
    Ok(i32::from_be_bytes(bytes))
}

/// Rejects an ambiguous saved scalar rather than choosing an occurrence.
fn set_once<T>(field: &mut Option<T>, value: T) -> Result<()> {
    if field.replace(value).is_some() {
        return Err(Error::malformed("duplicate diagram graph field"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    //! Synthetic topology cases for the diagram graph reader.

    use super::*;
    use crate::heap::tags::NODE_LIST;

    fn parse(bytes: &[u8]) -> Result<DiagramGraph> {
        DiagramGraph::parse(bytes)
    }

    /// Encodes heap records independently of the parser, including wide UID attributes.
    fn node(bytes: &mut Vec<u8>, tag: i32, scope: u8, attrs: &[(i8, i32)], content: &[u8]) {
        let tag = u16::try_from(tag + 31).unwrap();
        let size = if content.is_empty() { 0 } else { 6 };
        bytes.push(
            (size << 5) | (u8::from(!attrs.is_empty()) << 4) | (scope << 2) | (tag >> 8) as u8,
        );
        bytes.push(tag as u8);
        if !attrs.is_empty() {
            bytes.push(u8::try_from(attrs.len()).unwrap());
            for &(key, value) in attrs {
                bytes.push(key as u8);
                if let Ok(value) = i16::try_from(value)
                    && value != i16::MIN
                {
                    bytes.extend_from_slice(&value.to_be_bytes());
                } else {
                    bytes.extend_from_slice(&i16::MIN.to_be_bytes());
                    bytes.extend_from_slice(&value.to_be_bytes());
                }
            }
        }
        if !content.is_empty() {
            bytes.push(u8::try_from(content.len()).unwrap());
            bytes.extend_from_slice(content);
        }
    }

    fn open(bytes: &mut Vec<u8>, tag: i32, class: i32, uid: i32) {
        node(bytes, tag, 0, &[(-2, class), (-3, uid)], &[]);
    }

    fn close(bytes: &mut Vec<u8>, tag: i32) {
        node(bytes, tag, 2, &[], &[]);
    }

    fn field(bytes: &mut Vec<u8>, tag: i32, value: u32) {
        node(bytes, tag, 1, &[], &value.to_be_bytes());
    }

    fn signal(bytes: &mut Vec<u8>, uid: i32, ends: &[i32]) {
        node(bytes, SIGNAL_LIST, 0, &[], &[]);
        open(bytes, ARRAY_ELEMENT, SIGNAL, uid);
        node(bytes, TERM_LIST, 0, &[], &[]);
        for &end in ends {
            node(bytes, ARRAY_ELEMENT, 1, &[(-3, end)], &[]);
        }
        close(bytes, TERM_LIST);
        field(bytes, STATE, 1);
        close(bytes, ARRAY_ELEMENT);
        close(bytes, SIGNAL_LIST);
    }

    fn terminal(bytes: &mut Vec<u8>, uid: i32, class: i32, flags: u32) {
        open(bytes, ARRAY_ELEMENT, class, uid);
        field(bytes, OBJ_FLAGS, flags);
        close(bytes, ARRAY_ELEMENT);
    }

    #[test]
    fn reads_fanout_forward_references_and_node_metadata_without_inferring_direction() {
        let mut bytes = Vec::new();
        open(&mut bytes, -7, DIAGRAM, 3);
        signal(&mut bytes, 90_000, &[70_000, 20, 30]);
        node(&mut bytes, NODE_LIST, 0, &[], &[]);
        open(&mut bytes, ARRAY_ELEMENT, 47, 10);
        field(&mut bytes, PRIM_RES_ID, 1057);
        node(&mut bytes, PARM_INDEX, 1, &[], &[0xff]);
        node(&mut bytes, TERM_LIST, 0, &[], &[]);
        open(&mut bytes, ARRAY_ELEMENT, TERM, 20);
        field(&mut bytes, OBJ_FLAGS, 0x8000);
        open(&mut bytes, DCO, 48, 21);
        field(&mut bytes, PARM_INDEX, 2);
        field(&mut bytes, PARAM_IDX, 4);
        close(&mut bytes, DCO);
        close(&mut bytes, ARRAY_ELEMENT);
        close(&mut bytes, TERM_LIST);
        close(&mut bytes, ARRAY_ELEMENT);
        terminal(&mut bytes, 70_000, FP_TERM, 0x20040);
        terminal(&mut bytes, 30, FP_TERM, 0x28040);
        // A reference to the primitive must not overwrite its definition.
        node(&mut bytes, ARRAY_ELEMENT, 1, &[(-3, 10)], &[]);
        close(&mut bytes, NODE_LIST);
        close(&mut bytes, -7);
        let graph = parse(&bytes).unwrap();
        assert!(graph.issues.is_empty());
        assert_eq!(graph.signals[&90_000].terminals, [70_000, 20, 30]);
        assert_eq!(graph.signals[&90_000].state, Some(1));
        assert_eq!(graph.objects[&10].primitive_id, Some(1057));
        assert_eq!(graph.objects[&10].primitive_slot, Some(-1));
        assert_eq!(graph.objects[&20].parent, Some(10));
        assert_eq!(graph.containing_diagram(20), Some(3));
        assert_eq!(graph.objects[&20].dco, Some(21));
        assert_eq!(graph.objects[&20].flags, Some(0x8000));
        assert_eq!(graph.objects[&21].primitive_slot, Some(2));
        assert_eq!(graph.objects[&21].call_slot, Some(4));
    }

    #[test]
    fn retains_unresolved_cross_diagram_duplicate_and_shared_endpoints() {
        let mut bytes = Vec::new();
        open(&mut bytes, -7, DIAGRAM, 3);
        terminal(&mut bytes, 10, FP_TERM, 0);
        signal(&mut bytes, 100, &[10, 10, 999, 3, 20]);
        signal(&mut bytes, 101, &[10]);
        open(&mut bytes, ARRAY_ELEMENT, 33, 40);
        node(&mut bytes, 63, 0, &[], &[]);
        open(&mut bytes, ARRAY_ELEMENT, DIAGRAM, 4);
        terminal(&mut bytes, 20, FP_TERM, 0x8000);
        close(&mut bytes, ARRAY_ELEMENT);
        close(&mut bytes, 63);
        close(&mut bytes, ARRAY_ELEMENT);
        close(&mut bytes, -7);
        let graph = parse(&bytes).unwrap();
        assert_eq!(graph.signals[&100].terminals, [10, 10, 999, 3, 20]);
        assert_eq!(graph.containing_diagram(20), Some(4));
        assert_eq!(graph.objects[&4].parent, Some(40));
        assert_eq!(
            graph.issues,
            [
                GraphIssue::DuplicateEndpoint {
                    signal: 100,
                    terminal: 10
                },
                GraphIssue::UnresolvedTerminal {
                    signal: 100,
                    terminal: 999
                },
                GraphIssue::NonTerminalEndpoint {
                    signal: 100,
                    object: 3
                },
                GraphIssue::CrossDiagramEndpoint {
                    signal: 100,
                    terminal: 20
                },
                GraphIssue::TooFewEndpoints { signal: 101 },
                GraphIssue::SharedTerminal {
                    terminal: 10,
                    first: 100,
                    second: 101
                },
            ]
        );
    }

    #[test]
    fn rejects_ambiguous_or_malformed_identities_and_fields() {
        for kind in 0..7 {
            let mut bytes = Vec::new();
            open(&mut bytes, -7, DIAGRAM, 3);
            match kind {
                0 => {
                    terminal(&mut bytes, 10, TERM, 0);
                    terminal(&mut bytes, 10, TERM, 0);
                }
                1 => node(&mut bytes, ARRAY_ELEMENT, 1, &[(-2, TERM)], &[]),
                2 => node(
                    &mut bytes,
                    ARRAY_ELEMENT,
                    1,
                    &[(-2, TERM), (-3, 10), (-3, 11)],
                    &[],
                ),
                3 => {
                    open(&mut bytes, ARRAY_ELEMENT, TERM, 10);
                    field(&mut bytes, OBJ_FLAGS, 0);
                    field(&mut bytes, OBJ_FLAGS, 1);
                    close(&mut bytes, ARRAY_ELEMENT);
                }
                4 => {
                    node(&mut bytes, SIGNAL_LIST, 0, &[], &[]);
                    open(&mut bytes, ARRAY_ELEMENT, SIGNAL, 100);
                    close(&mut bytes, ARRAY_ELEMENT);
                    close(&mut bytes, SIGNAL_LIST);
                }
                5 => {
                    node(&mut bytes, SIGNAL_LIST, 0, &[], &[]);
                    open(&mut bytes, ARRAY_ELEMENT, SIGNAL, 100);
                    node(&mut bytes, TERM_LIST, 0, &[], &[]);
                    node(&mut bytes, ARRAY_ELEMENT, 1, &[], &[]);
                    close(&mut bytes, TERM_LIST);
                    close(&mut bytes, ARRAY_ELEMENT);
                    close(&mut bytes, SIGNAL_LIST);
                }
                6 => {
                    open(&mut bytes, ARRAY_ELEMENT, TERM, 10);
                    node(&mut bytes, OBJ_FLAGS, 1, &[], &[0; 5]);
                    close(&mut bytes, ARRAY_ELEMENT);
                }
                _ => unreachable!(),
            }
            close(&mut bytes, -7);
            assert!(
                matches!(parse(&bytes), Err(Error::Malformed(_))),
                "case {kind}"
            );
        }
        assert!(parse(&[]).is_err());
        let mut bytes = Vec::new();
        open(&mut bytes, -7, DIAGRAM, 3);
        assert!(parse(&bytes).is_err());
    }

    #[test]
    fn bounds_depth_and_collection_sizes() {
        let mut bytes = Vec::new();
        open(&mut bytes, -7, DIAGRAM, 3);
        for _ in 0..=MAX_DEPTH {
            node(&mut bytes, 63, 0, &[], &[]);
        }
        assert!(
            parse(&bytes)
                .unwrap_err()
                .to_string()
                .contains("nesting limit")
        );
        let mut bytes = Vec::new();
        open(&mut bytes, -7, DIAGRAM, 3);
        for uid in 4..4 + MAX_OBJECTS as i32 {
            terminal(&mut bytes, uid, TERM, 0);
        }
        close(&mut bytes, -7);
        assert!(
            parse(&bytes)
                .unwrap_err()
                .to_string()
                .contains("object limit")
        );
        let mut bytes = Vec::new();
        open(&mut bytes, -7, DIAGRAM, 3);
        signal(&mut bytes, 100, &vec![10; MAX_ENDPOINTS + 1]);
        close(&mut bytes, -7);
        assert!(
            parse(&bytes)
                .unwrap_err()
                .to_string()
                .contains("endpoint limit")
        );
    }

    #[test]
    fn reads_an_empty_diagram_as_a_single_object_without_signals() {
        let mut bytes = Vec::new();
        open(&mut bytes, -7, DIAGRAM, 3);
        close(&mut bytes, -7);
        let graph = parse(&bytes).unwrap();
        assert!(graph.signals.is_empty());
        assert_eq!(graph.objects.len(), 1);
    }

    #[test]
    fn rejects_every_truncated_prefix_without_panicking() {
        let mut bytes = Vec::new();
        open(&mut bytes, -7, DIAGRAM, 3);
        signal(&mut bytes, 100, &[10, 20]);
        node(&mut bytes, NODE_LIST, 0, &[], &[]);
        terminal(&mut bytes, 10, FP_TERM, 0x20040);
        terminal(&mut bytes, 20, FP_TERM, 0x28040);
        close(&mut bytes, NODE_LIST);
        close(&mut bytes, -7);
        assert!(parse(&bytes).unwrap().issues.is_empty());
        for len in 0..bytes.len() {
            assert!(parse(&bytes[..len]).is_err(), "prefix length {len}");
        }
    }
}
