//! Re-exports the shared structural block-diagram graph from `lv-file-format`.

#[cfg(test)]
pub use lv_file_format::GraphIssue;
pub use lv_file_format::{DiagramGraph, GraphObject};

#[cfg(test)]
use lv_file_format::heap::graph::{MAX_DEPTH, MAX_ENDPOINTS, MAX_OBJECTS};
#[cfg(test)]
use lv_file_format::heap::tags::{ARRAY_ELEMENT, DIAGRAM, FP_TERM, OBJ_FLAGS};
#[cfg(test)]
use std::io;

#[cfg(test)]
const TERM: i32 = 21;
#[cfg(test)]
const SIGNAL: i32 = 23;
#[cfg(test)]
const DCO: i32 = 48;
#[cfg(test)]
const PARAM_IDX: i32 = 189;
#[cfg(test)]
const PARM_INDEX: i32 = 191;
#[cfg(test)]
const PRIM_RES_ID: i32 = 203;
#[cfg(test)]
const SIGNAL_LIST: i32 = 233;
#[cfg(test)]
const STATE: i32 = 246;
#[cfg(test)]
const TERM_LIST: i32 = 268;

#[cfg(test)]
fn parse(bytes: &[u8]) -> io::Result<DiagramGraph> {
    DiagramGraph::parse(bytes).map_err(io::Error::from)
}

#[cfg(test)]
mod tests;
