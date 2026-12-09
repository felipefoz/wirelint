//! Shared, policy-free primitives for reading and writing LabVIEW file formats.

mod blocks;
mod bytes;
mod default_data;
mod error;
pub mod heap;
pub mod links;
#[cfg(feature = "md5")]
pub mod password_hash;
mod path;
mod rsrc;
pub mod vctp;
mod version;
mod vi_tags;
mod xml;

pub use blocks::{
    Bdpw, Dthp, GLOBAL_VI_TYPE, Lvsr, POLYMORPHIC_VI_TYPE, parse_conp_type_id,
    parse_strg_description,
};
pub use bytes::{Reader, Writer};
pub use default_data::{DefaultStringValue, DefaultStrings, read_default_strings};
pub use error::{Error, Result};
pub use heap::graph::{DiagramGraph, GraphIssue, GraphObject, Signal};
pub use heap::{
    ControlDefault, DiagramHeapFacts, DiagramStringConstant, HeapNode, HeapPathValue, ObjectId,
    Scope, SourceHeap,
};
pub use links::{LinkBlock, LinkObject, LinkParseMode, LinkPayload, LinkSection};
pub use path::{PathEncoding, PathKind, Pth};
pub use rsrc::{
    BlockRef, Coding, FileType, Limits, OwnedRsrc, OwnedSection, ParseOptions, Rsrc, RsrcBuilder,
    SectionRef, encode_zlib,
};
pub use vctp::Vctp;
pub use version::Version;
pub use vi_tags::SOURCE_ONLY_TAG;
pub use xml::{XmlDocument, XmlKind};
