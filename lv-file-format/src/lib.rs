//! Shared, policy-free primitives for reading and writing LabVIEW file formats.

mod bytes;
mod error;
mod path;
mod rsrc;
mod version;
mod xml;

pub use bytes::{Reader, Writer};
pub use error::{Error, Result};
pub use path::{PathEncoding, PathKind, Pth};
pub use rsrc::{
    BlockRef, Coding, FileType, Limits, OwnedRsrc, OwnedSection, ParseOptions, Rsrc, RsrcBuilder,
    SectionRef, encode_zlib,
};
pub use version::Version;
pub use xml::{XmlDocument, XmlKind};
