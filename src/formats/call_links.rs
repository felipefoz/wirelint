//! Bounded decoding of modern `LIbd/BDHP/IUVI` static subVI links.
//!
//! Records have no independent length, so unknown record kinds are errors:
//! searching arbitrary bytes for a VI name cannot establish a call identity.

use super::invalid;
use lv_file_format::{LinkParseMode, LinkPayload, LinkSection, Version};
use std::io;

const MODERN_LINK_VERSION: Version = Version {
    major: 14,
    minor: 0,
    bugfix: 0,
    stage: 4,
    build: 0,
};

/// A saved static callee and the diagram node UIDs that reference it.
#[derive(Debug)]
pub(crate) struct CallLink {
    pub name: Vec<Vec<u8>>,
    pub path: Vec<String>,
    pub nodes: Vec<i32>,
}

/// Reads the version-14-and-newer list layout, rejecting unsupported records.
pub(super) fn parse(bytes: &[u8]) -> io::Result<Vec<CallLink>> {
    let section =
        LinkSection::parse(bytes, MODERN_LINK_VERSION, LinkParseMode::Strict).map_err(|error| {
            match error {
                lv_file_format::Error::Unsupported(message)
                    if message.starts_with("unsupported link kind ") =>
                {
                    invalid(message.replacen(
                        "unsupported link kind ",
                        "unsupported LIbd link kind ",
                        1,
                    ))
                }
                other => io::Error::from(other),
            }
        })?;
    if &section.list_ident != b"BDHP" {
        return Err(invalid("unsupported LIbd root list"));
    }
    let mut links = Vec::with_capacity(section.objects.len());
    for object in section.objects {
        let LinkPayload::SubViCall { nodes, .. } = object.payload else {
            return Err(invalid(format!(
                "unsupported LIbd link kind {:?}",
                String::from_utf8_lossy(&object.ident)
            )));
        };
        let path = object
            .path
            .components
            .into_iter()
            .map(|component| {
                std::str::from_utf8(&component)
                    .map(str::to_owned)
                    .unwrap_or_else(|_| component.iter().map(|byte| char::from(*byte)).collect())
            })
            .collect();
        links.push(CallLink {
            name: object.qualified_name,
            path,
            nodes,
        });
    }
    Ok(links)
}

#[cfg(test)]
mod tests;
