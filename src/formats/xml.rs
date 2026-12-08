//! Extracts shared analysis facts from LabVIEW project, library, and class XML.

use super::{FileFacts, Version, directive_rule, invalid};
use lv_file_format::{XmlDocument, XmlKind};
use std::io;

/// Reads the document owner's properties without inspecting nested items.
///
/// Requested malformed metadata is reported as `InvalidData`; absent optional
/// properties retain the format's existing false or `None` semantics.
#[cfg(test)]
pub(super) fn read_facts(
    bytes: &[u8],
    expected_root: &str,
    read_version: bool,
    read_description: bool,
) -> io::Result<FileFacts> {
    read_facts_with_members(bytes, expected_root, read_version, read_description, false)
        .map(|(facts, _)| facts)
}

/// Reads owner facts and description directives, optionally listing VI members.
///
/// Owner descriptions are validated even when their rule is disabled because
/// directives can suppress other rules. Directive-only text is not a description.
/// VI items without a URL have no saved member path and are omitted.
pub(super) fn read_facts_with_members(
    bytes: &[u8],
    expected_root: &str,
    read_version: bool,
    read_description: bool,
    read_library_members: bool,
) -> io::Result<(FileFacts, Vec<Vec<u8>>)> {
    let kind = match expected_root {
        "Project" => XmlKind::Project,
        "Library" => XmlKind::Library,
        "LVClass" => XmlKind::Class,
        _ => return Err(invalid(format!("expected XML root {expected_root}"))),
    };
    let document = XmlDocument::parse(bytes, kind).map_err(io::Error::from)?;
    let separate_compiled_code = document
        .source_only()
        .map_err(io::Error::from)?
        .unwrap_or(false);
    let saved_version = if read_version {
        let version = document.version().map_err(io::Error::from)?;
        Some(Version {
            major: version.major,
            minor: version.minor,
        })
    } else {
        None
    };

    let mut directives = Vec::new();
    let description_present = if let Some(text) = document.description().map_err(io::Error::from)? {
        let mut has_prose = false;
        for line in text.lines().map(str::trim) {
            if directive_rule(line.as_bytes()).is_some() {
                directives.push(line.as_bytes().to_vec());
            } else if !line.is_empty() {
                has_prose = true;
            }
        }
        has_prose
    } else {
        false
    };
    let has_description = read_description.then_some(description_present);

    let library_members = if read_library_members && kind == XmlKind::Library {
        Some(document.vi_member_urls().map_err(io::Error::from)?)
    } else {
        None
    };
    let has_mutation_history = (kind == XmlKind::Class).then(|| document.has_mutation_history());

    Ok((
        FileFacts {
            call_inputs: Default::default(),
            separate_compiled_code,
            has_description,
            saved_version,
            debugging_enabled: None,
            has_breakpoints: None,
            auto_error_handling: None,
            has_password: None,
            linked_library: None,
            library_members,
            orphaned_vi: None,
            has_mutation_history,
            terminal_icon_styles: None,
            connector_pane_pattern: None,
            default_string_values: None,
            diagram_string_values: None,
            path_values: None,
        },
        directives,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skips_url_less_vi_items_without_dropping_saved_members_or_owner_facts() {
        let xml = br#"<Library>
            <Property Name="NI.LV.All.SourceOnly" Type="Bool">true</Property>
            <Property Name="NI.Lib.Description" Type="Str">Library description.</Property>
            <Item Name="Attribute" Type="Folder">
                <Item Name="Untitled 8" Type="VI"/>
                <Item Name="member.vi" Type="VI" URL="../member.vi"/>
            </Item>
        </Library>"#;
        let (facts, _) = read_facts_with_members(xml, "Library", false, true, true).unwrap();
        assert_eq!(facts.library_members, Some(vec!["../member.vi".to_owned()]));
        assert!(facts.separate_compiled_code);
        assert_eq!(facts.has_description, Some(true));
    }

    #[test]
    fn rejects_explicitly_empty_vi_member_urls() {
        for url in ["", "   "] {
            let xml =
                format!(r#"<Library><Item Name="member.vi" Type="VI" URL="{url}"/></Library>"#);
            let error =
                read_facts_with_members(xml.as_bytes(), "Library", false, false, true).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            assert_eq!(error.to_string(), "library VI item has an empty URL");
        }
    }
}
