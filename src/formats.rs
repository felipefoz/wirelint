//! Shared facts and dispatch for native VI/RSRC and XML LabVIEW formats.

mod call_links;
mod heap;
mod rsrc;
mod suppression;
mod xml;

pub(crate) use call_links::CallLink;
pub use heap::DiagramStringConstant;
pub use lv_file_format::DefaultStringValue;
#[cfg(test)]
pub(crate) use lv_file_format::GraphIssue;
pub use lv_file_format::PathKind;
pub(crate) use lv_file_format::{DiagramGraph, GraphObject};
pub use suppression::{Directive, ObjectId, SourceHeap};

use std::io;
use std::path::{Path, PathBuf};

/// One scalar path value and the source object that owns it.
#[derive(Clone, Debug)]
pub struct PathValue {
    pub object: Option<ObjectId>,
    pub label: Option<Vec<u8>>,
    pub constant: bool,
    pub kind: PathKind,
    /// Path components retain their original bytes, including non-UTF-8 data.
    pub components: Vec<Vec<u8>>,
}

/// Resolves VI comment arrows; XML description directives remain file-wide.
///
/// Invalid or ambiguous saved references return an analysis error, never a
/// file-wide fallback. Unlinked front-panel labels do not supply directives.
pub fn read_directives(
    path: &Path,
    bytes: &[u8],
    bookmarks: Vec<Vec<u8>>,
) -> io::Result<Vec<Directive>> {
    if path
        .extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| {
            ["lvproj", "lvlib", "lvclass"]
                .iter()
                .any(|kind| extension.eq_ignore_ascii_case(kind))
        })
    {
        Ok(bookmarks
            .into_iter()
            .map(|text| Directive { text, object: None })
            .collect())
    } else {
        rsrc::read_directives(bytes)
    }
}

/// Extracts saved diagram topology on demand, without launching LabVIEW.
///
/// Missing source is `None`; unresolved connections are graph issues, not proof
/// of safety. This foundation does not resolve callees or perform taint analysis.
pub fn read_diagram_graph(bytes: &[u8]) -> io::Result<Option<DiagramGraph>> {
    rsrc::read_diagram_graph(bytes)
}

/// Reads static call identities for VI-family resources.
pub(crate) fn read_call_links(path: &Path, bytes: &[u8]) -> io::Result<Option<Vec<CallLink>>> {
    if !path
        .extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| {
            ["vi", "vit", "vim"]
                .iter()
                .any(|kind| extension.eq_ignore_ascii_case(kind))
        })
    {
        return Ok(None);
    }
    rsrc::read_call_links(bytes)
}

/// Generic per-rule call evidence and unresolved input paths.
#[derive(Debug, Default)]
pub struct CallEvidence {
    pub calls: Vec<i32>,
    pub incomplete: Vec<(i32, String)>,
}

/// LabVIEW major and minor release numbers, ordered numerically.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Version {
    pub major: u8,
    pub minor: u8,
}

impl Version {
    /// Parses a major.minor configuration value with representable components.
    pub fn parse(text: &str) -> Option<Self> {
        let (major, minor) = text.split_once('.')?;
        if major.is_empty()
            || minor.is_empty()
            || !major.bytes().all(|byte| byte.is_ascii_digit())
            || !minor.bytes().all(|byte| byte.is_ascii_digit())
        {
            return None;
        }
        let major = major.parse().ok()?;
        let minor = minor.parse().ok()?;
        (major <= 99 && minor <= 9).then_some(Self { major, minor })
    }

    /// Decodes the major and minor BCD digits of a LabVIEW version word.
    fn from_word(word: u32) -> io::Result<Self> {
        let version = lv_file_format::Version::from_word(word).map_err(io::Error::from)?;
        Ok(Self {
            major: version.major,
            minor: version.minor,
        })
    }
}

impl std::fmt::Display for Version {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}.{}", self.major, self.minor)
    }
}

/// Facts shared by all rules; extracted once for each analyzed file.
#[derive(Debug)]
pub struct FileFacts {
    /// Path constants and scalar control defaults, when requested.
    pub path_values: Option<Vec<PathValue>>,
    /// Evidence for enabled call-oriented rules, keyed by rule ID.
    pub call_inputs: std::collections::BTreeMap<&'static str, CallEvidence>,
    pub separate_compiled_code: bool,
    pub has_description: Option<bool>,
    pub saved_version: Option<Version>,
    /// Stored DebugCapable flag; absent for controls and XML containers.
    pub debugging_enabled: Option<bool>,
    /// Stored breakpoints-set flag; absent for controls and XML containers.
    pub has_breakpoints: Option<bool>,
    /// Stored automatic error handling flag; absent for controls and XML containers.
    pub auto_error_handling: Option<bool>,
    /// Whether a password is set; absent for controls and XML containers.
    pub has_password: Option<bool>,
    /// Path to the owning library relative to the VI file, when present in its link table.
    pub linked_library: Option<PathBuf>,
    /// VI member URLs listed by an `.lvlib`, when requested.
    pub library_members: Option<Vec<String>>,
    /// Whether a scanned owning library omits this VI from its member list.
    pub orphaned_vi: Option<bool>,
    /// Whether an `.lvclass` has nonempty content in its root geneology property.
    pub has_mutation_history: Option<bool>,
    /// Each front-panel terminal's icon-style flag, in heap order; absent for
    /// controls and XML containers.
    pub terminal_icon_styles: Option<Vec<bool>>,
    /// Index (0-35) of the VI's connector pane pattern among LabVIEW's 36
    /// fixed terminal layouts; absent for controls and XML containers.
    pub connector_pane_pattern: Option<u8>,
    /// String defaults of a VI's front-panel controls, from `FPHb`, when requested.
    pub default_string_values: Option<Vec<DefaultStringValue>>,
    /// Scalar string constants stored in a VI's block-diagram source heap.
    pub diagram_string_values: Option<Vec<DiagramStringConstant>>,
}

/// Reads path values from VI source heaps without using the host filesystem.
pub fn read_path_values(path: &Path, bytes: &[u8]) -> io::Result<Option<Vec<PathValue>>> {
    let extension = path.extension().and_then(|value| value.to_str());
    if !extension.is_some_and(|extension| {
        ["vi", "vit", "vim"]
            .iter()
            .any(|candidate| extension.eq_ignore_ascii_case(candidate))
    }) {
        return Ok(None);
    }
    rsrc::read_path_values(bytes).map(Some)
}

/// Reads a length-prefixed flattened string and advances past it on success.
///
/// Truncated or out-of-range data returns `InvalidData` without moving the cursor.
pub(crate) fn read_flattened_string<'a>(
    bytes: &'a [u8],
    cursor: &mut usize,
) -> io::Result<&'a [u8]> {
    let length = rsrc::number(bytes, *cursor)?;
    let start = cursor
        .checked_add(4)
        .ok_or_else(|| invalid("RSRC range overflow"))?;
    let value = rsrc::slice(bytes, start, length)?;
    *cursor = start + length;
    Ok(value)
}

/// Optional file facts requested for the active rule set.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FactOptions {
    pub version: bool,
    pub description: bool,
    pub password: bool,
    pub orphaned_vi: bool,
    pub connector_pane_pattern: bool,
    pub default_strings: bool,
}

/// Reads a VI-family RSRC file or an XML project/library/class document.
///
/// Missing XML source-only or description properties mean false. When
/// `read_version` is true, missing or malformed version metadata is an error.
/// When `read_password` is true, malformed BDPW metadata is an error.
/// XML owner descriptions are always validated to extract suppression directives.
/// Malformed documents and unsupported binary layouts return `InvalidData`,
/// never an assumed value.
#[cfg(test)]
pub fn read_facts(
    path: &Path,
    bytes: &[u8],
    read_version: bool,
    read_description: bool,
    read_password: bool,
) -> io::Result<FileFacts> {
    read_facts_with_options(
        path,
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

/// Reads requested facts and suppression directives for a VI-family or XML file.
pub fn read_facts_with_options(
    path: &Path,
    bytes: &[u8],
    options: FactOptions,
) -> io::Result<(FileFacts, Vec<Vec<u8>>)> {
    let xml = path.extension().and_then(|value| value.to_str());
    match xml {
        Some(extension) if extension.eq_ignore_ascii_case("lvproj") => {
            xml::read_facts_with_members(
                bytes,
                "Project",
                options.version,
                options.description,
                false,
            )
        }
        Some(extension) if extension.eq_ignore_ascii_case("lvlib") => xml::read_facts_with_members(
            bytes,
            "Library",
            options.version,
            options.description,
            options.orphaned_vi,
        ),
        Some(extension) if extension.eq_ignore_ascii_case("lvclass") => {
            xml::read_facts_with_members(
                bytes,
                "LVClass",
                options.version,
                options.description,
                false,
            )
        }
        _ => rsrc::read_facts_with_options(bytes, options),
    }
}

/// Extracts the rule ID from an exact, case-sensitive two-token directive.
///
/// The `#` must be the first byte. Only ASCII whitespace separates tokens.
pub fn directive_rule(text: &[u8]) -> Option<&[u8]> {
    if !text.starts_with(b"#") {
        return None;
    }
    let mut tokens = text
        .split(|byte| byte.is_ascii_whitespace())
        .filter(|part| !part.is_empty());
    if tokens.next()? != b"#wirelint-ignore" {
        return None;
    }
    let rule = tokens.next()?;
    tokens.next().is_none().then_some(rule)
}

/// Creates a contextual format error without substituting a setting value.
fn invalid(message: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flattened_strings_are_bounded_and_can_be_read_from_a_stream() {
        let bytes = b"x\0\0\0\x03a\0b\0\0\0\0";
        let mut cursor = 1;
        assert_eq!(read_flattened_string(bytes, &mut cursor).unwrap(), b"a\0b");
        assert_eq!(read_flattened_string(bytes, &mut cursor).unwrap(), b"");
        assert_eq!(cursor, bytes.len());
        for bytes in [b"\0\0\0".as_slice(), b"\0\0\0\x02a"] {
            let mut cursor = 0;
            assert!(read_flattened_string(bytes, &mut cursor).is_err());
            assert_eq!(cursor, 0);
        }
    }

    #[test]
    fn saved_bookmark_arrows_identify_the_same_objects_as_value_extraction() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("fixtures");
        for (group, rule) in [
            ("quality", "path-usage"),
            ("sast", "hardcoded-secret-default"),
        ] {
            let path = root.join(group).join(rule).join("linked-ignore.vi");
            let bytes = std::fs::read(&path).unwrap();
            let directives = read_directives(&path, &bytes, Vec::new()).unwrap();
            let target = directives
                .iter()
                .find(|directive| directive_rule(&directive.text) == Some(rule.as_bytes()))
                .unwrap()
                .object
                .unwrap();
            if rule == "path-usage" {
                let values = read_path_values(&path, &bytes).unwrap().unwrap();
                assert!(
                    values.iter().any(|value| value.object == Some(target)),
                    "target {target:?}; values {values:?}"
                );
            } else {
                let facts = read_facts_with_options(
                    &path,
                    &bytes,
                    FactOptions {
                        default_strings: true,
                        ..Default::default()
                    },
                )
                .unwrap()
                .0;
                let objects: Vec<_> = facts
                    .diagram_string_values
                    .unwrap()
                    .iter()
                    .map(|value| value.object)
                    .collect();
                assert!(
                    objects.contains(&Some(target)),
                    "target {target:?}; objects {objects:?}"
                );
            }
        }
        let path = root
            .join("sast")
            .join("system-exec-command-input")
            .join("linked-ignore.vi");
        let bytes = std::fs::read(&path).unwrap();
        let links = read_call_links(&path, &bytes).unwrap().unwrap();
        let graph = read_diagram_graph(&bytes).unwrap();
        let inputs = crate::rules::sast::system_exec::analyze_links(&links, graph.as_ref());
        assert_eq!(inputs.calls, [9200, 9300]);
        assert!(inputs.incomplete.is_empty());
        let directives = read_directives(&path, &bytes, Vec::new()).unwrap();
        assert!(directives.iter().any(|directive| directive.object
            == Some(ObjectId {
                heap: SourceHeap::Diagram,
                uid: 9200,
            })));
    }

    #[test]
    fn reads_owner_xml_properties_for_all_xml_extensions() {
        for (extension, root) in [
            ("lvproj", "Project"),
            ("lvlib", "Library"),
            ("LVCLASS", "LVClass"),
        ] {
            for (property, expected) in [
                ("", false),
                (
                    r#"<Property Name="NI.LV.All.SourceOnly" Type="Bool">false</Property>"#,
                    false,
                ),
                (
                    r#"<Property Type="Bool" Name="NI.LV.All.SourceOnly"> true </Property>"#,
                    true,
                ),
            ] {
                let xml = format!("\u{feff}<?xml version=\"1.0\"?><{root}>{property}</{root}>");
                assert_eq!(
                    read_facts(
                        Path::new(&format!("file.{extension}")),
                        xml.as_bytes(),
                        false,
                        false,
                        false,
                    )
                    .unwrap()
                    .separate_compiled_code,
                    expected
                );
            }
        }
    }

    #[test]
    fn ignores_nested_properties_comments_and_escaped_property_names() {
        let xml = br#"<Project>
            <!-- <Property Name="NI.LV.All.SourceOnly" Type="Bool">true</Property> -->
            <Item><Property Name="NI.LV.All.SourceOnly" Type="Bool">true</Property></Item>
        </Project>"#;
        assert!(
            !xml::read_facts(xml, "Project", false, false)
                .unwrap()
                .separate_compiled_code
        );
        assert!(xml::read_facts(
            br#"<Project><Property Name="NI.LV.All.Source&#79;nly" Type="Bool">true</Property></Project>"#,
            "Project", false, false
        ).unwrap().separate_compiled_code);
    }

    #[test]
    fn rejects_invalid_xml_values_and_duplicate_settings() {
        for xml in [
            "<Project>",
            "<Library/>",
            r#"<Project><Property Name="NI.LV.All.SourceOnly" Type="Str">true</Property></Project>"#,
            r#"<Project><Property Name="NI.LV.All.SourceOnly" Type="Bool">yes</Property></Project>"#,
            r#"<Project><Property Name="NI.LV.All.SourceOnly" Type="Bool"/></Project>"#,
            r#"<Project><Property Name="NI.LV.All.SourceOnly" Type="Bool">true<Item/></Property></Project>"#,
            r#"<Project><Property Name="NI.LV.All.SourceOnly" Type="Bool">false</Property><Property Name="NI.LV.All.SourceOnly" Type="Bool">true</Property></Project>"#,
        ] {
            assert!(
                xml::read_facts(xml.as_bytes(), "Project", false, false).is_err(),
                "{xml}"
            );
        }
    }

    #[test]
    fn reads_xml_version_as_a_hexadecimal_word() {
        for (stamp, major, minor) in [
            ("19008000", 19, 0),
            ("20008000", 20, 0),
            ("21308000", 21, 3),
            ("9008000", 9, 0),
        ] {
            let xml = format!(r#"<Project LVVersion="{stamp}"/>"#);
            assert_eq!(
                xml::read_facts(xml.as_bytes(), "Project", true, false)
                    .unwrap()
                    .saved_version,
                Some(Version { major, minor })
            );
        }
        for xml in [
            "<Project/>",
            r#"<Project LVVersion=""/>"#,
            r#"<Project LVVersion="1"/>"#,
            r#"<Project LVVersion="0x20008000"/>"#,
            r#"<Project LVVersion="100000000"/>"#,
            r#"<Project LVVersion="2a008000"/>"#,
        ] {
            assert!(
                xml::read_facts(xml.as_bytes(), "Project", true, false).is_err(),
                "{xml}"
            );
            assert!(
                xml::read_facts(xml.as_bytes(), "Project", false, false).is_ok(),
                "{xml}"
            );
        }
    }

    #[test]
    fn reads_nonempty_owner_descriptions_for_all_xml_extensions() {
        for (extension, root, property) in [
            ("lvproj", "Project", "NI.Project.Description"),
            ("lvlib", "Library", "NI.Lib.Description"),
            ("lvclass", "LVClass", "NI.Lib.Description"),
        ] {
            for (content, expected) in [("", false), (" \n\t ", false), ("A description.", true)] {
                let xml = format!(
                    r#"<{root}><Property Name="{property}" Type="Str">{content}</Property></{root}>"#
                );
                assert_eq!(
                    read_facts(
                        Path::new(&format!("file.{extension}")),
                        xml.as_bytes(),
                        false,
                        true,
                        false
                    )
                    .unwrap()
                    .has_description,
                    Some(expected)
                );
            }
            let xml = format!("<{root}/>");
            assert_eq!(
                read_facts(
                    Path::new(&format!("file.{extension}")),
                    xml.as_bytes(),
                    false,
                    true,
                    false
                )
                .unwrap()
                .has_description,
                Some(false)
            );
        }
    }

    #[test]
    fn ignores_nested_descriptions_and_rejects_malformed_owner_descriptions() {
        assert_eq!(
            xml::read_facts(
                br#"<Project><Item><Property Name="NI.Project.Description" Type="Str">Nested</Property></Item></Project>"#,
                "Project",
                false,
                true
            )
            .unwrap()
            .has_description,
            Some(false)
        );
        for xml in [
            r#"<Project><Property Name="NI.Project.Description" Type="Bool">true</Property></Project>"#,
            r#"<Project><Property Name="NI.Project.Description" Type="Str">A</Property><Property Name="NI.Project.Description" Type="Str">B</Property></Project>"#,
            r#"<Project><Property Name="NI.Project.Description" Type="Str"><String>A</String></Property></Project>"#,
        ] {
            for read_description in [false, true] {
                assert!(
                    xml::read_facts(xml.as_bytes(), "Project", false, read_description).is_err(),
                    "{xml}"
                );
            }
        }
    }

    #[test]
    fn xml_directives_are_standalone_owner_description_lines() {
        let xml = br#"<Project>
            <Property Name="NI.Project.Description" Type="Str">&#35;wirelint-ignore saved-version
                <![CDATA[#wirelint-ignore separate-compiled-code]]>
            </Property>
            <Item><Property Name="NI.Project.Description" Type="Str">#wirelint-ignore file-description</Property></Item>
        </Project>"#;
        for read_description in [false, true] {
            let (facts, directives) =
                xml::read_facts_with_members(xml, "Project", false, read_description, false)
                    .unwrap();
            assert_eq!(facts.has_description, read_description.then_some(false));
            assert_eq!(
                directives,
                vec![
                    b"#wirelint-ignore saved-version".to_vec(),
                    b"#wirelint-ignore separate-compiled-code".to_vec(),
                ]
            );
        }
        let (facts, directives) = xml::read_facts_with_members(
            br#"<Project><Property Name="NI.Project.Description" Type="Str">Text mentioning #wirelint-ignore saved-version
#wirelint-ignore saved-version extra
#WireLint-ignore saved-version</Property></Project>"#,
            "Project", false, true, false,
        ).unwrap();
        assert_eq!(facts.has_description, Some(true));
        assert!(directives.is_empty());
    }

    #[test]
    fn reads_library_member_urls_only_when_requested() {
        let xml = br#"<Library>
            <Item Name="Group" Type="Folder">
                <Item Name="child.vi" Type="VI" URL="Subfolder/child.vi"/>
            </Item>
            <Item Name="root.vi" Type="VI" URL="root.vi"/>
        </Library>"#;
        assert_eq!(
            xml::read_facts_with_members(xml, "Library", false, false, true)
                .unwrap()
                .0
                .library_members,
            Some(vec!["Subfolder/child.vi".to_owned(), "root.vi".to_owned()])
        );
        assert_eq!(
            xml::read_facts_with_members(
                br#"<Library><Item Name="missing-url.vi" Type="VI"/></Library>"#,
                "Library",
                false,
                false,
                false,
            )
            .unwrap()
            .0
            .library_members,
            None
        );
        assert!(
            xml::read_facts_with_members(
                br#"<Library><Item Name="empty-url.vi" Type="VI" URL=""/></Library>"#,
                "Library",
                false,
                false,
                true,
            )
            .is_err()
        );
    }

    #[test]
    fn reads_mutation_history_only_from_the_class_root() {
        for (extension, root, contents, expected) in [
            (
                "lvclass",
                "LVClass",
                r#"<Property Name="NI.LVClass.Geneology" Type="Xml"><History/></Property>"#,
                Some(true),
            ),
            ("lvclass", "LVClass", "", Some(false)),
            (
                "lvclass",
                "LVClass",
                r#"<Property Name="NI.LVClass.Geneology" Type="Xml">  <![CDATA[ ]]>
</Property>"#,
                Some(false),
            ),
            (
                "lvclass",
                "LVClass",
                "<Item><Property Name=\"NI.LVClass.Geneology\" Type=\"Xml\">history</Property></Item>",
                Some(false),
            ),
            (
                "lvclass",
                "LVClass",
                r#"<Property Name="NI.LVClass.Geneology" Type="Xml">history</Property>"#,
                Some(true),
            ),
            (
                "lvclass",
                "LVClass",
                "<Property Name=\"NI.LVClass.Geneology\" Type=\"Str\">history</Property>",
                Some(false),
            ),
            (
                "lvlib",
                "Library",
                r#"<Property Name="NI.LVClass.Geneology" Type="Xml"/>"#,
                None,
            ),
            ("lvproj", "Project", "", None),
        ] {
            let xml = format!("<{root}>{contents}</{root}>");
            let facts = read_facts(
                Path::new(&format!("file.{extension}")),
                xml.as_bytes(),
                false,
                false,
                false,
            )
            .unwrap();
            assert_eq!(facts.has_mutation_history, expected, "{xml}");
        }
    }
}
