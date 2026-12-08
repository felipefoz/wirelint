//! Format-level reader for LabVIEW XML project, library, and class files.

use crate::{Error, Result, Version};

/// The LabVIEW XML container kind represented by the document root element.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum XmlKind {
    Project,
    Library,
    Class,
}

impl XmlKind {
    /// Maps a LabVIEW XML file extension (without leading dot) to its container kind.
    pub fn from_extension(extension: &str) -> Option<Self> {
        if extension.eq_ignore_ascii_case("lvproj") {
            Some(Self::Project)
        } else if extension.eq_ignore_ascii_case("lvlib") {
            Some(Self::Library)
        } else if extension.eq_ignore_ascii_case("lvclass") {
            Some(Self::Class)
        } else {
            None
        }
    }

    /// Returns the expected XML root element tag name for this container kind.
    pub fn root_tag(self) -> &'static str {
        match self {
            Self::Project => "Project",
            Self::Library => "Library",
            Self::Class => "LVClass",
        }
    }

    /// Returns the owner description property name for this container kind.
    pub fn description_property(self) -> &'static str {
        match self {
            Self::Project => "NI.Project.Description",
            Self::Library | Self::Class => "NI.Lib.Description",
        }
    }
}

/// A parsed LabVIEW XML container document backed by a borrowed UTF-8 buffer.
pub struct XmlDocument<'a> {
    kind: XmlKind,
    document: roxmltree::Document<'a>,
}

impl<'a> XmlDocument<'a> {
    /// Parses a UTF-8 LabVIEW XML document and verifies its root element tag.
    pub fn parse(bytes: &'a [u8], expected_kind: XmlKind) -> Result<Self> {
        let text = std::str::from_utf8(bytes)
            .map_err(|error| Error::malformed(format!("XML must be UTF-8: {error}")))?;
        let document = roxmltree::Document::parse(text.trim_start_matches('\u{feff}'))
            .map_err(|error| Error::malformed(format!("invalid XML: {error}")))?;
        let expected_root = expected_kind.root_tag();
        if !document.root_element().has_tag_name(expected_root) {
            return Err(Error::malformed(format!(
                "expected XML root {expected_root}"
            )));
        }
        Ok(Self {
            kind: expected_kind,
            document,
        })
    }

    /// Returns the container kind validated during parsing.
    pub fn kind(&self) -> XmlKind {
        self.kind
    }

    /// Reads the owner's `NI.LV.All.SourceOnly` boolean property, when present.
    pub fn source_only(&self) -> Result<Option<bool>> {
        let root = self.document.root_element();
        let mut value = None;
        for property in root.children().filter(|node| {
            node.has_tag_name("Property") && node.attribute("Name") == Some("NI.LV.All.SourceOnly")
        }) {
            if value.is_some() {
                return Err(Error::malformed("duplicate NI.LV.All.SourceOnly property"));
            }
            if property.attribute("Type") != Some("Bool")
                || property.children().any(|node| node.is_element())
            {
                return Err(Error::malformed(
                    "NI.LV.All.SourceOnly must be a Bool property",
                ));
            }
            let text: String = property
                .children()
                .filter_map(|node| node.text().filter(|_| node.is_text()))
                .collect();
            value = Some(match text.trim() {
                "true" => true,
                "false" => false,
                _ => {
                    return Err(Error::malformed(
                        "NI.LV.All.SourceOnly must be true or false",
                    ));
                }
            });
        }
        Ok(value)
    }

    /// Decodes the root `LVVersion` hexadecimal attribute into a LabVIEW version.
    pub fn version(&self) -> Result<Version> {
        let stamp = self
            .document
            .root_element()
            .attribute("LVVersion")
            .ok_or_else(|| Error::malformed("missing root LVVersion attribute"))?;
        if !(7..=8).contains(&stamp.len()) || !stamp.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::malformed("invalid root LVVersion attribute"));
        }
        let word = u32::from_str_radix(stamp, 16)
            .map_err(|_| Error::malformed("invalid root LVVersion attribute"))?;
        Version::from_word(word)
    }

    /// Reads the owner's description property text, when present.
    pub fn description(&self) -> Result<Option<String>> {
        let root = self.document.root_element();
        let property_name = self.kind.description_property();
        let mut value = None;
        for property in root.children().filter(|node| {
            node.has_tag_name("Property") && node.attribute("Name") == Some(property_name)
        }) {
            if value.is_some() {
                return Err(Error::malformed(format!(
                    "duplicate {property_name} property"
                )));
            }
            if property.attribute("Type") != Some("Str")
                || property.children().any(|node| node.is_element())
            {
                return Err(Error::malformed(format!(
                    "{property_name} must be a Str property"
                )));
            }
            let text: String = property
                .children()
                .filter_map(|node| node.text().filter(|_| node.is_text()))
                .collect();
            value = Some(text);
        }
        Ok(value)
    }

    /// Lists saved `URL` attributes of all `VI` items in the document.
    ///
    /// Unsaved VI items without a `URL` attribute are omitted. An explicitly
    /// empty or whitespace-only `URL` attribute is rejected as malformed.
    pub fn vi_member_urls(&self) -> Result<Vec<String>> {
        let mut members = Vec::new();
        for item in self
            .document
            .root_element()
            .descendants()
            .filter(|node| node.has_tag_name("Item") && node.attribute("Type") == Some("VI"))
        {
            let Some(url) = item.attribute("URL") else {
                continue;
            };
            if url.trim().is_empty() {
                return Err(Error::malformed("library VI item has an empty URL"));
            }
            members.push(url.to_owned());
        }
        Ok(members)
    }

    /// Reports whether a class root has nonempty `NI.LVClass.Geneology` content.
    pub fn has_mutation_history(&self) -> bool {
        if self.kind != XmlKind::Class {
            return false;
        }
        self.document.root_element().children().any(|node| {
            node.has_tag_name("Property")
                && node.attribute("Name") == Some("NI.LVClass.Geneology")
                && node.attribute("Type") == Some("Xml")
                && node.children().any(|child| {
                    child.is_element() || child.text().is_some_and(|text| !text.trim().is_empty())
                })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_source_only_version_and_description_for_each_kind() {
        let xml = b"\xef\xbb\xbf<?xml version=\"1.0\"?>\
            <Library LVVersion=\"24008000\">\
            <Property Name=\"NI.LV.All.SourceOnly\" Type=\"Bool\"> true </Property>\
            <Property Name=\"NI.Lib.Description\" Type=\"Str\">Shared library.</Property>\
            <Item Name=\"Untitled 8\" Type=\"VI\"/>\
            <Item Name=\"member.vi\" Type=\"VI\" URL=\"../member.vi\"/>\
            </Library>";
        let doc = XmlDocument::parse(xml, XmlKind::Library).unwrap();
        assert_eq!(doc.kind(), XmlKind::Library);
        assert_eq!(doc.source_only().unwrap(), Some(true));
        assert_eq!(doc.version().unwrap().major, 24);
        assert_eq!(
            doc.description().unwrap().as_deref(),
            Some("Shared library.")
        );
        assert_eq!(doc.vi_member_urls().unwrap(), vec!["../member.vi"]);
        assert!(!doc.has_mutation_history());
    }

    #[test]
    fn detects_class_mutation_history_only_on_root_geneology_property() {
        let with_history = XmlDocument::parse(
            br#"<LVClass><Property Name="NI.LVClass.Geneology" Type="Xml"><History/></Property></LVClass>"#,
            XmlKind::Class,
        )
        .unwrap();
        assert!(with_history.has_mutation_history());

        let nested_only = XmlDocument::parse(
            br#"<LVClass><Item><Property Name="NI.LVClass.Geneology" Type="Xml"><History/></Property></Item></LVClass>"#,
            XmlKind::Class,
        )
        .unwrap();
        assert!(!nested_only.has_mutation_history());
    }

    #[test]
    fn rejects_wrong_root_malformed_properties_and_empty_vi_urls() {
        assert!(XmlDocument::parse(b"<Library/>", XmlKind::Project).is_err());

        let dup = XmlDocument::parse(
            br#"<Project><Property Name="NI.LV.All.SourceOnly" Type="Bool">true</Property><Property Name="NI.LV.All.SourceOnly" Type="Bool">false</Property></Project>"#,
            XmlKind::Project,
        )
        .unwrap();
        assert!(dup.source_only().is_err());

        let empty_url = XmlDocument::parse(
            br#"<Library><Item Name="m.vi" Type="VI" URL="  "/></Library>"#,
            XmlKind::Library,
        )
        .unwrap();
        assert_eq!(
            empty_url.vi_member_urls(),
            Err(Error::malformed("library VI item has an empty URL"))
        );
    }
}
