//! The crate used the way an external editing tool (lvpm, a future `--fix`) uses
//! it: public items only, no access to crate internals.
//!
//! Each step names the lvpm operation it stands in for. A step that cannot be
//! written against the public API is a gap in the crate, not in this test.

use lv_file_format::{
    Coding, FileType, LinkBlock, LinkObject, LinkParseMode, LinkPayload, LinkSection, Lvsr,
    OwnedRsrc, ParseOptions, PathEncoding, PathKind, Pth, Rsrc, RsrcBuilder, Version, encode_zlib,
};

/// Compiled-code blocks a source-only VI no longer carries (a stand-in list).
const COMPILED: [[u8; 4]; 3] = [*b"VICD", *b"DFDS", *b"TM80"];
const VERSION_20: u32 = 0x2000_8000;
const SOURCE_ONLY: u32 = 1 << 10;

fn pth(kind: PathKind, parts: &[&str]) -> Pth {
    Pth {
        encoding: PathEncoding::Pth0,
        kind,
        components: parts.iter().map(|part| part.as_bytes().to_vec()).collect(),
        zero_length: false,
    }
}

/// `LVSR` of a LabVIEW 20.0 VI with 7 bytes past the 68-byte fixed part, which an
/// editor must carry through unchanged.
fn lvsr() -> Vec<u8> {
    let mut payload = vec![0u8; 75];
    payload[0..4].copy_from_slice(&VERSION_20.to_be_bytes());
    payload[8..12].copy_from_slice(&0x2000_0000u32.to_be_bytes());
    payload[68..].copy_from_slice(&[9, 8, 7, 6, 5, 4, 3]);
    payload
}

fn links(version: Version) -> Vec<u8> {
    let owner = LinkObject {
        ident: *b"VILB",
        qualified_name: Vec::new(),
        path: pth(PathKind::Relative, &["", "Old.lvlib"]),
        flags: 2,
        payload: LinkPayload::LibraryOwner,
    };
    LinkSection {
        list_ident: *b"LVIN",
        header_extra: Vec::new(),
        objects: vec![owner],
    }
    .write(version)
    .unwrap()
}

fn vi() -> Vec<u8> {
    let version = Version::from_word(VERSION_20).unwrap();
    RsrcBuilder::new(FileType::Vi)
        .add_section(*b"LVSR", 0, lvsr())
        .add_section(*b"LIvi", 0, links(version))
        .add_section(*b"BDHb", 0, encode_zlib(b"\0\0\0\0").unwrap())
        .add_section(*b"VICD", 0, vec![0xAA; 33])
        .add_section(*b"DFDS", 0, vec![0xBB; 10])
        .add_section(*b"TM80", 0, vec![0xCC; 5])
        .build()
        .unwrap()
}

#[test]
fn relinks_and_makes_a_vi_source_only_through_the_public_api() {
    let original = vi();
    let mut rsrc = OwnedRsrc::parse(&original).unwrap();

    // lvpm `Rsrc::version`.
    let lvsr = rsrc.lvsr().unwrap();
    let version = lvsr.version().unwrap();
    assert_eq!((version.major, version.minor), (20, 0));

    // lvpm `heap_hash`: inflate the block-diagram heap to hash it.
    let heap = rsrc
        .section(b"BDHb", 0)
        .unwrap()
        .decode(Coding::Zlib)
        .unwrap();
    assert_eq!(heap.as_ref(), [0, 0, 0, 0]);

    // lvpm `fix_vi`: parse a link list, rewrite a path, write it back.
    let mut list = LinkSection::parse(
        rsrc.section(b"LIvi", 0).unwrap().data(),
        version,
        LinkParseMode::Tolerant,
    )
    .unwrap();
    list.objects[0].path = pth(PathKind::Relative, &["", "", "New.lvlib"]);
    let encoded = list.write(version).unwrap();
    rsrc.section_mut(b"LIvi", 0).unwrap().set_data(encoded);

    // lvpm `separate_compiled_code`: set the flag in LVSR without touching its
    // other bytes, drop the compiled blocks, add a block.
    let mut save_record = rsrc.section(b"LVSR", 0).unwrap().data().to_vec();
    Lvsr::patch_vi_flags2(&mut save_record, |flags| flags | SOURCE_ONLY).unwrap();
    rsrc.section_mut(b"LVSR", 0).unwrap().set_data(save_record);
    assert_eq!(rsrc.remove_blocks(&COMPILED).unwrap(), 3);
    rsrc.add_block(*b"VITS", vec![0, 0, 0, 0]).unwrap();

    // Write, then check the result the way a caller must before replacing a file.
    let written = rsrc.write().unwrap();
    let reparsed = Rsrc::parse_with_options(
        &written,
        ParseOptions {
            strict: true,
            ..Default::default()
        },
    )
    .unwrap();
    for ident in COMPILED {
        assert!(reparsed.block(&ident).unwrap().is_none());
    }
    assert_eq!(
        reparsed
            .single_section(b"VITS")
            .unwrap()
            .unwrap()
            .raw_data(),
        [0, 0, 0, 0]
    );
    let flags = reparsed.lvsr().unwrap();
    assert!(flags.separate_compiled_code());
    assert!(flags.auto_error_handling(), "other flag bits are kept");
    let record = reparsed
        .single_section(b"LVSR")
        .unwrap()
        .unwrap()
        .raw_data();
    assert_eq!(
        &record[68..],
        &[9, 8, 7, 6, 5, 4, 3],
        "extra bytes are kept"
    );

    let relinked = reparsed
        .link_section(LinkBlock::Vi, LinkParseMode::Strict)
        .unwrap()
        .unwrap();
    assert_eq!(
        relinked.objects[0].path.components,
        [b"".to_vec(), b"".to_vec(), b"New.lvlib".to_vec()]
    );

    // Untouched sections are byte for byte what they were.
    let before = Rsrc::parse(&original).unwrap();
    assert_eq!(
        reparsed
            .single_section(b"BDHb")
            .unwrap()
            .unwrap()
            .raw_data(),
        before.single_section(b"BDHb").unwrap().unwrap().raw_data()
    );
}
