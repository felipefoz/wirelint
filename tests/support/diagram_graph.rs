//! Regressions against project-owned saved VIs; synthetic topology cases live in
//! `lv-file-format`.

use crate::formats::read_diagram_graph;
use lv_file_format::heap::tags::{BD_CONST_DCO, FP_TERM};
use std::io;
use std::path::Path;

#[test]
fn reads_saved_control_wire_and_retains_broken_wire_state() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures");
    let credentials = std::fs::read(
        root.join("sast")
            .join("hardcoded-secret-default")
            .join("credentials-separated.vi"),
    )
    .unwrap();
    let graph = read_diagram_graph(&credentials).unwrap().unwrap();
    assert!(graph.issues.is_empty());
    assert_eq!(graph.signals[&20092].terminals, [20067, 20090]);
    assert_eq!(graph.objects[&20067].class, FP_TERM);
    assert_eq!(graph.objects[&20067].dco, Some(20058));
    assert_eq!(graph.objects[&20090].dco, Some(20081));
    assert_eq!(graph.objects[&20067].flags.unwrap() & 0x8000, 0);
    assert_ne!(graph.objects[&20090].flags.unwrap() & 0x8000, 0);
    let broken = std::fs::read(
        root.join("quality")
            .join("debugging-status")
            .join("broken-wire.vi"),
    )
    .unwrap();
    let graph = read_diagram_graph(&broken).unwrap().unwrap();
    assert!(graph.issues.is_empty());
    assert_eq!(graph.signals[&64].terminals, [51, 85]);
    assert_eq!(graph.signals[&64].state, Some(289));
    assert_eq!(graph.objects[&51].dco, Some(43));
    assert_eq!(graph.objects[&43].class, BD_CONST_DCO);
}

#[test]
fn distinguishes_missing_source_from_empty_diagram_and_bad_resource() {
    let no_source = crate::test_support::vi_with_library_link("Owner.lvlib");
    assert!(read_diagram_graph(&no_source).unwrap().is_none());
    assert!(read_diagram_graph(b"not an RSRC").is_err());
}

#[test]
fn rejects_unsupported_duplicate_and_corrupt_diagram_resources() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("sast")
        .join("hardcoded-secret-default")
        .join("credentials-separated.vi");
    let original = std::fs::read(path).unwrap();
    let word = |bytes: &[u8], at: usize| {
        u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap()) as usize
    };
    let info = word(&original, 16);
    let table = info + word(&original, info + 44);
    let count = word(&original, table) + 1;
    let entries = (0..count).map(|i| table + 4 + 12 * i).collect::<Vec<_>>();
    let diagram = *entries
        .iter()
        .find(|&&at| &original[at..at + 4] == b"BDHb")
        .unwrap();
    for kind in 0..5 {
        let mut bytes = original.clone();
        match kind {
            0 => bytes[diagram..diagram + 4].copy_from_slice(b"BDHc"),
            1 => {
                let other = *entries.iter().find(|&&at| at != diagram).unwrap();
                bytes.copy_within(diagram..diagram + 12, other);
            }
            2 => bytes[diagram + 4..diagram + 8].copy_from_slice(&1u32.to_be_bytes()),
            3 => {
                let section = table + word(&bytes, diagram + 8);
                let record = word(&bytes, 24) + word(&bytes, section + 12);
                bytes[record + 8] ^= 0xff;
            }
            4 => {
                bytes[8..12].copy_from_slice(b"LVCC");
                bytes[info + 8..info + 12].copy_from_slice(b"LVCC");
            }
            _ => unreachable!(),
        }
        assert_eq!(
            read_diagram_graph(&bytes).unwrap_err().kind(),
            io::ErrorKind::InvalidData,
            "case {kind}"
        );
    }
}

#[test]
fn reads_existing_vi_fixture_corpus_without_requiring_optional_value_readers() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures");
    for path in crate::scan::discover_files(&root, &[]).unwrap() {
        if path.extension().is_none_or(|ext| ext != "vi") {
            continue;
        }
        let bytes = std::fs::read(root.join(&path)).unwrap();
        read_diagram_graph(&bytes).unwrap_or_else(|error| {
            panic!("graph extraction failed for {}: {error}", path.display())
        });
    }
}
