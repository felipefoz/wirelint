# Shared LabVIEW format crate handoff

Decision [0050](./decisions/0050-shared-labview-format-crate.md) is the
authoritative record of the crate scope, format research, and open questions.

## Current state

- `lv-file-format` owns the shared VI/RSRC readers, typed blocks, heap graph,
  and initial link-section parsing and writing.
- WireLint retains rule-fact assembly, suppression policy, and dataflow
  analysis. The tracer is now `src/dataflow.rs`; format readers and adapters
  still live under `src/formats/`.

## Next steps

1. Validate the crate against lvpm's `linkfix` tests on a branch. Add APIs or
   link-tail writers only where the tests require them, including `edit_blocks`
   and class-API/.NET tail reflow.
2. Verify release packaging in `dist-workspace.toml` and move relevant format
   research notices into the crate.
3. Before further VI/RSRC research, follow the local-reference update and
   attribution instructions in `AGENTS.md` and decision 0001.

Last validated on Windows: formatting, Clippy, both fixture scans with zero
analysis errors, and `cargo test --workspace --locked` (23 crate tests, 145
unit tests, and 52 CLI tests).
