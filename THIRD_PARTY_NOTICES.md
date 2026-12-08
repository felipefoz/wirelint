# Third-party notices and format references

## LabVIEW file-format research

WireLint reads and analyzes LabVIEW files through the shared
[`lv-file-format`](lv-file-format/) crate. The format-level research, the
sources behind each layout, and their licenses are recorded in the crate's
[third-party notices](lv-file-format/THIRD_PARTY_NOTICES.md). They are
[pylabview](https://github.com/mefistotelis/pylabview) (MIT),
[pylavi](https://github.com/marcpage/pylavi) (public domain),
[labview-mcp](https://github.com/Zuehlke/labview-mcp) (MIT),
[lvpm](https://github.com/labview-package-manager/lvpm) (MIT OR Apache-2.0) and
[lvkit](https://github.com/pragmatest-dev/lvkit). Decision
[0050](docs/decisions/0050-shared-labview-format-crate.md) holds the source
policy.

These projects were consulted as descriptions of the file formats. No
third-party implementation code, substantial text, or binary fixtures are
copied into WireLint. Its test inputs are synthetic examples and project-created
LabVIEW files; existing external LabVIEW fixtures were checked read-only during
development.

## How WireLint rules interpret those formats

Each entry below is a choice WireLint makes on top of the format research, with
the crate section that names the sources. Decision records for the rules link
here.

| Rule or reader | WireLint's interpretation | Sources |
|---|---|---|
| `separate-compiled-code` | `SourceOnly` is `viFlags2` bit 10. | [Container, save record, and versions](lv-file-format/THIRD_PARTY_NOTICES.md#rsrc-container-save-record-and-versions) |
| `debugging-status` | Uses pylabview's documented `DebugCapable` bit 9 only. pylavi's mask also includes instrument-state bit 30, which pylabview labels unknown and WireLint does not use. | [`LVSR` flags](lv-file-format/THIRD_PARTY_NOTICES.md#lvsr-flags-bdpw-and-vi-type) |
| `no-breakpoints` | Follows pylavi's explicit `TypeLVSR.BREAKPOINTS_SET` (word 5, mask `0x20000000`, instrument-state bit 29), which pylabview leaves unknown, rather than deriving breakpoints from debugging capability. | [`LVSR` flags](lv-file-format/THIRD_PARTY_NOTICES.md#lvsr-flags-bdpw-and-vi-type) |
| `password-set` | Compares the first `BDPW` hash with the empty-password marker, as pylavi's `has_password` does, and does not keep or expose the hash. | [`LVSR` flags](lv-file-format/THIRD_PARTY_NOTICES.md#lvsr-flags-bdpw-and-vi-type) |
| `auto-error-handling` | Reads `viFlags2` word 1 mask `0x20000000` and skips global (`4`) and polymorphic (`11`) VIs by their `viType`. | [`LVSR` flags](lv-file-format/THIRD_PARTY_NOTICES.md#lvsr-flags-bdpw-and-vi-type) |
| `orphaned-vi` | Reads the owner from the `VILB` link in `LIvi`, with a file-relative path in which each empty component is one level up. The library member URL interpretation was checked against labview-mcp's saved-library fixtures, read-only; the test VI is a user-created sandbox VI. | [Link sections and paths](lv-file-format/THIRD_PARTY_NOTICES.md#link-sections-and-flattened-paths) |
| `file-description` and bookmark ignores | Block-diagram bookmark and `STRG` description reading; object-scoped ignores use the saved label, attachment, and object UID chain. | [Description strings](lv-file-format/THIRD_PARTY_NOTICES.md#description-strings-strg), [Heaps](lv-file-format/THIRD_PARTY_NOTICES.md#heaps-bookmarks-labels-attachments) |
| `terminal-style` | `objFlags` bit `0x04000000` of an `fPTerm` object selects icon style. This is the project's own finding from its 2026-11-20 experiment, not pylabview's. | [Terminal style](lv-file-format/THIRD_PARTY_NOTICES.md#terminal-style) |
| `connector-pane-pattern` | WireLint's own 36-entry name table (`CONNECTOR_PANE_PATTERNS` in `src/rules/quality.rs`) reproduces only the pattern names and terminal counts from labview-mcp's `docs/connector-pane-patterns.tsv` and `docs/connector-pane-typecodes.tsv`, not their per-terminal slot geometry or sample VI names. See [decision 0024](docs/decisions/0024-connector-pane-pattern-rule.md). | [Type descriptors and the connector pane](lv-file-format/THIRD_PARTY_NOTICES.md#type-descriptors-and-the-connector-pane) |
| Default values, name labels, diagram strings | Typed default-data reading from the `FPHb` source heap. See decisions [0027](docs/decisions/0027-typed-default-data-reader.md) and [0030](docs/decisions/0030-front-panel-defaults-from-source-heap.md). | [Default data](lv-file-format/THIRD_PARTY_NOTICES.md#default-data-and-front-panel-values) |
| Diagram graph | Structural topology only; tests use synthetic data and project-owned VIs. | [Diagram graph](lv-file-format/THIRD_PARTY_NOTICES.md#diagram-graph) |
| System Exec command input | Reads `IUVI` static subVI links. The System Exec caller fixtures are original WireLint diagrams. | [Link sections and paths](lv-file-format/THIRD_PARTY_NOTICES.md#link-sections-and-flattened-paths) |
| Path usage | Reads flattened path records and heap identifiers. | [Link sections and paths](lv-file-format/THIRD_PARTY_NOTICES.md#link-sections-and-flattened-paths) |

## Rust dependencies

WireLint uses Clap for the CLI, flate2 for zlib decompression, roxmltree for
XML parsing (through `lv-file-format`), and Serde with serde_yaml_ng for typed
YAML configuration. Each dependency retains its own license; dependency
versions and transitive dependencies are recorded in `Cargo.lock`.
