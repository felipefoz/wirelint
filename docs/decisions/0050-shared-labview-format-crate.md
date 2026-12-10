# Shared LabVIEW format crate

- Status: Accepted
- Date: 2026-12-08

This record is also a handoff. Part 1 is the decision. Parts 2 to 6 hold the
research behind it, with each claim marked by how well it is verified, so work
can resume without redoing the survey. Source locations in WireLint are
accurate as of commit `5b62d12` and will drift.

## Part 1: Decision

### Context

About 6.3k of the 8.8k lines in `src/` are VI/RSRC format code
(`src/formats/`), and it has grown by rule rather than by layer:

- `rsrc.rs` (1.6k lines) mixes container walking, per-block decoders, fact
  assembly (`read_facts_with_orphaned_vi`, about 240 lines) and roughly 800
  lines of test fixture builders.
- WireLint has three `PTH0` parsers: `rsrc::read_pth0`, `path_values.rs` and
  `call_links.rs` (`Reader::path`).
- `FileFacts` is keyed by rule ID (`call_inputs`), and
  `read_facts_with_orphaned_vi` takes eight positional flags that mirror which
  rules are enabled. `directive_rule` hardcodes `#wirelint-ignore`.
- Tests in `formats.rs`, `rsrc.rs` and `heap/graph/tests.rs` reach into
  `rules::sast`, `scan::discover_files` and `test_support`.

[lvpm](https://github.com/labview-package-manager/lvpm) (`src/linkfix.rs`,
2.6k lines) independently implements an owned, writable RSRC container, `PTH0`,
link-section rewriting and `LVSR` handling. The same format knowledge therefore
exists in two Rust code bases with opposite strategies: WireLint is read-only
and strict (unknown records are errors), and lvpm edits files in place and
keeps unknown tails raw.

### Decision

- Move format code into a library crate in a Cargo workspace with the
  `wirelint` binary. Name it `lv-file-format`, license it MIT, and keep it
  `publish = false` until lvpm has adopted it and the API has settled; then
  move it to its own repository and publish it.
- The crate contains no policy: no rule IDs, no configuration, no
  `#wirelint-ignore`. `FileFacts` assembly, suppression directives, dataflow,
  and taint analysis stay in WireLint. The crate owns format-level decoding
  for VI/RSRC and LabVIEW XML project, library, and class files; WireLint
  continues to decide how decoded values become rule facts.
- Layers:
  - byte reader and writer primitives (big-endian integers, alignment, Pascal
    strings, bounded counts);
  - `Version` with major, minor, bugfix, stage and build;
  - one `Pth` for `PTH0`, `PTH1` and `PTH2`;
  - the RSRC container with header chain, blocks, sections and codings;
  - typed block decoders;
  - per-kind link decoders;
  - the heap and diagram graph;
  - format-level readers for LabVIEW XML project, library, and class files.

  Typed accessors live on the container, so cross-block dependencies (the
  version from `LVSR`, type descriptors from `VCTP`) are resolved in one
  place.
- Strict by default: malformed and unsupported input return different typed
  errors, never a panic, an assertion or an assumed value. Container checks
  that pylavi asserts (header copy equal, offsets increasing and aligned) are
  an opt-in strict mode. A tolerant mode that scans for the next link record,
  as lvpm does, is opt-in and limited to kinds no decoder knows.
- Lossless: untouched sections keep their raw bytes, so writing a parsed file
  reproduces it exactly. Edited sections are re-encoded and verified by
  comparing decompressed contents (see Part 2, round trip).
- Minimal dependencies: `flate2` and the existing `roxmltree` XML reader, with
  hashing behind an optional feature. WireLint's current XML reader uses
  `roxmltree` for root, direct-child, descendant, attribute, and text queries.
  lvpm uses `quick-xml` to locate source-only XML tags while preserving and
  editing the original byte ranges. These are different jobs, so the first
  XML migration keeps `roxmltree`; changing to `quick-xml` would require
  preserving current tree-query and malformed-input behavior and is not a
  prerequisite for the shared crate.
- Source policy: pylabview, pylavi, labview-mcp and lvpm are format references
  under [decision 0001](0001-project-identity-and-format-references.md).
  Porting a table or layout from an MIT or public-domain source is allowed only
  with attribution in the crate's notices, and each ported item names its
  source. `rea-labview-file-format` is a hint only (Part 3). A fact from it is
  used only after it is confirmed against pylabview or a corpus.

### Alternatives

- **Keep `src/formats/` in the binary crate and only reorganize it.** Fixes the
  mess but leaves lvpm with its own copy of the container and link code, and
  keeps XML-format interpretation unavailable to the shared library.
- **Depend on lvpm's code.** It is a package manager with network, database and
  Windows dependencies, and its container is not shaped for read-only analysis.
- **Port pylabview wholesale.** labview-mcp estimates about 11k lines for a
  read-only metadata port and 27.6k for a full one (its `FINDINGS.md`, reported
  by an agent, not re-read). The crate grows by need instead, starting from
  what both projects already use.
- **Start in a separate repository.** Better for reuse, but the fixtures and
  tests live here and the API will change a lot during the restructure.

### Consequences

- Workspace changes are needed in `dist-workspace.toml` (`members =
  ["cargo:."]`), CI, the packaging assets and `cargo llms-txt`. Each is its own
  step.
- This record amends decision 0001: the references now cover reading and
  writing, and the source policy above applies.
- `THIRD_PARTY_NOTICES.md` and lvpm's `PROVENANCE.md` should be consolidated in
  the crate's own notices.
- The crate uses MIT, which is already one of lvpm's offered licenses.

## Part 2: Format knowledge

Evidence labels: **read** means I opened the source in this session;
**reported** means a research agent reported it and I did not re-read it;
**measured** means the source states it was measured against real files or
LabVIEW loads, which I did not reproduce.

### Container (RSRC)

| Fact | Evidence |
|---|---|
| Layout: two identical 32-byte headers; section data follows the first; the second header is followed by the block-info list header, block headers (4-byte ident, count minus 1, offset), 20-byte section starts, and section names. | read (pylabview wiki `RSRC-Format.md`, `LVrsrcontainer.py`) |
| pylabview walks a chain of RSRC headers until one points at itself; lvpm requires exactly two identical headers; pylavi handles one header plus its copy. | read / reported |
| A block has 1 to N sections, each with an index, optional name offset (`0xFFFFFFFF` is none) and data offset; each section's data is a u32 length plus payload. WireLint's `single_payload` assumes one section. | read |
| Section coding is per block: none, `COMP` (zero-mask), zlib (u32 uncompressed length then zlib stream) or XOR. `VarCodingBlock` picks zlib from LabVIEW 6.0. Blocks known to be zlib-coded include VCTP, FPHb, BDHb, DFDS, TM80, GCDI and VICD. | read (`LVblock.py`); block list reported (rea) |
| Format version 3 is `RSRC\r\n`; version 2 and earlier use `RSRC\0\0`. Creators include `LBVW`, plus `ResC` and `Doug` for old files. pylavi rejects anything but version 3 and creators `LBVW`/`WLin`/NUL. | reported |
| NI-enforced open checks: map directly after data, `dataSize` multiple of 4, `dataOffset` at least `0x20`, every ref entry claimed by exactly one type, attribute bits restricted. pylavi asserts the same kind of invariants. | reported; confirm against a corpus |
| `.lvclass`, `.lvlib` and `.lvproj` are XML, not RSRC. | reported (labview-mcp) |
| Searching file bytes for a block name gives false hits because malleable VIs embed whole VIs with their own maps; always walk the file's own block map. | reported (labview-mcp) |

### Round trip

- **Measured (labview-mcp):** rebuilding with pylabview is not byte-identical
  to LabVIEW's save, because LabVIEW compresses at zlib level 9 and pylabview
  at level 6 (`78 DA` vs `78 9C`), which changes section lengths and shifts
  every offset. Block-by-block comparison of decompressed sections passed on
  38 of 38 VIs and typedefs. After its patches, 1,940 of 1,941 NI example
  files round-trip (`Word Finder.vi` fails in the heap writer), 1,937 decode
  identically and the other 4 differ only in compiled code.
- Consequence: byte equality is the test for *untouched* sections only.
- Unparsed blocks fall back to raw bytes and stay lossless. labview-mcp's
  sample measured raw fallbacks for VITS (37 of 38 files) and for link blocks
  with unknown kinds (up to 7 of 38).

### Version word

- Layout (**read**, pylabview `LVmisc.py:178`, pylabview wiki `Version-Bits.md`,
  agreed by pylavi): major tens bits 28 to 31, major ones 24 to 27, minor 20 to
  23, bugfix 16 to 19, stage 13 to 15 (1 development, 2 alpha, 3 beta,
  4 release), build thousands bit 12, then hundreds, tens and ones nibbles.
  Example: `0x21008000` is 21.0 release.
- WireLint and lvpm keep only major and minor. pylabview's layout gates use the
  full version, for example `>= 14.0.0 stage 3`, `>= 8.5.0.1` and
  `>= 10.0 release`, so the crate keeps all five components and offers a
  major.minor comparison for configuration values.
- `rea-labview-file-format` claims a 4-bit stage with 8 meaning release.
  **Rejected:** pylabview and pylavi disagree with it. A typical release value
  decodes the same either way.

### `LVSR` (save record)

| Fact | Evidence |
|---|---|
| Version word at 0, `execFlags` at 4, `viFlags2` at 8, `instrState` at 24, `viType` (u16) at 34. WireLint reads exactly these, all inside the first 68 bytes. | read |
| Record sizes by version: 68 (6.0.1), 96 (7.1), 120 (8.6b7 to 10.0b84), 136 (10.0 to 13), 137 (14.0). Fields are version-gated (7.0, 8.0, 10.0 release). The decoder must accept all sizes and keep any extra bytes. | read (pylabview comments); pylavi test samples reported from 8.2.1 to 23d6 |
| Bytes beyond a version's nominal size must be kept; version 14 has 7 extra, and dropping them fails the password check. With `LVSR` unparsed the version must come from `vers`, otherwise `BDPW` loses `hash_2` on 8.2 files. | measured (labview-mcp patches `lvsr-keep-bytes-beyond-version`, `file-version-from-vers-when-lvsr-raw`) |
| `SourceOnly` is `viFlags2` bit 10; `DefaultErrorHandling` is `viFlags2` bit 29. | read (pylabview `LVinstrument.py`); same masks in pylavi (`SEPARATE_CODE` word 1 `0x400`, `AUTO_ERROR_HANDLING` word 1 `0x20000000`) |
| `DebugCapable` is `instrState` bit 9. pylavi's `DEBUGGABLE` also tests bit 30 (`0x40000200`). WireLint uses bit 9 only. | read / reported |
| Breakpoints: pylavi's `BREAKPOINTS_SET` is word 5 mask `0x20000000` (`instrState` bit 29), which WireLint reads. pylabview leaves bit 29 unknown and puts `HasSetBP` at `execFlags` bit 12, annotated "in LV14: Execution, Suspend when called". On pylavi's fixtures, `no-breakpoints` fires on `add_breakpoints.vi` and on none of the `empty*.vi` files, which supports bit 29. That depends on the fixture really holding breakpoints, and neither bit was confirmed in LabVIEW. labview-mcp's finding that bit 29 was clear in all 2,150 corpus files shows only that those files had none. | read / partly checked; see [decision 0015](0015-no-breakpoints-rule.md) |
| Other pylavi flag masks (reentrancy `0x01000000` or `0x20`, shared clones `0x80`, inline word 1 `0x20000`, run-on-open, locked, clear indicators, suspend on run): not compared with pylabview. | reported only |
| `viType` values for global (4) and polymorphic (11) VIs; these carry no connector pane and may carry the auto-error flag. WireLint handles both (decisions 0034, 0035). | read (decisions) |
| `Field90`: 16 zero bytes in 2015-saved files and the MD5 of nothing in 2019 and later; 2016 to 2018 not measured. | measured (labview-mcp) |

### `BDPW` (password)

- Layout: `password_md5` (16 bytes), `hash_1` (16), and from LabVIEW 8.0 `hash_2`
  (16). Chunk 0 is the unsalted MD5 of the password, and an empty password is
  `d41d8cd98f00b204e9800998ecf8427e`. **read** (pylabview `LVblock.py:4293`,
  `hasHash2`; lvpm `linkfix.rs`; labview-mcp located only).
- `hash_1 = MD5(password_md5 + LIBN + LVSR + salt)`, where `LIBN` is the library
  names joined with `:` (empty if the block is absent) and `LVSR` is the whole
  raw save record, including bytes beyond its nominal size. **read** (pylabview
  `recalculateHash1`; lvpm `separate_compiled_code` computes the same value).
  **Consequence: any edit to `LVSR` invalidates `hash_1` on a file with a
  `BDPW` block.**
- `hash_2 = MD5(hash_1 + MD5(heap content))`, where the heap is `BDHc`, `BDHb` or
  `BDHP`, and `MD5("")` when there is no block-diagram heap. **read** (pylabview
  `recalculateHash2`). lvpm hashes the inflated heap without its 4-byte length
  prefix. **Consequence: any edit to the block-diagram heap invalidates
  `hash_2`.** The tags and the compiled-code blocks are not covered (lvpm).
- Salt: three little-endian `u32` terminal counts (number, string, path) of the
  connector pane's function type descriptor, found through `CPC2`, else by
  scanning the function descriptors from the last; pylabview falls back to a
  brute-force scan of all three counts and treats files before 12.0 as unsalted.
  lvpm instead searches counts up to 256 each by increasing sum and also accepts
  an empty salt, which it measured on LabVIEW 10.0 files. **read**; the 10.0
  unsalted case is **measured** by lvpm only.
- Both projects refuse to rewrite a file whose stored hashes do not verify
  against the computed ones; a fix must do the same and never guess.
- **Measured here (2026-12-09)** with `OwnedRsrc::verify_password_hashes`: both
  formulas and the salt search hold on 49 of the 50 `BDPW` blocks in WireLint's
  LabVIEW 24.0 fixtures (salts such as (2, 0, 0); one file has none). The
  remaining file, `suppressed-control-command.vi`, verifies `hash_1` but not
  `hash_2`. Its version before commit `147aede` verifies both, and the commit
  grew it by seven bytes while renaming the directive text, so its heap was edited
  outside LabVIEW and `hash_2` was left stale. Tools that edit a heap without
  recomputing `hash_2` exist in this repository's own history; a stale file is
  refused, and whether a caller may repair one is WireLint's policy, not the
  crate's.
- Cost: a valid file verifies in about 72 microseconds. A hash that never
  verifies is refused after about 4.9 seconds in a release build, because the
  search exhausts 256 counts of each kind (about 16.7 million MD5 computations);
  a debug build is roughly thirty times slower. Deriving the counts from the
  connector pane (`CPC2`, then the function descriptors) would avoid the search
  and is not implemented.
- Later chunks beyond `hash_2` are not understood. lvpm recomputes the hashes
  when it flips the source-only flag, which is why the crate needs MD5 (Part 5).

### Paths

| Fact | Evidence |
|---|---|
| `PTH0`: `"PTH0"`, u32 length, u16 type (0 absolute, 1 relative), u16 count, then 1-byte-length Pascal components. LabVIEW sometimes writes a "phony" `PTH0` of eight zero bytes (length 0, type 0, no components); lvpm preserves it with a `zero` flag. | read (pylabview `LVclasses.py:159`, lvpm) |
| `PTH1`/`PTH2`: ident, u32 length, a 4-byte kind (`unc `, `!pth`, `abs `, `rel `), then 16-bit-length strings; `PTH2` strings are UTF-8 (the UTF-8 detail is pylavi-reported). | read (pylabview `LVPath1`) / reported |
| A relative path starts from the VI's own folder with a leading empty component, and each further empty component goes up one level (lvpm). labview-mcp states relative paths are relative to the file and that WireLint drops empty components. **Checked:** WireLint keeps empty components and turns each into `..` (`rsrc.rs:628`, `read_vilb_path`). A crate-level test should pin the join rule. | read |
| Absolute paths start with a drive letter or a `<vilib>`-style token component. | read (lvpm) |

### `VITS` (VI tags)

| Fact | Evidence |
|---|---|
| `u32` tag count, then per tag a `u32`-length string name and a variant. The count and the length fields are big-endian. | read (pylabview `VITS` class, `LVblock.py`; lvpm `tag_source_only`) |
| From LabVIEW 15.0 each variant is preceded by its own `u32` length; earlier files have none. Layout is taken from the first tag, or from the version when the block is empty. | measured (lvpm: 88 of 88 tagged 15.0 VIs sized, 1763 of 1763 13.0/14.0 VIs unsized) |
| `NI.LV.All.SourceOnly` holds a Boolean. Its variant is the `LVSR` version word, then a 17-byte record whose value is the byte at index 12: `01` true, `00` false. | measured (lvpm for `true`; **`false` read from `separate-compiled-code/embedded.vi`**, the only fixture whose tag is false, which confirms the layout for both values) |
| Of WireLint's 53 binary fixtures, 51 hold the tag as true and 2 as false. In 44 of the true ones the tag is the first entry with a sized variant; stripping it and re-adding it reproduces the block byte for byte. | measured (WireLint's `round_trips_every_real_binary_fixture_losslessly`) |
| lvpm's `tag_source_only` returns early when the name is present, whatever its value, so a file whose tag is false keeps it false. Whether LabVIEW then recompiles such a VI was not tested. | read (lvpm); **open** |

`OwnedRsrc::set_vi_tag(SOURCE_ONLY_TAG, value)` inserts a missing tag first,
changes only the value byte of an existing tag, and leaves a matching tag
alone. It refuses a name that occurs with a layout it does not recognize. The
`false` encoding is measured from one file only.

### Link sections (`LIvi`, `LIbd`, `LIfp`, `LIds`)

| Fact | Evidence |
|---|---|
| List grammar: u16 `1` (root), 4-byte list ident, an optional pre-14 header (Pascal string padded to 2, then a u16 word count and that many words), u32 count, then repeated u16 `2` plus an object, ending with u16 `3`. | read (pylabview `LVblock.py:2245`) |
| Each object starts `ident`, pad to 4, qualified name (u32 count then Pascal strings), pad to 2, a path, then a flag: 4 bytes from 8.6, 1 byte at 8.5, absent before 8.5. Bools are 1 byte from 4.5 and 2 before. Padding is relative to the section position, so any edit re-pads every later object. | read (`LVlinkinfo.py:29`) |
| pylabview has a decoder per kind (114 constructor branches, about 80 classes) and **raises** on an unknown ident. lvpm instead scans for the next `2` plus a plausible ident whose basic part parses; it lists `TCPI` (seen in OpenGDS) as a kind pylabview lacks. | read |
| Class-link tails: from version 16 an ancestor list plus one byte follows the API cache; from 20 a class-parents list follows. Without them pylabview leaves the whole block raw. `LIbd` also carries `TCPI` records. | measured (labview-mcp patches `class-link-tail-*`, `class-link-tcpi-*`; load tests in LabVIEW 2026, 15 loads only without the tail and 16 only with it, 19 only without the list and 20 only with it); lvpm's code carries the same layout and cites 19,000 tails measured |
| lvpm's `NO_PADS` list (kinds whose tail can shift freely) and its recompute of API-class, .NET and `VILSPathRef` tails are the writer knowledge to port; the `VILB` entry takes the owner's `<vilib>`-token path after relink. | read (lvpm `linkfix.rs:520` onward) |
| WireLint decodes only `LIbd/BDHP/IUVI` (version 14 and later) and finds the owner library by searching `LIvi` for a single `VILB` followed by a `PTH0`. | read |

### Type descriptors (`VCTP`) and connector pane

- Variable-size field: an i16 when the value is at most `0x7FFF`, otherwise an
  i32 with bit 31 set. For writing, the 4-byte value is the 2-byte form's value
  plus 2 for a main-list descriptor, and plus 4 for a nested one (plus 2 before
  8.0).
  pylabview reads this form but wrote the 2-byte one. **Measured** (labview-mcp
  patches `td-size-4byte-*`; a rebuilt `VCTP` is byte-identical to LabVIEW's and
  loads).
- A descriptor is `size | u16 (flags << 8 | code) | body | [label if flag 0x40]`.
  Type `0xF0` is a function; `0xF1` a typedef wrapper; `0xF2` marks polymorphic
  VIs (no connector pane); `0x50` a cluster (global VIs). (rea and labview-mcp
  agree on the function and typedef codes; reported.)
- Set and Map are main types `0x73` and `0x74`, not refnums. pylabview parsed
  them as refnums, losing a Map's key and value indices. Confirmed by two
  independent sources.
- The connector pane pattern is `rest16 >> 3`, must be below 36, and the pane
  id is `4800 + pattern`. (labview-mcp, reported; WireLint implements this.)
- Refnum edge cases: RefType `0x27` (.NET Core) carries an assembly-qualified
  name and must be kept as raw; RefType 29 (user-defined tag flatten) has a
  second padded string. A variant inside a type descriptor stores types inline,
  while a variant in default data uses consolidated types. (measured, from
  labview-mcp's patches.)

### Heaps (`FPHb`, `BDHb`, `BDHc`, `FPHc`, `BDHP`, `FPHP`)

- `BDHc`/`BDHb` are inflated with `flate2` after a 4-byte length. WireLint walks
  the tag tree (tag, scope, size, attributes, varint length). pylabview's
  tables: `HEAP_FORMAT`, `NODE_SCOPE`, `SL_SYSTEM_TAGS`, `OBJ_FIELD_TAGS` and
  `SL_CLASS_TAGS` in `LVheap.py`. (Locations from labview-mcp, reported.)
- Terminal style is `objFlags` bit 26 of `fPTerm` (a set bit means icon style).
  It is supported by its distribution across a corpus, not by toggling it in
  LabVIEW. (labview-mcp, reported; WireLint implements it.)
- Stripping compiled code to make a VI source-only: lvpm clears the
  `viFlags2` bit, adds the `NI.LV.All.SourceOnly` VI tag and removes its
  23-block `COMPILED_BLOCKS` list; labview-mcp's script removes
  `VICD, GCDI, NUID, SUID, BNID, CNST, LPIN` and keeps `TM80` and `DFDS` (the
  data space, without which a VI does not load). The two lists differ and have
  not been reconciled. lvpm measured that the flag alone is not enough.

## Part 3: Source assessment

| Source | Revision | License | Role | Notes |
|---|---|---|---|---|
| pylabview | `bc31b96` | MIT | Primary | Full read and write, XML export, about 32.8k lines. `LVblock.py` (7.0k), `LVlinkinfo.py` (4.5k), `LVdatatype.py` (3.4k), `LVheap.py` (2.9k). Layout authority except where measured corrections below apply. |
| pylavi | `55acb23` | Public domain | `LVSR` semantics, container invariants | Read-only; about 2.6k lines; asserts abort the whole file; decodes only `LVSR`, `BDPW`, `vers`; no zlib; fixtures are tiny LabVIEW 21 to 26 files; `LVSR` test bytes from 8.2.1 to 23d6. Its comparisons with pylabview were written from memory by the agent. |
| labview-mcp | `b74355c` | MIT | Measured corrections | C# with no RSRC writer; native decoders are ported from WireLint v0.2.0 (MIT notice in `LvFileAudit.cs`); everything else runs a bundled, patched pylabview (32 patches, applied to the runtime copy only; provenance in `tools/pylabview/VENDOR.md`). Its offline cross-check on 2,150 files agreed with pylabview on every field. Its `VENDOR.md` cites pylabview commit `69768647…`, which is **not in the local pylabview clone**, so treat its patches as measurements, not upstream behavior. `AIXML_Full.md` at its root is about AI-XML authoring, not the binary format. |
| lvpm | `911eed8` | MIT OR Apache-2.0 | Writable container and link rewriting | Needs no heap decoding beyond inflating `BDHc`/`BDHb`. Uses `anyhow` and `quick-xml`. Refuses files before 8.6 by its own policy; the format does not require it. `PROVENANCE.md` documents its sources. |
| rea-labview-file-format | n/a (not a git repository) | None stated | Hints only | No license, README, author or provenance statement. Findings come from disassembling NI's shared libraries and the LabVIEW 2026 Q3 (26.3.1) Linux build, citing NI symbol names and addresses, so it is not clean-room, and whether its reuse is compatible with NI's license terms is not decided here. Covers container validation, `VCTP` and type codes, and the version word. Does not cover heaps, link info or DFDS. Its `typecode_registrations.txt` lists `0x20` as both `gVoidFactory` and `gBooleanU16Factory`, so that list is unreliable. It contains `.claude/settings.json`, which enables a plugin; it was not acted on, and the folder should not be used as a working directory for Claude Code. |

No outright contradiction between sources was found apart from the version
stage claim (rejected above). Points where sources differ in strictness or scope
are listed under open items.

### Test strategy findings

- WireLint's own fixtures are synthetic or project-created. lvpm's measurements
  come from real packaged VIs, and labview-mcp has 208 real VI-family fixtures
  (5.2 MB), skipping NI `vi.lib` tests when it is absent. pylavi's fixtures are
  3 to 8 KB per-flag VIs.
- The crate needs: a shared synthetic fixture builder (moved from the
  `rsrc.rs` test modules); a per-flag fixture set in pylavi's style; a
  parse-then-write equality test on every fixture; a decompressed-section
  comparison for edited files; and truncation tests (every prefix of each
  fixture returns an error without panicking, as WireLint's
  `rejects_every_truncated_prefix_without_panicking` already does).

### Unverified research leads: Ryan Pacini's VI File Format article

[Ryan Pacini's article](https://ryanpacini.com/posts/vifileformat/) describes
observations from LabVIEW 2021 and includes example VIs. Keep it as a lead for
future investigation, not as an implementation authority: the article is
explicitly interpretive, the page does not state a license for reuse, and at
least one listed size is inconsistent (`BDPW` is labeled 384 bytes while its
three listed 16-byte fields total 48 bytes). Do not copy its code, diagrams,
text, or VIs into the crate.

| Lead from the article | Current crate coverage | Follow-up before relying on it |
|---|---|---|
| `vers` version chunk: packed version plus version and info strings | Version parsing currently uses `LVSR`; there is no typed `vers` decoder | Check the layout against pylabview and saved files, especially whether `vers` can safely supply the version when `LVSR` is absent or unsupported |
| `ICON`, `icI4` and `icI8` icon image chunks, described as 32x32 images at 1, 4 and 8 bits per pixel | No typed icon decoder | Verify chunk lengths, pixel ordering, and version differences against real VIs before exposing an image API |
| `VITS` tag `NI_IconEditor`, with version-dependent image-layer data | `OwnedRsrc::set_vi_tag` handles a targeted Boolean tag, not general tag or icon-editor decoding | Compare each described variant with actual LabVIEW-saved files; do not infer a general `VITS` parser from this one tag |
| `LIBN` owning-library names | The password-hash implementation reads and joins these names internally; there is no public typed accessor | Cross-check the article's count/string layout and assess whether a format-level accessor is useful |
| Additional chunk identifiers listed without a documented payload layout | No decoder implied by the identifier alone | Treat as names to search for in a corpus, not evidence of their contents |

The article's container overview is not a reason to change the crate's
container parser. Compare any future claim with the sources and invariants in
this decision and with a file corpus first. Add the article to
`lv-file-format/THIRD_PARTY_NOTICES.md` only if later implementation relies on
its format descriptions; a research lead alone does not imply code reuse.

## Part 4: Proposed API

The exact signatures are open; this is the intended shape.

```rust
let rsrc = Rsrc::parse(&bytes)?;             // borrows; Rsrc::into_owned() to edit
let lvsr = rsrc.lvsr()?;                      // version(), flags(), vi_type()
let version = lvsr.version();                 // Version { major, minor, bugfix, stage, build }
let links = rsrc.link_list(LinkList::Vi)?;    // LinkObject { kind, qualified_name, path, .. }
let heap = rsrc.block_diagram_heap()?;        // inflates on demand, resolves VCTP

// lvpm-style edit
let mut rsrc = rsrc.into_owned();
rsrc.section_mut(b"LIvi", 0)?.set(links.write(version)?)?;
let out = rsrc.write();                       // untouched sections reproduced exactly
```

### API status

The sketch above is aspirational. What exists today is confirmed by
`lv-file-format/tests/consumer_workflow.rs`, an integration test that uses only
public items, the way lvpm or a future `--fix` would, and by a block-edit pass
over every real binary fixture in WireLint's tests. lvpm itself was not touched.

| Operation an editing tool needs (lvpm's name) | Call |
|---|---|
| Parse and write a container (`Rsrc::parse`, `write`) | `OwnedRsrc::parse`, `OwnedRsrc::write`; untouched files reproduce their bytes |
| Version (`Rsrc::version`) | `OwnedRsrc::lvsr()?.version()` |
| Find and replace a section | `section`, `section_mut`, `OwnedSection::set_data` |
| Read or write a zlib-coded section (`heap_hash`) | `OwnedSection::decode(Coding::Zlib)`, `set_decoded` |
| Parse and write a link list (`LinkSection`) | `LinkSection::parse(.., LinkParseMode::Tolerant)`, `write`; unknown tails are guarded by `NO_PAD_KINDS` |
| Build or edit a path (`Pth`) | `Pth` with public fields, `parse`, `write` |
| Set a flag in `LVSR` and keep its extra bytes | `Lvsr::patch_vi_flags2`, `patch_instrument_state` |
| Keep `BDPW` consistent with an `LVSR` or heap edit | `verify_password_hashes()` before, `refresh_password_hashes(&salt)` after (feature `md5`) |
| Set the source-only VI tag (lvpm `tag_source_only`) | `OwnedRsrc::set_vi_tag(SOURCE_ONLY_TAG, true)`; creates `VITS` when absent |
| Drop compiled blocks, add a block (`edit_blocks`) | `OwnedRsrc::remove_blocks`, `add_block` |
| Verify the result before replacing a file | `Rsrc::parse_with_options` with `strict: true`, then compare sections |

Not yet available, and needed before lvpm or `--fix` can finish the same jobs:
per-kind class-API and .NET link tails, `VILSPathRef`
access, and the lvpm-specific path and tree logic, which is policy and stays in
lvpm. The API takes `&[u8; 4]`
identifiers and returns `Result<_, Error>`; `Error` implements
`std::error::Error`, so it works with `anyhow`.

- Sections are addressed by `(ident, index)`; `Section::data()` applies the
  coding and returns the decoded bytes.
- `Error` distinguishes `Malformed`, `Unsupported` and `Limit`, converts to
  `io::Error` (`InvalidData`) for WireLint, and works with `anyhow` in lvpm.
- A `Limits` value bounds counts and sizes (WireLint's `MAX_LINKS` of 100,000,
  64 name parts and 128 path components; labview-mcp's 4,096 blocks and 64 MiB
  inflate cap are comparable). Untrusted input must never allocate without a
  bound.
- `LinkObject` has decoded known kinds, plus `Raw { ident, tail }` that exists
  only when the tolerant boundary scan is enabled. Callers that need certainty
  (WireLint) reject `Raw`.

## Part 5: Write support for `--fix`

Added 2026-12-08 after the `Rsrc` and link migration. The roadmap lists an
opt-in `--fix` as exploration only ([roadmap](../roadmap.md)). This part records
what the crate must be able to do so that choosing to build it later does not
force a redesign. It does not commit WireLint to any fix.

### Division of responsibility

- The crate owns **how to change bytes safely**: typed edit operations on a
  parsed file, lossless writing, and checks that an edit touched only what it
  meant to. It stays policy-free: no rule IDs and no notion of "safe fix".
- WireLint owns **what to change and whether it may**: mapping a finding to a
  fix, the safe/unsafe classification, `--fix`/preview/rule selection, conflict
  handling between fixes, and reporting applied and remaining findings.

### What the crate has and lacks

| Need | State |
|---|---|
| Untouched sections reproduced byte for byte; edited sections repacked with correct offsets | Done (`OwnedRsrc`, `write`, `write_repacked`) |
| Decoded content of untouched sections unchanged after an edit | Tested (`repacking_an_edit_keeps_untouched_sections_and_their_decoded_content`) |
| Link section and `PTH0` writers | Done for `IUVI`, `VILB` and raw tails; no other kinds |
| Typed setters for `LVSR` flags that keep bytes beyond the nominal record size | Missing; `Lvsr` is read-only |
| Zlib-coded sections re-encoded (`BDHb`, `VCTP`, ...) | `encode_zlib` exists; coded-section edit helper missing |
| Heap edits | Missing. Prefer same-size in-place patches of a known field to a general heap writer: labview-mcp's heap writer failed on one of 1,941 files |
| `BDPW` `hash_1`/`hash_2` recomputation with salt recovery (Part 2) | Done: `OwnedRsrc::verify_password_hashes` before an edit, `refresh_password_hashes` after, behind the default-on `md5` feature. **Required for every `LVSR` edit and every block-diagram heap edit.** Salt comes from a bounded search; deriving it from `VCTP`/`CPC2` is not implemented |
| Block-list edits: drop whole blocks, add a block, rebuild the block-info list | Missing (`OwnedRsrc` edits section data only); lvpm's `edit_blocks` is the model |
| `VITS` tag insertion (`NI.LV.All.SourceOnly`) | Done: `OwnedRsrc::set_vi_tag` (layout in Part 2) |
| Unknown-kind link tails that moved when a section changed size | The crate's `Raw` write copies them verbatim; lvpm refuses unless the shift is a multiple of 4 or the kind is known not to pad (`NO_PADS`) |
| XML source-preserving edits (`.lvlib`, `.lvclass`, `.lvproj`) | Missing. `roxmltree` exposes byte ranges for nodes and attributes (to confirm for 0.21), so a range-based patch may avoid adding `quick-xml` |

### Requirements

1. **Lossless gate before any edit.** A section may be edited only if
   `write(parse(section))` reproduces its bytes. This matters for the tolerant
   link mode: `Raw` tails are kept verbatim, but padding is relative to the
   section position, so any size change re-pads later objects. Refuse to edit
   what does not round trip.
2. **Edits are explicit and verifiable.** An edit names `(block, section)` and
   the change. After writing, the file is re-parsed, every other section is
   compared (raw bytes, or decompressed contents for coded sections), and
   WireLint re-runs the rule to confirm the finding is gone.
3. **Integrity side effects are part of the edit, not the caller's problem.**
   `BDPW` `hash_1` covers `LVSR` and `hash_2` covers the block-diagram heap
   (Part 2), so an edit to either must recompute them, and must first verify
   that the stored hashes match, refusing the file otherwise. lvpm measured that
   setting the source-only flag needs more still: a VI tag and removal of the
   compiled blocks. Each fixable change needs its own list of side effects,
   measured against a real LabVIEW load.
4. **No fix is "safe" until LabVIEW loads the result.** There is no LabVIEW in CI.
   Until a fix has a recorded load test (as labview-mcp did for its patches), it
   is at best an unsafe fix behind explicit opt-in, previewed by default.
5. **Conflicting fixes** are detected by `(ident, section index, byte range)`
   overlap, so WireLint can reject or order them. Fixes to different sections of
   one file are applied in a single parse-edit-write pass, not one write each.
6. **File handling is WireLint's.** Write to a temporary file in the same folder
   and rename it over the original, keep the original untouched on any
   verification failure, and accept that LabVIEW may hold the file open (Windows
   locks, source-control state). This follows
   [decision 0002](0002-windows-linux-compatibility.md). lvpm's `fix_vi` and
   `write_replacement` are a working precedent (read): edit a trial copy so a
   half-applied change is never written, write a uniquely named temporary file
   with `sync_all`, rename it over the original, remove it on failure, and offer
   a dry run.
7. **Version gates are measured, not assumed.** lvpm refuses link edits before
   LabVIEW 8.6 (its own policy, not the format's) and before 10.0, because
   rewriting the links of a LabVIEW 9 VI sent LabVIEW 2026's compiler into
   endless recursion on project load (measured by lvpm, 2026-10). A fix needs
   a recorded minimum version and must leave older files untouched.

### Candidate fixes, by how much write support each needs

This is an assessment, not a plan. Rule behavior and bit meanings are those of
Part 2, including its open items.

| Rule | Possible fix | Needs | Concern |
|---|---|---|---|
| `auto-error-handling` | Set `viFlags2` bit 29 | `Lvsr` setter, `BDPW` `hash_1`/`hash_2` | Whether compiled code depends on the flag is unmeasured |
| `debugging-status` | Clear `instrState` bit 9 | `Lvsr` setter, `BDPW` hashes | Compiled code may assume debugging; unmeasured |
| `no-breakpoints` | Clear breakpoints | `Lvsr` setter, a heap edit, `BDPW` hashes | Bit 29 versus `execFlags` bit 12 is an open item |
| `password-set` | Remove the password | `BDPW` rewrite | Setting chunk 0 to the empty-password MD5 is not the same as a LabVIEW-made unlock; may be undesirable to automate |
| `separate-compiled-code` | Mark source-only | `VITS` tag, block removal, `BDPW` hashes (lvpm does exactly this) | The most invasive; two conflicting compiled-block lists (Part 2) |
| `terminal-style` | Flip `objFlags` bit 26 | Same-size heap patch, `BDPW` `hash_2` | The bit meaning is the project's own finding |
| `orphaned-vi` | Add the VI to its library | XML edit of the `.lvlib` | Changes a different file than the finding's |
| `file-description` | None | n/a | Needs text a tool cannot invent |
| `connector-pane-pattern`, SAST rules | None | n/a | Not mechanically fixable |

No candidate avoids the `BDPW` recomputation, so the first useful milestone is
the `Lvsr` setter together with MD5, salt recovery, the lossless gate and the
verification pass. It supports the cheapest candidates and exercises the whole
pipeline. It should be implemented together with a decision on the
fix model, not before.

### Alternatives

- **Typed setters per block** (`Lvsr::with_auto_error_handling(bool)`), over
  `OwnedSection::set_data` with caller-built bytes. Preferred: the crate keeps
  the layout knowledge and the preservation of extra bytes in one place.
- **Generic byte-range patches only.** Simpler, but pushes layout knowledge into
  WireLint and makes the lossless and side-effect checks easy to skip.
- **Delegate fixes to LabVIEW (VI Server) instead of editing files.** Safest for
  integrity but needs a LabVIEW installation, which contradicts WireLint being an
  independent static analyzer. Worth recording as the reference oracle for
  validating file edits rather than as the fix mechanism.

## Part 6: Handoff

### Status (as of commit `9dd5f98`, 2026-12-09)

Decided and unchanged: the crate name (`lv-file-format`), MIT license, the
workspace split, layering, strictness, losslessness, source policy, and the
inclusion of XML format readers. Whether lvpm adopts the crate before or after
publication is open.

Implemented in `lv-file-format` (all with tests):
- Primitives and errors: bounded `Reader`/`Writer`, typed `Error`
  (`Malformed`, `Unsupported`, `Limit`), five-component `Version`.
- Paths: `Pth` for PTH0/PTH1/PTH2, parse and write.
- XML: `XmlDocument`, `XmlKind` (roxmltree).
- Container: `Rsrc` (borrowed), `OwnedRsrc` (editable), `RsrcBuilder`, zlib
  coding (`encode_zlib`, `OwnedSection::decode`/`set_decoded`), lossless write,
  `write_repacked`, `remove_blocks`, `add_block`, `lvsr()`.
- Block decoders: `Lvsr` (reads, plus `patch_vi_flags2` and
  `patch_instrument_state`), `Bdpw`, `Dthp`, `Vctp`, `STRG`, `CONP`.
- `BDPW` integrity: `verify_password_hashes()` and
  `refresh_password_hashes(&salt)` in `password_hash.rs`, behind the default
  feature `md5`.
- VI tags: `OwnedRsrc::set_vi_tag(SOURCE_ONLY_TAG, value)` in `vi_tags.rs`.
- Heap: version-b walker, `DiagramGraph`, extractors, default-data reader.
- Links: `LinkSection` strict and tolerant parse, lossless write, `NO_PAD_KINDS`
  guard against uneven shifts of raw tails, `Writer::position`.

WireLint uses the crate for all format reads. The `VILB` owner lookup uses the
typed link API in tolerant mode (`4b9f55f`). `read_pth0` and the raw byte scan
are gone. WireLint depends on the crate with `default-features = false`; a
dev-dependency enables `md5` for the real-fixture tests. CI and the release
gate run `--workspace` tests and Clippy (`3c79ae8`). Format notices live in
`lv-file-format/THIRD_PARTY_NOTICES.md`, with a rule-level table in the root
file. The crate has its own `llms.txt` pair (`cargo llms-txt --path
lv-file-format`, recorded as an amendment to decision 0047).

Verification in place:
- Every `tests/fixtures` binary round-trips byte for byte; the block-edit
  pass removes and adds blocks on each one; `BDPW` verifies on 49 of 50 blocks
  (one stale `hash_2`, refused); the `VITS` tag is checked on all 53 fixtures,
  and 44 of them also have the tag stripped and re-added to reproduce the block.
- Lint and security output on `tests/fixtures` is identical to the baseline
  recorded before the migration (0 analysis errors).
- Full suite: `cargo test --workspace` passes (crate, WireLint, CLI).

### Decisions taken after the migration (2026-12-09)

- **Compiled-block list: lvpm's 23-block list is the working choice.** lvpm's
  list is measured (97 VIPM packages: present in embedded VIs, in at most 0.1%
  of separate ones). The labview-mcp claim that `DFDS` and `TM80` must stay is
  not backed by a measurement we could reproduce. Both lists passed the
  LabVIEW run checks on the echo and array-doubling samples below. Keep
  lvpm's list as the working choice; the checks cover only LabVIEW 2024.
- **Source-only tag with the value `false`: `set_vi_tag` changes it to `true`.**
  lvpm's `tag_source_only` returns early when the name exists, so it would keep
  `false`. The complex sample ran with either tag value after stripping the
  same blocks. This shows that `false` did not prevent execution in the tested
  session, but does not establish whether LabVIEW recompiled it from source.
- **Refusal stays in the caller.** The crate refuses unverifiable `BDPW`
  hashes and unrecognised `VITS` layouts, and parses old flag widths. lvpm's
  pre-10.0 refusal and its measured compiler crash belong to the fix layer
  (Part 5), not to the crate.

### LabVIEW load test (2026-12-09, LabVIEW 2024 24.3.7f7)

Sample: `tests/fixtures/quality/separate-compiled-code/embedded.vi` (version
24.0, compiled code embedded, tag `false`). Its diagram is an echo: `Notes` is
copied to `Echo`, with no side effects, so running it is safe.

Variants, built with the public API only:
1. control: unchanged;
2. set `viFlags2` bit 10 (`Lvsr::patch_vi_flags2`), refreshing `BDPW` with the
   salt verified before the edit;
3. = 2, plus `set_vi_tag(SOURCE_ONLY_TAG, true)`;
4. = 3, plus `remove_blocks(VICD)`;
5. = 3, plus the 7 blocks labview-mcp lists (`VICD GCDI NUID SUID BNID CNST LPIN`);
6. = 3, plus lvpm's 23 blocks.

Result: all six open (`lvai_open_file`) and run to the end
(`lvai_run_vi_as_top_level`) with `Echo` equal to the input. The offline audit
(`lvai_audit_files`) reports `compiled-code` errors only on variants 1 and 2,
as expected, since they still carry `VICD`.

Limits of this result: one trivial VI, one LabVIEW version. A run does not
show the VI was loaded from source rather than from leftover compiled code.
Nothing was saved back to disk.

### Complex LabVIEW load test (2026-12-09, LabVIEW 2024 64-bit 24.3.7f7)

`Array Doubler.vi` reads an I32 array (saved default `[3,-1,0,7]`), calls
`Double Value.vi` as a static subVI in an auto-indexed For Loop, and returns
the resulting array. The helper multiplies each value by two. Both VIs were
saved with compiled code embedded. Each variant kept an unchanged copy of the
helper alongside the caller.

| Caller variant | Removed sections | `NI.LV.All.SourceOnly` | Runs passed |
|---|---:|---|---:|
| Byte-identical control | 0 | Unchanged | 3/3 |
| 7-block list | 6 | `true` | 3/3 |
| 23-block list | 17 | `true` | 3/3 |
| 23-block list, false tag | 17 | `false` | 3/3 |

All edited variants set `LVSR` bit 10 and removed both `VICD` sections.
The longer list also removed `DFDS`, both `TM80` sections, and `LIds`, among
others. After repacking, the public crate API verified `BDPW`, the saved
version, and byte equality of sections outside the intended changes.
`lvai_run_vi_and_read_values` returned `[6,-2,0,14]` from the saved default,
`[]` from empty input, and `[8,-6,18]` from `[4,-3,9]`, with no VI errors in
any variant.

This test did not isolate LabVIEW's compiled-object cache, trace recompilation,
or save the variants back to disk. It verifies execution and outputs on this
sample, not that the tag is optional or that the longer list is safe for every
VI and LabVIEW version.

### Resume checklist (new session)

1. Read Parts 1, 5 and 6. Check `git status` and `git log --oneline -20`.
2. Validation for Rust changes, in this order: `cargo fmt --check`;
   `cargo clippy --workspace --all-targets --all-features -- -D warnings`;
   `cargo run -- lint tests/fixtures --verbose --fail-on none` and the same for
   `security`, compared with the baseline and checked for 0 analysis errors;
   `cargo test -p lv-file-format` while iterating; `cargo test --workspace`
   last. The CLI suite takes about ten minutes, so run it in the background.
3. Regenerate the LLM context after Rust changes: `cargo llms-txt --path
   lv-file-format` for the crate, and `cargo llms-txt` for the root package.
   The root pair has not been regenerated since the migration, because its
   output differed only in ordering and timestamp; regenerate it when the root
   package changes, and revert the noise if nothing else moved.
4. LabVIEW load tests use the MCP server, not `LabVIEWCLI`: `RunVI` from
   LabVIEW CLI failed with error 1031 on the untouched control, so its result is
   not evidence. Tools: `lvai_ensure_labview`, `lvai_audit_files`,
   `lvai_open_file`, `lvai_describe_vi`, `lvai_run_vi_as_top_level`. Work on copies
   in a temp folder outside the repo, and never run the `sast` fixtures, which
   call `System Exec`.
5. Next work, in priority order (see the tracker for detail):
   a. check whether LabVIEW recompiles with a `false` source-only tag and the
      flag set, using an isolated compiled-object cache;
   b. decide the fix model (Part 5) before implementing any `--fix`;
   c. the lvpm swap on a branch of lvpm (not started; lvpm is not to be touched
      from this repo).

### Environment
- MCP server for LabVIEW: `labview` in the user config
  (`C:\Users\Z004BWZF\.claude.json`, top-level `mcpServers`), launching
  `C:/Users/Z004BWZF/.copilot/LabVIEWMCP/v3.6.3/bin/LabVIEWMCP.exe` directly.
  The launcher `C:\Users\Z004BWZF\.copilot\Start-LabVIEWMCP.ps1` was the first
  attempt; it opened extra console windows and took longer than the connection
  timeout. The version directory changes with updates. The server's source is
  at `C:\git\external\labview-mcp`.
- Reference repositories are in `.reference-repos/` (untracked). Revisions at
  the time of writing: `pylabview` `bc31b96`, `lvpm` `911eed8`, `pylavi`
  `55acb23`, `labview-mcp` `1debbf9` (pulled 2026-12-09; Part 3 cites the older
  `b74355c`). Follow the
  pull instruction in `AGENTS.md` before new research. `rea-labview-file-format`
  cannot be pulled. Reference code and fixtures are research aids, never
  dependencies.

### Progress tracker

Last reviewed at commit `9dd5f98`. Tick an item when it lands and name the
commit; add new items at the end of their group. Items marked *(review)* come
from a code review of the migration, not from the original plan, and should be
confirmed when picked up.

**Done**

- [x] Primitives, errors, `Version`, `Pth` (PTH0/1/2), XML reader (`90b111e`,
  `aa3b30b`).
- [x] RSRC container (borrowed, owned, builder, zlib, strict mode, `Limits`)
  (`aa3b30b`).
- [x] Block decoders, `Vctp`, heap walker, `DiagramGraph` (`fe57aae`,
  `555fbc6`).
- [x] Link sections: strict and tolerant parse, lossless write, typed `Rsrc`
  accessor (`3e37e4d`).
- [x] Dataflow tracing moved out of `src/formats` (`39ae9c8`).
- [x] Default-data decoding moved into the crate (`d222e34`).
- [x] CI runs tests and Clippy with `--workspace`.

**WireLint migration**

- [x] Replace the raw `VILB`/`PTH0` byte search with a typed lookup
  (`read_vi_library_link` in `src/formats/rsrc.rs`; `4b9f55f`). It must use
  `LinkParseMode::Tolerant`, not strict: on the repository's 52 binary VI
  fixtures strict parsing of `LIvi` fails on 22 (`VIVI` and `VIPI` links), while
  tolerant parsing succeeds on all and finds `VILB` where it exists. Lint and
  security output on `tests/fixtures` is identical before and after. Known
  differences: a `VILB` byte pattern inside another record no longer counts as
  an owner; a missing or unparsable `PTH0` after `VILB` is now a link-table
  parse error; and an `LIvi` whose unknown tail has no findable next boundary is
  an error where the raw scan ignored it. `read_pth0` and its path-type mapping
  are deleted, and the shared component-to-text helper replaced two copies.
  The synthetic `vi_with_library_path` fixture previously wrote a bare
  `VILBPTH0` record that is not a real link list; it now writes the real
  grammar, and `vi_with_link_section` takes raw `LIvi` bytes for tests.
- [x] *(review)* `read_call_links` now reads the version with
  `rsrc.lvsr()?.version()` (`4b9f55f`). A VI with no `LIbd` returns no links
  without reading `LVSR`; the other fact readers still reject a malformed
  `LVSR`.
- [ ] *(review)* Decide whether rules keep WireLint's two-field `Version`
  (`src/formats.rs`) or use the crate's five-component one, and record the
  answer here.

**lvpm validation (original next step 1)**

- [ ] Swap lvpm's `Rsrc`, `Pth` and `LinkSection` for the crate on a branch and
  run its `linkfix` tests. lvpm is a separate project, so this is done in a
  checkout of it, not in `.reference-repos/`. A read of `src/linkfix.rs`
  (revision `911eed8`) found the two link designs nearly identical (same
  grammar, same tolerant boundary scan, raw tails); the gaps are below.
- [x] Guard raw link tails (`NO_PAD_KINDS`, `Writer::position`): `Raw` tails now
  refuse to move by a non-multiple of four unless the kind is known to hold no
  position-dependent padding. Before this, `LinkSection::write` copied them
  verbatim and could silently corrupt a section whose earlier objects changed
  size. The kind list is ported from lvpm's `NO_PADS` and attributed in the
  crate notices.
- [x] Block-list edits (`edit_blocks`): `OwnedRsrc::remove_blocks` and
  `add_block` rebuild the block-info list and refuse tables that are not
  contiguous or that name sections in dropped blocks. Verified on a corruption
  sweep of the block-info bytes (no panics), a synthetic file, and every real
  fixture in WireLint's tests.
- [x] Public API confirmed for an external editing tool: the consumer workflow
  test (Part 4, "API status"). Added `OwnedRsrc::lvsr`, `OwnedSection::decode`
  and `set_decoded`, and `Lvsr::patch_vi_flags2` and `patch_instrument_state`,
  which were the four calls that test could not make. lvpm itself is not
  changed.
- [ ] Class-API tail reflow (every `*PI` kind, `DyOM`, `PNOM`): API cache,
  ancestor list from version 16, class-parents list from version 20, offset
  list on heap-side lists, trailing byte on `DRPI`; `TCPI` records.
- [ ] .NET (`DNDA`, `DNVA`) tail reflow and `VILSPathRef` get/set for `IUVI`,
  `TDCC`, `PUPV` and `SVVI`.
- [ ] Qualified-name limit: lvpm accepts 64 parts, the crate 128; the record's
  Part 4 names 64. Reconcile.
- [ ] Reconcile policy differences found in lvpm: it refuses files before 8.6
  and rewrites only from 10.0 (a measured compiler crash on a LabVIEW 9 VI);
  the crate parses older flag widths. Keep the crate permissive and put the
  refusal in the caller.
- [x] `VITS` tag for `NI.LV.All.SourceOnly`: `OwnedRsrc::set_vi_tag`, measured
  on the fixtures (Part 2, `VITS`). Sets a `false` tag to `true` in place, which
  lvpm does not do (its `tag_source_only` returns early when the name exists).
- [x] Compare the two compiled-block lists on a complex VI. Both passed on
  the array-doubling caller with a static subVI in LabVIEW 2024 (see "Complex
  LabVIEW load test"). Keep lvpm's 23-block list as the working choice; the
  `VITS` tag edit itself removes nothing.
- [ ] Check in LabVIEW whether a VI with the source-only tag set to `false`
  recompiles when the separate-compiled-code flag is set, to settle whether the
  tag must be changed as well as the flag. The stripped `false` variant ran,
  but the test did not distinguish a fresh compile from cache reuse.
- [x] MD5, `LIBN` joining, heap hash and salt recovery for `BDPW`
  (`lv-file-format/src/password_hash.rs`). Needed by every `LVSR` or
  block-diagram heap edit, so it is shared with `--fix`. Dependency added:
  `md-5` 0.10 (RustCrypto), optional behind the crate feature `md5`, enabled by
  default so the crate's tests run it. It was chosen over writing MD5 by hand
  (security-adjacent code to maintain) and over `md-5` 0.11 (which would bring a
  second `digest` version next to the 0.10 that `sha2` already uses). WireLint
  depends on the crate with `default-features = false`, so the binary does not
  link it until `--fix` needs it; a dev-dependency enables it for the
  real-fixture tests. Verified on real files (Part 2).
- [ ] Derive the salt from the connector pane (`CPC2`, function descriptor
  terminal counts by kind) so a refused file does not cost the full search.
- [ ] Decide, for `--fix`, what to do with a file whose `hash_2` is stale (one
  exists in the fixtures); the crate refuses it.

**Packaging and notices (original next step 2)**

- [x] `dist-workspace.toml`: `members = ["cargo:."]` stays correct, because the
  root is a package and a workspace root and `lv-file-format` has no binary.
  `packaging/build-deb.sh` and `wix/main.wxs` only build and package the root
  package (`cargo deb` and `cargo run` select it by default), so they needed no
  change.
- [x] *(review)* Release gate: `.github/release-setup.yml` ran `cargo test
  --locked` and `cargo clippy` without `--workspace`, so a release build never
  ran the crate's tests, although CI did. Both now pass `--workspace`, and the
  inlined steps in `.github/workflows/release.yml` were edited to match by hand.
  Confirm with `dist generate --check` (cargo-dist 0.34.0) before relying on it;
  that was not run when this was written.
- [x] Format-research notices moved into the crate. The format-keyed provenance
  (sources, dates, original findings) is in `lv-file-format/THIRD_PARTY_NOTICES.md`
  by area. The root `THIRD_PARTY_NOTICES.md` keeps the license list, the
  statement that no code was copied, and a table of WireLint's rule-level
  interpretations that links to the crate sections; decision records for rules
  still link to the root file. The crate notices link to WireLint's decision
  records, and those links need rewriting when the crate leaves the repository.
  lvpm's `PROVENANCE.md` is not yet consolidated.
- [x] LLM context: `cargo llms-txt` run on the root produces only ordering and
  timestamp noise (it covers just the root package), so the root pair was not
  regenerated. The crate now has its own pair (`cargo llms-txt --path
  lv-file-format`), recorded as an amendment to decision 0047 and added to
  `AGENTS.md` and `CONTRIBUTING.md`.
- [ ] Consolidate lvpm's `PROVENANCE.md` into the crate notices when the lvpm
  validation starts.

**Tests (original next step 3 and Part 3 test strategy)**

- [x] Corpus-dependent tests: the crate reads no WireLint fixtures. Real-file
  round trip, repack and link-parse checks live in WireLint
  (`round_trips_every_real_binary_fixture_losslessly`), and the synthetic
  topology cases moved from WireLint to `lv-file-format/src/heap/graph/tests.rs`
  (`test(lv-file-format)` commit after `4b9f55f`). Fixture-based graph regressions stay in
  `tests/support/diagram_graph.rs`.
- [ ] Shared synthetic fixture builder and a per-flag fixture set (pylavi-style,
  one flag per file). `RsrcBuilder` is the container builder; no block-level
  builder is shared yet, and each module's tests build their own bytes.
- [x] Parse-then-write equality: synthetic in the crate
  (`builds_parses_and_round_trips_losslessly`, link round trips) and on every
  real fixture in WireLint.
- [x] Decompressed-section comparison for edited files: the crate's
  `repacking_an_edit_keeps_untouched_sections_and_their_decoded_content`
  and WireLint's real-fixture repack check.
- [x] Truncation tests: every prefix returns an error without panicking. Covered
  for the container, link sections (strict and tolerant), the diagram graph,
  the heap walker (an empty heap is accepted and has no facts), `Vctp`, default
  data (a truncated control is reported as undecodable and yields no partial
  value), `Lvsr`, `Bdpw`, `Dthp` and paths. Not covered: `STRG`, `CONP` and the
  XML reader, which have malformed-input tests but no prefix sweep.
- [ ] Pin the relative-path join rule. The rule (an empty component is one level
  up from the VI file) is implemented in WireLint and pinned by its CLI tests;
  the crate has no join function to test. Add one only when the lvpm validation
  shows the shape it needs.
- [x] Dedicated tests for `heap/graph.rs` (same commit): fan-out and forward
  references, unresolved and shared endpoints, malformed identities, limits,
  empty diagram and truncation.

**Write support for `--fix` (Part 5; not scheduled)**

- [ ] Decide the fix model in its own decision record before implementing:
  safe versus unsafe fixes, preview, conflict handling and reporting (roadmap
  item).
- [ ] Lossless gate: refuse to edit a section that does not round trip, and
  refuse to edit `Raw` link tails.
- [ ] `Lvsr` typed setters that keep bytes beyond the nominal record size.
- [ ] Edit helper for zlib-coded sections, and a post-write verification pass
  (re-parse, compare untouched sections, re-run the rule).
- [ ] Measure side effects against a real LabVIEW load for each candidate fix
  (hashes, compiled code); until then no fix is classified safe.
- [x] `BDPW` hash recomputation (see the lvpm validation group).
- [ ] Same-size heap field patch, and a source-preserving XML edit based on
  `roxmltree` ranges (confirm they exist in 0.21 before relying on them).

**Publication**

- [ ] Decide whether lvpm adopts the crate before or after publication, then
  move the crate to its own repository and drop `publish = false`.

### Open items to confirm before relying on them
- [ ] Class-link version gates (16, 20) and the nested type-descriptor size rule:
  labview-mcp's own load tests; confirm on a corpus.
- [ ] Every `LVSR` mask other than those WireLint already uses (Part 2).
- [ ] `PTH1`/`PTH2` UTF-8 handling and the join rule for relative paths.
- [ ] Whether `instrState` bit 29 or `execFlags` bit 12 is the saved-breakpoint
  indicator, ideally by saving a VI with and without a breakpoint in LabVIEW.
- [ ] Compiled-code block list: lvpm's 23 blocks is the working choice; labview-mcp's
  7-block list is unconfirmed (tracker, "Compiled-block list").
- [ ] The version stage and build split, against real files, because the rejected
  source disagrees with pylabview.
- [ ] Pylavi's container asserts (data offset 32, metadata directly after data) are
  stricter than pylabview's header chain; the strict mode should be validated
  against files pylabview accepts.
