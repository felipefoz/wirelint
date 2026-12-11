# LabVIEW Format Atlas

The atlas is interactive documentation of selected LabVIEW file-format
structures. It does not load or parse user files. Binary RSRC and native XML
have separate views, with shared definitions and file-type specializations.
Its initial coverage is intentionally partial.

See the [format crate roadmap](roadmap.md) for proposed version-compatibility
work.

Open [index.html](index.html) after cloning or downloading the repository.
Everything needed for navigation, diagrams, examples, and comparisons is
embedded in that file. No web server, LabVIEW installation, npm packages, or
network connection is needed. Source-reference links lead to GitHub and need
a network connection.

GitHub's repository file view shows HTML source rather than running the page.
Use the deployed GitHub Pages URL for online viewing, or open the downloaded
file locally.

## Implementation coverage

The atlas documents selected contracts of the current crate implementation.
It is not a complete specification of every file accepted by LabVIEW.

| Area | Documented coverage | Remaining limits |
|---|---|---|
| RSRC container | Header, block and section directory entries, coding, validation and writing/preservation notes | Not every information-region field is mapped |
| `LVSR`, `BDPW`, `STRG` | Selected metadata offsets, flags, hash chunks, optional hash verification/refresh notes and description strings | Historical layouts are partial; the pre-4.0 string-list layout is not drawn |
| `CONP`, `DTHP`, `VCTP` | Connector reference, heap type slice, flat pool and top-level table | Selected descriptor bodies only |
| Type Descriptor | Shared entry header, selected type codes, array/cluster and Function notes | No complete type catalog; label extraction is heuristic |
| `LIvi`, `LIbd`, `LIfp`, `LIds` | Shared list grammar, object header, version branches, `VILB` and `IUVI` tail notes | Other tails are preserved only in tolerant mode, not semantically decoded |
| `PTH0`, `PTH1`, `PTH2` | Embedded path envelopes, kinds, components and writing contracts | Text encoding and historical applicability are not asserted |
| `FPHb`, `BDHb` | Shared node grammar, selected classes/tags and extracted values | No complete per-class member layouts |
| Control defaults | Type-resolution chain, flattened strings, array/cluster traversal and failure handling | Unsupported type kinds remain explicit per-control errors |
| Diagram graph | Identity, saved multi-endpoint nets, retained fields, topology issues and limits | No execution or dataflow semantics |
| Native XML | Project/library/class roots, selected scoped properties, member URLs and reader contracts | No complete schema, embedded payload decoder or historical schema comparison |

The **LabVIEW release context** selector uses application releases, not RSRC
container format numbers. Its entries are reference contexts, not a list of
versions the crate supports. Most diagrams describe current reader behavior;
their coverage notes state whether historical applicability is known. A
version-dependent branch in the source is distinct from a layout verified
against a saved file of that release.

In particular, the binary reference includes historical `LVSR` sizes for
6.0.1, 7.1, 10.0 release and 14.0, but has no verified 24.0-specific binary
snapshot. The XML reference includes selected library/class fixtures carrying
`LVVersion="24008000"` (24.0 release); it is not a complete 24.0 XML schema.

## Authoring

Keep format knowledge separate from presentation:

| Location | Purpose |
|---|---|
| [definitions/catalog.json](definitions/catalog.json) | Format families, file-type groups, release contexts, and shared descriptions |
| [definitions/binary.json](definitions/binary.json) | RSRC header, peer resource blocks, shared heap grammar, fields, sizes, conditions, and evidence |
| [definitions/xml.json](definitions/xml.json) | Shared XML vocabulary, type-specific roots and properties, release evidence, and annotated examples |
| [web/template.html](web/template.html) | Authored viewer template; not a standalone page |
| [web/viewer.js](web/viewer.js) | Navigation and rendering; no format parser |
| [web/styles.css](web/styles.css) | Offline, responsive presentation using system fonts |
| [build.mjs](build.mjs) | Standard-library-only validator and deterministic bundler |
| [build.test.mjs](build.test.mjs) | Focused validation and bundling tests |
| [index.html](index.html) | Generated, committed standalone page; do not edit directly |

The build combines the definitions, HTML template, JavaScript, and CSS into
the single standalone `index.html`. Only that generated page is opened by
readers or published to GitHub Pages; do not open the template directly.

Node.js 24 or later is needed only when updating the atlas, not for normal
Rust builds or viewing the page. Run from the repository root:

```text
node --test lv-file-format/docs/build.test.mjs
node lv-file-format/docs/build.mjs
node lv-file-format/docs/build.mjs --check
```

The same commands work on Windows and Linux. The build emits no timestamps
or machine-specific paths. It normalizes line endings to LF and embeds JSON
as inert, escaped data. The check command fails if the committed page is
missing or stale.

Edit a definition, regenerate, and include both source and output changes.
The [crate instructions](../AGENTS.md) require related atlas updates when
format code changes.

### Definition conventions

| Property | Contract |
|---|---|
| `id` | Stable, unique identifier within its collection |
| `sources` | Repository-root-relative paths, checked for existence; attribution remains in the [notices](../THIRD_PARTY_NOTICES.md) |
| `coverage` | What is implemented, observed, or unverified; never infer historical applicability |
| `fields` / `layout` | Either inline fields or a named reusable binary layout, not both |
| `offset` | Nonnegative byte offset, or an expression for variable-length structures |
| `size` / `sizeByRelease` | Fixed/symbolic size, or an explicit size for every selectable binary release |
| `since` | Inclusive minimum LabVIEW major version for a binary field, only where supported by evidence |
| `values` | Pairs of example/known values and meanings; an empty list means no domain is documented |
| `valueNote` | Whether examples are illustrative, partial, combinable flags, or unknown |
| `opaque` | Region or payload whose internals are not described here, not necessarily unknown elsewhere |
| `kind` | `header` for container/directory records; `block` or `heap` for peer RSRC block types; `record` for embedded payload records, which are not listed as resource blocks |
| `bits` | Selected flag positions and meanings; disputed meanings retain their caveats |
| `guide` | Expandable decoding, validation and writing notes for any structure; heap variants without a guide show an explicit gap |
| `releaseEvidence` | Explicit XML context evidence; missing entries show a gap, not the nearest schema |

XML shared definitions use `{root}`, `{descriptionKey}`, and `{id}`
placeholders. Kind-specific fields extend that vocabulary. XML examples link
each line to a field ID; the validator rejects broken links and unknown
placeholders.

The initial binary view groups `.vi`, `.vim`, and `.vit`, with `.ctl` separate.
RSRC block types are peers, not children of a heap category. Heap objects,
scopes, and tags are documented inside heap payloads. Version-b grammar is
not substituted for unmapped `FPHP` or `BDHP` variants.

The atlas is not a second executable parser. Its validator catches missing
data, stale output, and broken references, but cannot prove that a format
claim is correct. Check definitions against code and fixtures, distinguish
reader contracts from a complete specification, and retain conflicting
evidence. Follow [decision 0001](../../docs/decisions/0001-project-identity-and-format-references.md)
and [decision 0050](../../docs/decisions/0050-shared-labview-format-crate.md)
before new external format research.

## Browser checks

After viewer changes, open the generated page directly using a `file://` URL.
Check both families, file-type navigation, field selection, value examples,
the default no-comparison state, comparison-only fields, explicit knowledge
gaps, heap disclosure, and narrow-screen layout. The authored template in
`web/` is not a standalone page; it must be bundled first.

## GitHub Pages

The [Format atlas workflow](../../.github/workflows/format-atlas.yml) validates
definitions and generated output on Windows and Linux. Pull requests validate
only. Pushes to `main` and manual runs on `main` can deploy the validated
standalone page.

One-time repository setup requires an administrator:

1. Open **Settings > Pages > Build and deployment**.
2. Set **Source** to **GitHub Actions**.
3. Allow the workflow's `github-pages` environment to deploy from `main`.
4. Merge/push the workflow and documentation, or manually run **Format atlas**
   from `main`.

The deployment job uses `pages: write` and `id-token: write`; validation jobs
need only repository read access. Only the generated page is published, not
the authoring files or other repository documentation. No personal token is
needed for the workflow.

With the default project-site configuration, the expected site root is
<https://felipefoz.github.io/wire-lint/>. The successful deployment's
environment URL is authoritative; a custom domain or repository setting can
change it. Adding this workflow alone does not enable Pages or publish
uncommitted local changes.
