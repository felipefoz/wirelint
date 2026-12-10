# Interactive format atlas

- Status: Accepted
- Date: 2026-12-10

## Context

The shared format crate needs documentation that can show binary layouts,
native XML structure, historical differences, and unresolved format questions.
Rust API documentation alone does not make these relationships easy to
explore. The atlas is a reference of format definitions, not a file inspector.

## Decision

- Keep the atlas with the crate under `lv-file-format/docs/` so it can move
  with the crate described in [decision 0050](0050-shared-labview-format-crate.md).
- Author format knowledge as JSON under `definitions/`, and HTML, JavaScript,
  and CSS under `web/`. Name the authored HTML `template.html` to distinguish
  it from the generated page. No extra runtime or npm dependencies are needed.
- A Node.js standard-library build validates definitions and bundles them into
  the committed `index.html`. Embed inert, escaped JSON and inline viewer
  assets so the result works directly from `file://` and on GitHub Pages.
- Use two top-level families: binary RSRC and native XML. Group `.vi`, `.vim`,
  and `.vit` as the VI family; keep `.ctl` as a separate specialization of the
  binary container. XML documents share vocabulary but have distinct roots
  and type-specific metadata.
- Make RSRC prominent. Its resource block types are peers in the directory.
  Expand large heap definitions by envelope, grammar, and class/tag vocabulary
  rather than drawing a complete object hierarchy as one fixed byte strip.
- Separate embedded path, descriptor, link-object and flattened-value records
  from resource block types in navigation. Document shared encodings once and
  reference them from their owners; a PTH identifier is not a directory entry.
- Label release selection as a LabVIEW application-release context. Current
  reader branches and historically verified layouts have separate coverage
  statements; the selectable contexts do not define supported file versions.
- Leave comparison disabled by default. Display partial coverage, missing
  release evidence, unknown payloads, and disputed field interpretations
  explicitly. A current decoder contract is not a verified historical schema.
- Reuse common layouts and XML vocabulary in definitions. Keep version
  conditions and examples in the data, not duplicated in viewer logic.
- Require related atlas updates in the crate-local `AGENTS.md` when format
  implementation changes. Build validation checks shape and references, not
  the truth of format claims; review still checks code, evidence, and notices.
- Validate the atlas on Windows and Linux in a dedicated GitHub Actions
  workflow. Deploy only the generated page from `main` using GitHub Pages.
  Pages must first be enabled with the GitHub Actions source in repository
  settings; a local build does not publish anything.

## Alternatives

- **One hand-maintained HTML file.** Simple to distribute but entangles
  format evidence with presentation and makes shared definitions harder to
  maintain.
- **Fetch definitions or import viewer modules at runtime.** Easier source
  separation but unreliable when opening local files because of browser
  origin restrictions. It also makes offline distribution multi-file.
- **A server or WebAssembly file parser.** Useful for an inspector, but outside
  the documentation-only goal and unnecessary for this atlas.
- **A full documentation-site generator.** Adds dependencies and a larger
  maintenance surface without being needed for the initial single-page view.

## Consequences

Contributors need Node.js only to update the atlas; readers need only a
browser. No LabVIEW or Rust runtime is needed to read the page. CI checks the
committed output for freshness and only trusted main-branch jobs publish.

The initial reference is not complete. In particular, historical XML schema
differences and the exact `FPHP`/`BDHP` byte grammars remain gaps rather than
being inferred from related structures. The format-research and attribution
policies in decisions 0001 and 0050 still apply.
