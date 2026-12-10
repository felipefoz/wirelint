# Format crate instructions

The repository-root instructions also apply here.

## Keep format documentation aligned

When adding or changing format readers, writers, version conditions, field
interpretations, or supported file types, update the related definitions in
`docs/definitions/` in the same change. The interactive atlas covers binary
RSRC and native project, library, and class XML; it is not a second parser.

- Add or update structures, offsets or offset expressions, sizes, conditions,
  possible values, limitations, and source references affected by the change.
- Distinguish current reader behavior, observed fixture evidence, and verified
  historical applicability. Do not infer a release boundary or field meaning
  from missing evidence. Keep disputed interpretations and unsupported variants
  explicit.
- Reuse common layouts and XML vocabulary rather than copying definitions
  between related file types. Resource block types are peers in the RSRC
  directory; heap objects belong inside heap payloads.
- Follow the repository's format-research and attribution policy before
  consulting external references. Retain the relevant third-party notices.
- If an implementation area is not yet mapped by the atlas, document that
  coverage gap rather than presenting it as fully specified.

## Build and validate the atlas

Use Node.js 24 or later when updating the atlas; there are no npm dependencies.
Node is not required for normal Rust builds or viewing the generated page.
From the repository root:

```text
node --test lv-file-format/docs/build.test.mjs
node lv-file-format/docs/build.mjs
node lv-file-format/docs/build.mjs --check
```

Edit viewer sources in `docs/web/`, including the authored `template.html`,
not the generated `docs/index.html`.
Regenerate and include that standalone page whenever its definitions, viewer,
or builder change. It must open directly with `file://`, without fetching data
or loading external scripts, fonts, or styles.

Check affected navigation, release comparisons, field values, and evidence in
a browser after viewer changes. Comparison is off by default. Rust checks and
generated LLM context updates still follow the root instructions when Rust
sources or Cargo metadata change.

See `docs/index.md` for the authoring structure and publication setup.
