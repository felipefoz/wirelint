# Format crate roadmap

This roadmap records proposed work, not a delivery schedule or a statement
of current compatibility. See the [format atlas](index.md) for documented
reader behavior and evidence, and [decision 0050](../../docs/decisions/0050-shared-labview-format-crate.md)
for format research and attribution requirements.

## Version-aware format support

LabVIEW file layouts have changed across releases. The crate decodes a saved
version and already selects some layouts by version, but a decoder branch
alone does not establish support for every file saved by that release.
Different blocks and fields can change at different boundaries; RSRC container
format versions are also distinct from LabVIEW application releases.

### Proposed design

- Model changes per block or record, using the saved LabVIEW `Version` and,
  where supported by evidence, the actual payload to select a layout.
- Share common fields and decoding logic. Use optional fields or an enum of
  layout variants when the differences warrant separate representations.
  Introduce types as needed rather than one type per LabVIEW release.
- Distinguish a field that is absent in a known layout from an unsupported or
  unverified layout. Preserve unknown bytes when writing, but do not assume
  that preserving them makes an edit safe.
- Check release, bugfix, stage, and build where evidence shows that a boundary
  requires them; do not assume major/minor comparisons are always sufficient.

An alternative is a class hierarchy for each release, inheriting common
properties and adding or removing fields. Rust has no class inheritance, and
release-wide types would couple unrelated block changes and duplicate layouts
shared across releases. The per-block approach keeps those differences local,
at the cost of maintaining explicit layout selection and compatibility
evidence for each feature.

### Work

1. Inventory readers and writers, their existing version conditions, assumptions,
   supported layouts, and unknowns. Record a per-feature matrix distinguishing
   tested, known unsupported, and not yet verified combinations. Include
   evidence and fixture references; do not infer support for an entire release
   from one block.
2. Fix and test the default-value version comparison in
   [`default_data.rs`](../src/default_data.rs): its current condition treats
   versions below 4.0 with a minor version of 5 or greater as 4.5 or newer.
   Establish whether affected files can reach the decoder in practice.
3. Add independently checked, LabVIEW-saved fixtures around relevant boundaries,
   including 8.5/8.6 and 13/14 for links and 14/15 for `VITS`. Record the
   exact saved version and expected decoded values. Synthetic boundary tests
   and round trips are useful but do not independently prove a layout.
4. Prioritize security-relevant read paths. Decide how callers report incomplete
   analysis: the crate reports undecodable control defaults, but WireLint
   currently skips those individual values. Preserve the distinction between
   missing data and data that could not be decoded; document and test any
   resulting change in CLI behavior.
5. Before enabling edits for a layout, establish evidence for the specific
   operation, retain untouched bytes, and verify the result, including a real
   LabVIEW load where possible. Refuse edits when the layout or preservation
   requirements cannot be established.
6. Update the compatibility matrix, atlas, user-facing limitations, and tests
   as evidence and support improve. Explicitly document any policy for
   unverified and future releases rather than treating successful parsing as
   proof of compatibility.

Exact support ranges, fixture availability, reporting policy, and write-safety
criteria remain to be decided from evidence before implementation.
