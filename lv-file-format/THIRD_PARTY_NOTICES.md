# LabVIEW format references

The shared format readers and writers were informed by the following projects:

- [pylabview](https://github.com/mefistotelis/pylabview) (MIT): RSRC,
  save-record, link, path, heap, type-descriptor, and flattened-data layouts.
- [pylavi](https://github.com/marcpage/pylavi) (public domain): RSRC
  validation and saved VI settings.
- [labview-mcp](https://github.com/Zuehlke/labview-mcp) (MIT): heap and
  connector-pane research, including measurements against saved VIs.
- [lvpm](https://github.com/labview-package-manager/lvpm) (MIT OR Apache-2.0):
  RSRC, path, and linker-section research.

The flattened-default reader uses pylabview's `LVdatatype.py`, `LVdatafill.py`,
`LVblock.py`, and `LVheap.py` as format references. The search for a trailing
Type Descriptor label follows pylabview's documented approach.

These projects were consulted as format references. The WireLint repository's
[third-party notices](../THIRD_PARTY_NOTICES.md) describe the specific sources,
original measurements, and attribution for the migrated readers in detail.
See also [decision 0050](../docs/decisions/0050-shared-labview-format-crate.md)
for the shared crate's research and attribution policy.
