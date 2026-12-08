# CLI: scanning folders

Build and run WireLint from the repository:

```text
cargo run -- lint path/to/labview/project
```

Or, after building or installing the executable:

```text
wirelint lint path/to/labview/project
```

The lint command recursively searches the specified folder and runs enabled
built-in analysis rules. Extension matching is case-insensitive. Files are read
without launching LabVIEW or modifying source files.

The candidate extensions are:

| Extension | File type |
| --- | --- |
| `.vi` | VI |
| `.vit` | VI template |
| `.vim` | VI malleable |
| `.ctl` | Control |
| `.lvproj` | Project (XML) |
| `.lvclass` | Class (XML) |
| `.lvlib` | Library (XML) |

`.llb` archives are not included. Symbolic links encountered below the scan root
are skipped. Discovery uses extensions; the format readers then inspect file
contents for analysis.
YAML `exclude-folders` entries prune matching directories at any depth before
traversal. The [configuration template](../wirelint.example.yaml) excludes
`.git` and `.lv-venv`; load it with `--config` to apply those exclusions.

## Commands

| Command | Purpose |
| --- | --- |
| `wirelint lint <FOLDER>` | Run quality and hygiene rules ([reference](quality-rules.md)) |
| `wirelint security <FOLDER>` | Run security rules ([reference](sast-rules.md)); `sast` is an alias |
| `wirelint config check <FILE>` | Validate a configuration without scanning |
| `wirelint config init <FILE>` | Write the full example configuration to a new file |
| `wirelint config show [FILE]` | Print the effective configuration as YAML |

## Scan options

`lint` and `security` accept the same options. See `--help` for the
authoritative text.

| Option | Values | Default | Description |
| --- | --- | --- | --- |
| `--config <FILE>` | YAML path | None; built-in defaults | Explicit configuration; no automatic discovery |
| `--fail-on <LEVEL>` | `error`, `warning`, `none` | `error` or YAML `fail-on` | Failure threshold; analysis errors still fail |
| `-v`, `--verbose` | Flag | Off | Print individual findings before the summary |
| `--format <FORMAT>` | `gitlab-code-quality` (alias `gitlab`), `sarif`; `gitlab-sast` for `security` only | None | CI report format; requires `--output` |
| `--output <FILE>` | File path | None | Report destination (overwritten); requires `--format` |

## Rules and configuration

```text
wirelint config check checks.yaml
wirelint config init checks.yaml
wirelint config show [checks.yaml]
wirelint lint path/to/project --config checks.yaml
wirelint lint path/to/project --fail-on warning
wirelint security path/to/project --config checks.yaml
```

`config check` validates the YAML schema, shared settings, and rule categories
without discovering or scanning LabVIEW files. It exits with status `2` and a
configuration error for invalid files.
`config init` writes the full example to a new file and refuses to overwrite
an existing file. `config show` prints effective YAML including defaults for
both rule categories. Without a file, it shows the built-in defaults.

`lint` replaces the former `scan` command; update existing scripts to use
`lint`. `sast` remains an alias for the primary `security` command.

All rules in the selected command are enabled by default, with their default
severities. `lint` and `security` use separate rule registries and separate
sections of the shared configuration file. Only `no-breakpoints` and
`orphaned-vi` default to `error`, which fails the default threshold; every
other rule defaults to `warning`. See [quality rules](quality-rules.md#rules)
and [security rules](sast-rules.md#rules) for each rule's applicable files,
options, and limitations, and the
[rule defaults table](configuration.md#rule-defaults) for severities.
Security findings indicate content that needs review, not confirmed
exploitable vulnerabilities. Unsupported input paths in security rules are
analysis errors, not passing checks.

Without `--config`, WireLint uses built-in defaults; no YAML file is required.
All rules are enabled, the failure threshold is `error`, and no folders are
excluded. `--config <FILE>` loads an explicit YAML file; there is no automatic
discovery.

`--fail-on <error|warning|none>` overrides the built-in or YAML failure
threshold, so it also works without `--config`. See the
[configuration guide](configuration.md), [quality rules](quality-rules.md),
and [security analysis rules](sast-rules.md).

## Full lint command example

The scan options can be combined in one invocation. This example loads
`checks.yaml`, overrides its failure threshold, prints individual findings,
and writes a GitLab code quality report:

```text
wirelint lint . --config checks.yaml --fail-on warning --verbose --format gitlab-code-quality --output gl-code-quality-report.json
```

`--format` and `--output` must be used together. See [CI report files](#ci-report-files)
for report behavior and format details.

## Output and exit statuses

The terminal report starts with the number of discovered files and a message
that enabled rules are running, followed by the scan type: `lint (quality)`
or `security (security)`. It does not list every discovered path.
By default, findings are summarized by severity and rule, without individual
file paths or messages. Rule totals are sorted by rule ID; rules with no
findings are omitted. If there are no findings, both breakdowns are omitted.

For example:

```text
Found 120 supported LabVIEW file(s). Running enabled rules...
Scan type: lint (quality)
Analyzed 120 file(s); 35 finding(s); 0 analysis error(s).
Elapsed scan time: 0.123 s.
Findings by severity: 0 info; 35 warning; 0 error.
Findings by rule:
  separate-compiled-code: 35 finding(s).
```

Use `--verbose` (or `-v`) to include individual findings before the same
summary:

```text
wirelint lint path/to/project --verbose
```

Individual findings and analysis errors include their relative file paths,
in sorted file order within each group. Analysis errors remain visible in
both modes. Verbosity does not change analysis, counts, or exit status.
Results are reported after analysis finishes; the initial message is not a
per-file progress indicator.

Skipped enabled rules are always printed on stdout with their file paths when
suppressed by a [VI bookmark or XML description directive](quality-rules.md#skipping-a-rule-with-a-bookmark).
They do not appear in CI reports or count as findings.

The final summary counts successfully analyzed files, findings, and analysis
errors. Files with format/read errors are not counted as analyzed, and analysis
errors are separate from error-severity findings. Errors go to stderr, while
the initial message, verbose findings, and summary go to stdout. Other files
are still analyzed after individual file errors.

Elapsed scan time uses a monotonic clock and is printed in seconds to three
decimal places in both modes, including empty scans and scans with analysis
errors. Timing starts just before discovery and stops when analysis finishes;
it includes the initial status output, but excludes configuration loading and
final report rendering. A failure before analysis completes can prevent the
final summary. There are no per-file or per-rule timers.

| Status | Meaning |
| --- | --- |
| `0` | No errors and no findings at or above the configured failure threshold |
| `1` | Findings meet or exceed the threshold |
| `2` | Command-line, configuration, discovery, output, or analysis error |

The scan folder must exist and be a directory. A folder with no matching files
prints a message and a zero-count summary and exits successfully, provided
configuration and output are valid. Unsupported binary formats are errors,
not passing checks. `--fail-on none` suppresses finding-based failures only,
not analysis errors.

## CI report files

```text
wirelint lint . --format gitlab-code-quality --output gl-code-quality-report.json
wirelint security . --format gitlab-sast --output gl-sast-report.json
wirelint lint . --format sarif --output wirelint.sarif
```

`--format` and `--output` must be supplied together. Each invocation writes one
UTF-8 JSON report without a byte order mark. The terminal summary, `--verbose`,
and exit thresholds are unchanged. Existing report files are overwritten; the
parent directory must already exist. Destinations resolving to discovered input
files or the loaded configuration are rejected.

The GitLab Code Quality format is named `gitlab-code-quality`. The shorter
`gitlab` name remains accepted as an alias for existing scripts.

Reports include all findings regardless of the failure threshold. Empty scans
and disabled rules produce empty findings. Reports are written after completed
analysis even when the exit status is `1` or `2`. Configuration or discovery
failures before analysis do not produce a report; a report write error returns
`2`. Do not upload a stale report left by an earlier invocation.

Paths are relative to the **scan folder**, with forward-slash separators.
For CI, scan the repository root (`.` from the checkout root) so paths match
tracked files. SARIF paths are percent-encoded URIs, including spaces and `#`.
Non-UTF-8 finding paths are rejected rather than changed to lossy names.

LabVIEW VIs do not have source lines. GitLab requires a positive line number,
so `location.lines.begin` is always **1**, a file-level placeholder, not a
diagram position. GitLab SAST and SARIF use file-only locations without a
line/region. None of these formats provides diagram navigation; inline PR/MR
annotations may not appear for binary files.

| WireLint severity | GitLab Code Quality | GitLab SAST | SARIF |
| --- | --- | --- | --- |
| `info` | `info` | `Info` | `note` |
| `warning` | `minor` | `Medium` | `warning` |
| `error` | `major` | `High` | `error` |

The `gitlab-sast` format writes the GitLab Security Report Schema with
`scan.type: sast`, CWE identifiers, stable finding IDs, and file-level
locations. It maps severities to `Info`, `Medium`, and `High`, respectively.
Unlike Code Quality, the SAST report also records analysis errors as fatal
scan messages and marks the scan as failed.

Fingerprints identify the relative file path and rule. They remain stable
across message/severity changes and different checkout locations; moving a
file changes its fingerprint.

Analysis errors remain on stderr and force status `2`. SARIF records them as
failed invocation notifications, and GitLab SAST records them as fatal scan
messages, separate from findings. GitLab Code Quality has no analysis-error
channel: **check the process status**, since an empty Code Quality report can
accompany a failed/incomplete scan.

See [CI integration](ci-reports.md) for GitLab and GitHub upload examples.

## Deferred features

See the [project roadmap](../roadmap.md) for features explicitly deferred in
the decision records.
Use `wirelint --help`, `wirelint lint --help`, and `wirelint security --help`
for CLI help.
