# WireLint

[![CI](https://img.shields.io/github/actions/workflow/status/felipefoz/wire-lint/ci.yml?branch=main&label=CI)](https://github.com/felipefoz/wire-lint/actions/workflows/ci.yml)
![Language: Rust](https://img.shields.io/badge/language-Rust-orange)
![Status: Beta](https://img.shields.io/badge/status-beta-yellow)
![Platforms](https://img.shields.io/badge/platform-Windows%20%7C%20Linux-blue)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

![WireLint: LabVIEW static analysis](docs/assets/wirelint-hero.svg)

Static Analysis for LabVIEW.

WireLint aims to provide an independent static-analysis tool for LabVIEW files, similar in purpose to NI's VI Analyzer. It is not affiliated with, endorsed by, or sponsored by National Instruments (NI). LabVIEW is a trademark of NI.

See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup and contribution guidelines.

WireLint is licensed under the MIT License. See [LICENSE](LICENSE).

## Quick start

Install a package from [GitHub Releases](docs/user-guide/installation.md), or
run from a repository checkout with `cargo run --` in place of `wirelint`.
LabVIEW is not required; files are read without launching it or modifying them.

Run the quality and source-control hygiene rules, or the security review rules:

```text
wirelint lint path/to/project
wirelint security path/to/project
```

Show individual findings, and fail on warnings as well as errors:

```text
wirelint lint path/to/project --verbose --fail-on warning
```

Create, check, and use a configuration file:

```text
wirelint config init checks.yaml
wirelint config check checks.yaml
wirelint lint path/to/project --config checks.yaml
```

Write a CI report:

```text
wirelint lint . --format sarif --output wirelint.sarif
wirelint security . --format gitlab-sast --output gl-sast-report.json
```

WireLint scans `.vi`, `.vit`, `.vim`, `.ctl`, `.lvproj`, `.lvclass`, and
`.lvlib` files. Exit status `0` means success, `1` means findings reached the
`--fail-on` threshold (default `error`), and `2` means a configuration, I/O, or
analysis error. See the [CLI guide](docs/user-guide/cli.md) for every option.

## Documentation

Start with the guides under `docs/user-guide/`:

| Topic | Guide | Covers |
| --- | --- | --- |
| Installation | [Installation](docs/user-guide/installation.md) | Windows MSI, Debian/Ubuntu package, checksums, portable archives |
| Command line | [CLI usage](docs/user-guide/cli.md) | Commands, options, discovered file types, output, exit statuses |
| Configuration | [Rule configuration](docs/user-guide/configuration.md) | YAML schema, rule defaults and options, folder exclusions, failure thresholds |
| Quality rules | [Quality and hygiene rules](docs/user-guide/quality-rules.md) | `lint` rules, defaults, applicable files, options, ignore directives |
| Security rules | [Security analysis rules](docs/user-guide/sast-rules.md) | `security` rules, CWE mappings, supported sources, limitations |
| CI integration | [CI reports](docs/user-guide/ci-reports.md) | GitLab Code Quality, GitLab SAST, and GitHub SARIF upload |

Reference material:

- [Configuration template](docs/wirelint.example.yaml): every rule with its defaults
- [Decision records](docs/decisions/): why behavior was chosen
- [Project roadmap](docs/roadmap.md): deferred features
- [Changelog](CHANGELOG.md)
- [LLM project overview](llms.txt) and [full source context](llms-full.txt)

## How it works

WireLint reads each LabVIEW file once into shared facts, then runs the enabled
rules against those facts, sequentially in sorted path order. The `lint` and
`security` commands use separate rule registries and separate sections of one
shared YAML configuration. A rule can be skipped for a file, or for a single
object, with a `#wirelint-ignore <rule-id>` free label on a block diagram (or a
line in an XML file's description); see the
[ignore directives](docs/user-guide/quality-rules.md#skipping-a-rule-with-a-bookmark).
Findings are review signals, and security findings are not confirmation of an
exploitable vulnerability. Malformed or unsupported files are analysis errors,
never passing checks, and always produce exit status `2`.
