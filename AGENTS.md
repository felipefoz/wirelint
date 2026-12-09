# Agent instructions

Read the relevant `docs/` decision records before design or implementation work.
Consult `llms.txt` for a project overview and `llms-full.txt` for generated
source details when useful, and verify behavior against the source and user
documentation.

## Code style and scope

- Keep changes focused and follow existing Rust style.
- Add concise module-level documentation and function doc comments that explain purpose, contracts, relevant errors, and invariants without restating obvious code.
- Avoid adding dependencies unless they are needed; explain why when you do.
- Keep a module's unit tests in that same source file, in an inline `#[cfg(test)] mod tests { ... }` block, as the codebase already does throughout. Do not split tests out into a sibling `tests.rs` file or `tests/` directory next to the module they test, and do not otherwise split a file's content into a same-named sibling directory (e.g. turning `foo.rs` into `foo.rs` plus a `foo/` directory) unless the module is genuinely large enough to need submodules and that split already exists in the surrounding code.

## Rules, tests, and fixtures

- Add focused tests for every new feature.
- Add one or more representative fixtures in `tests/fixtures/quality/<rule-id>/` or `tests/fixtures/sast/<rule-id>/` for every new rule, including any configuration needed to exercise it.
- Update the rule's user documentation, `docs/wirelint.example.yaml`, and `--help` text in the same change as a new or modified rule.

## Validation

Scope validation to the change. The steps below apply to changes to Rust sources, `Cargo.toml`, test fixtures, or `README.md`. A documentation-only change (`docs/`, `AGENTS.md`) needs none of them; check its links and tables instead.

Run these before committing, so a commit never needs amending for a validation failure:

- Run `cargo fmt --check`.
- Run `cargo clippy --all-targets --all-features -- -D warnings` when practical.
- Run both `cargo run -- lint tests/fixtures --verbose --fail-on none` and `cargo run -- security tests/fixtures --verbose --fail-on none`; inspect findings and ensure there are no analysis errors. Use a fixture-specific configuration when a rule requires one.
- After changes to Rust sources, `Cargo.toml`, or `README.md`, regenerate `llms.txt` and `llms-full.txt` with `cargo llms-txt`. Install the generator with `cargo install cargo-llms-txt --version 0.1.1 --locked` if needed. Changes under `lv-file-format/` also need `cargo llms-txt --path lv-file-format`, which writes that crate's own pair. Review the output; timestamps and platform-specific paths can change on each run.
- Run the full `cargo test` suite last. It is slow because of the CLI integration tests, so use targeted `cargo test <name>` runs while iterating and the full suite once the other checks pass.

## Platform compatibility

- Keep the project compatible with Windows and Linux. Follow `docs/decisions/0002-windows-linux-compatibility.md`, avoid platform-specific assumptions, and validate platform-sensitive changes on both when possible.

## VI/RSRC binary-format research

- For VI/RSRC binary-format work, consult the references and attribution guidance in `docs/decisions/0001-project-identity-and-format-references.md`.
- Before researching, make sure a local clone of each reference repo exists under the untracked `.reference-repos/` folder at the project root (one subfolder per repo, e.g. `.reference-repos/pylabview`); clone any that are missing and run `git pull --ff-only` in each that already exists so research uses current upstream sources.
- Search and read these local clones instead of fetching the same files repeatedly over the network.
- These clones are local research aids only, never a WireLint dependency or vendored code source; attribution rules in decision 0001 still apply to anything consulted this way.

## CLI behavior

- When CLI behavior changes, update its `--help` text, relevant user documentation, and tests in the same change.
- Use Clap to derive help from CLI definitions; decision records explain rationale, not usage.

## User documentation

- Keep user documentation in `docs/user-guide/`, separate from decision records. Keep the README focused on the overview, quick start, and links to user docs.
- Follow the format in `docs/decisions/0048-user-documentation-format.md` for every user-guide change:
  - Rule references (`quality-rules.md`, `sast-rules.md`) start with an overview table of all rules in built-in registry order, and rule sections follow that order.
  - Each rule section has, in order: a one-paragraph summary; a **Setting / Value** table (default enablement, default severity, applicable file types, rule-specific options, and CWE for security rules); an **Option / Accepted values / Default** table when the rule has options; a YAML example under `lint.rules` or `security.rules`; a verbose finding example for quality rules; then how the setting is read, limitations, and analysis errors.
  - Use tables for enumerable facts (file types, commands, options, defaults, formats, exit statuses) and prose for behavior and rationale.
  - Keep `configuration.md` complete: its schema, shared options, rule defaults table, and rule-specific options table must list every rule and option.
  - Do not use the legacy top-level `rules` key in examples.
- When a rule, option, command, or report changes, update the overview table, section tables, configuration tables, `docs/wirelint.example.yaml`, and `cli.md` together, and keep documented defaults aligned with the implementation.

## Decisions and commits

- Record every project, design, or architecture decision in `docs/`, including context, alternatives, and consequences.
- Use Conventional Commits for commit subjects: `<type>[optional scope]: <summary>`.
