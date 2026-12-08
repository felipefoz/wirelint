# Scoped validation before commits

- Status: Accepted
- Date: 2026-12-08

## Context

Validation (formatting, Clippy, fixture runs, generated context, and the full
`cargo test` suite) was required for every change, including documentation-only
changes that no Rust check can affect. The full suite is slow, roughly twelve
minutes, mostly from the CLI integration tests. Deferring it until after a
commit was considered, but a failure then forces an amended or follow-up commit.

## Decision

- Validation applies to changes to Rust sources, `Cargo.toml`, test fixtures,
  and `README.md`. Documentation-only changes (`docs/`, `AGENTS.md`) skip it and
  are checked for links and table consistency instead.
- For changes in scope, run every check before committing: `cargo fmt --check`,
  Clippy when practical, the fixture `lint` and `security` runs,
  `cargo llms-txt` where required, and the full `cargo test` suite last.
- Use targeted `cargo test <name>` runs while iterating, and run the full suite
  once the other checks pass.

## Alternatives

- Run fast checks before the commit and the full suite after. This speeds up
  committing but can leave a failing commit that must be amended or followed up.
- Rely on CI ([decision 0003](0003-continuous-integration.md)) for the full
  suite. This delays feedback until after a push.

## Consequences

Commits for Rust changes take longer, but every commit has passed the complete
local validation. Documentation-only commits are fast.
