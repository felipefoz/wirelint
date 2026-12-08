# User documentation format

- Status: Accepted
- Date: 2026-12-08

## Context

[Decision 0005](0005-user-documentation.md) placed user documentation in
`docs/user-guide/` but did not fix its structure. Only one rule section had a
settings table, newer rules lacked defaults and applicable file types,
`configuration.md` and `cli.md` omitted rules and options, and `path-usage`
appeared out of registry order. Agent instructions in `AGENTS.md` also mixed
unrelated topics in one flat list, so documentation expectations were easy to
miss.

## Decision

Every rule section in `quality-rules.md` and `sast-rules.md` uses the same
layout:

1. A one-paragraph summary.
2. A **Setting / Value** table with default enablement, default severity,
   applicable file types, rule-specific options, and (security rules) CWE.
3. An **Option / Accepted values / Default** table when the rule has options.
4. A YAML example under its category (`lint.rules` or `security.rules`).
5. A verbose finding example for quality rules.
6. Subsections for how the setting is read, limitations, and analysis errors.

Each rule reference starts with an overview table listing every rule in
built-in registry order, and rule sections follow that order. Guides state
tables for enumerable facts: file types, commands, options, rule defaults,
report formats, packages, and exit statuses. Prose explains behavior and
rationale.

`configuration.md` keeps one schema listing every rule, plus tables for
top-level keys, shared options, per-rule default severities, and
rule-specific options. Examples use the category form, not the legacy
top-level `rules` key.

`AGENTS.md` is organized by topic, with a documentation section that points to
this format. A change that adds or alters a rule, option, command, or report
updates the overview table, section tables, configuration tables, and
`docs/wirelint.example.yaml` together.

## Alternatives

- Generate rule tables from the `Rule` registry. This prevents drift but needs
  tooling for free-form option descriptions, and prose-heavy sections would
  remain hand-written.
- Keep prose-only sections. This is flexible but already led to missing
  defaults and inconsistent coverage.
- Split each rule into its own page. This simplifies linking but makes
  comparing rules harder and duplicates the shared directive documentation.

## Consequences

Contributors must update several tables when changing a rule. Reviewers can
check completeness against the template. A future test could compare the
documented rule IDs and default severities with the registry, as already done
for the configuration template.
