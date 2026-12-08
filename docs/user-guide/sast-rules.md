# Security analysis rules

Security rules run with `wirelint security` and are listed separately from the
quality and source-control hygiene rules used by `wirelint lint`. They read
stored facts from LabVIEW files. The System Exec and HTTP rules follow a
limited set of local block-diagram connections.
Findings are review signals, not confirmation of exploitability.

All security rules are enabled by default and use the shared `enabled` and
`severity` options. Configure them under `security.rules` in the
[configuration template](../wirelint.example.yaml), and see the
[configuration guide](configuration.md) for schema and exit-threshold details.

## Rules

| Rule | Default severity | CWE | Checks |
| --- | --- | --- | --- |
| [`hardcoded-secret-default`](#hardcoded-secret-default) | `warning` | CWE-798, CWE-259 | Credentials in string defaults and diagram constants |
| [`system-exec-command-input`](#system-exec-command-input) | `warning` | CWE-78, CWE-88 | Control influence on a System Exec command line |
| [`http-control-url`](#http-control-url) | `warning` | CWE-918 | Control influence on an HTTP request URL |
| [`http-plaintext-url`](#http-plaintext-url) | `warning` | CWE-319 | Request URLs without a proven `https://` scheme |
| [`http-server-verification`](#http-server-verification) | `warning` | CWE-295 | Server verification explicitly disabled |

All rules apply to VI-family resources (`.vi`, `.vit`, `.vim`) and have no
rule-specific options beyond the shared `enabled` and `severity`.

## Rule section format

Each rule section follows the same layout, so keep it when adding or changing
a rule:

1. A one-paragraph summary of what the rule reports.
2. A **Setting / Value** table with default enablement, default severity, CWE,
   applicable file types, and rule-specific options.
3. A YAML configuration example, when the rule is not described only by the
   shared options.
4. Subsections or paragraphs for how findings are produced, supported
   sources and transfers, limitations, analysis errors, and remediation.

## `hardcoded-secret-default`

Reports VI string defaults and scalar block-diagram string constants that
appear to contain a stored credential.

| Setting | Value |
| --- | --- |
| Default enablement | Enabled |
| Default severity | `warning` |
| CWE | CWE-798, CWE-259 |
| Applies to | VI-family resources (`.vi`, `.vit`, `.vim`) |
| Rule-specific options | None |

```yaml
security:
  rules:
    hardcoded-secret-default:
      enabled: true
      severity: warning
```

Each string is checked with these heuristics, strongest first:

1. **Private keys and token formats.** PEM/PGP private-key headers, AWS
   access key IDs (`AKIA`/`ASIA`), GitHub, GitLab, Slack, Google API, and
   Stripe live keys, and signed JSON Web Tokens. These match anywhere in the
   text, without a key name.
2. **Credential-named values.** A constant or a control/indicator default
   whose label names a credential, such as `Password`, `DB Password`, `API Key`,
   `access_token`, `Client Secret`, or `Kennwort`. For cluster and array
   defaults, the innermost labeled level decides.
3. **Credential assignments in text.** A credential-named key followed by a
   value: `password=...`, `pwd: ...`, `"api_key": "..."`, `token := ...`,
   `secret => ...`, `<password>...</password>`, `scheme://user:pass@host`,
   and `Authorization: Bearer ...`.

Names are split into words at punctuation and camel-case boundaries. A name
counts as a credential when a word ends in a credential term (`password`,
`passwd`, `pwd`, `passphrase`, `passcode`, `secret`, `token`, `credential`,
`apikey`, ...) or when `key` follows a qualifier such as `api`, `access`,
`private`, `secret`, or `encryption`. Names that describe credential
metadata are ignored, for example `Password Hint`, `Password Length`,
`Token URL`, `Token Type`, or `Secret Name`. A bare `Key` or `Pass` is not a
credential name.

For heuristics 2 and 3, values are ignored when, after trimming, they are
shorter than four characters, consist of one repeated character (`****`),
are common placeholders (`changeme`, `example`, `none`, `true`, ...),
reference a variable or template (`$NAME`, `${NAME}`, `$(NAME)`, `%NAME%`,
`{{name}}`, `<name>`, `[name]`, `your_...`), repeat a credential word
(`password`, `token`), read like user instructions (`Enter password here`), or
read like a message: text with spaces that ends in `.`, `!`, or `?`, or that
mentions a credential term (`The password is incorrect!`).

The finding names where the first match was found, using a constant's label,
the control's labels (for example `"Settings" > "DB Password"`), or its type
entry when no label is stored, together with the heuristic that matched. It
counts other matching strings in the file. The message never includes a stored value.
Findings are review signals, not confirmation of exploitability. Remove the
credential or load it from an appropriate secret store at runtime.

The rule reads the default values that front-panel controls store in the VI's
source, for VIs saved with or without separate compiled code. It uses each
control's front-panel name when available, falling back to its type descriptor
label. Nested values use their type descriptor labels. A control whose data type
the reader does not support is skipped. Scalar block-diagram string constants
with `stdString` display objects are read from the `BDHb` source heap,
including those in nested diagrams.
String values inside composite diagram constants are not inspected. A string
constant with missing or malformed saved data produces an analysis error;
without a block-diagram source heap there are no diagram constants to inspect.
The rule does not inspect the front panel's "Password Display" setting or
secrets stored in other data types. Secrets without a recognized name or
format are not reported.

Rule suppression directives are shared across commands. Their syntax and
limitations are documented in the
[quality and hygiene rule reference](quality-rules.md#skipping-a-rule-with-a-bookmark).

## `system-exec-command-input`

Reports front-panel control influence on the command line of NI's
`System Exec.vi`, directly or through Concatenate Strings.

| Setting | Value |
| --- | --- |
| Default enablement | Enabled |
| Default severity | `warning` |
| CWE | CWE-78, CWE-88 |
| Applies to | VI-family resources (`.vi`, `.vit`, `.vim`) |
| Rule-specific options | None |

```yaml
security:
  rules:
    system-exec-command-input:
      enabled: true
      severity: warning
```

A call alone is not reported. Constant-only command construction, unrelated
controls, controls connected only to standard input and unwired command
inputs do not produce this warning. Concatenation does not sanitize a value.
Findings do not repeat command strings or control defaults.

Review who can influence the control, the executable being invoked, shell
use and argument parsing on the target operating system. Prefer a fixed
executable and allowlisted argument choices. The warning is not proof of
an exploitable vulnerability, and constant commands are not certified safe.

The rule resolves static calls through modern `LIbd/IUVI` links (saved
LabVIEW 14.0 or newer) and reads version-b diagram source heaps. It does not
load the referenced NI library or execute a command. A custom VI with the
same basename outside NI's platform library does not match.

Supported sources are front-panel controls and diagram constants; the
supported transfer operation is Concatenate Strings. Other subVIs,
primitives, format functions, structure tunnels, variables, property nodes
and dynamic calls are not traced. Network/file input is not classified as
a source in this version. No sanitizer recognition is implemented.

For recognized calls, an unsupported or ambiguous command path produces an
analysis error and exit status 2, even with `--fail-on none`. Missing source
also produces an error when a matching call link exists. Unsupported link
record kinds are errors because they cannot be reliably skipped; this can
affect files without a known System Exec call. No matching static call link
means no finding, not a security guarantee.

Disable the rule through YAML if its current format coverage is unsuitable:

```yaml
security:
  rules:
    system-exec-command-input:
      enabled: false
```

An unlinked `#wirelint-ignore system-exec-command-input` diagram directive
suppresses this rule's findings for the file. Attach the comment arrow to one
System Exec call node to suppress only that call's finding. An arrow to an input
control does not suppress downstream calls. Command-path extraction still runs;
neither form hides incomplete-analysis errors. See
[object-scoped ignores](quality-rules.md#ignoring-one-object-with-a-comment-arrow).

## HTTP Client rules

These rules inspect static NI `LabVIEWHTTPClient.lvlib` calls in VI-family
resources. All default to `warning` and accept the shared `enabled` and
`severity` settings. They do not execute calls or print URL values.

```yaml
security:
  rules:
    http-control-url:
      enabled: true
      severity: warning
    http-plaintext-url:
      enabled: true
      severity: warning
    http-server-verification:
      enabled: true
      severity: warning
```

### `http-control-url`

Reports front-panel control influence on a request URL directly or through
Concatenate Strings (CWE-918). Review whether the caller can control the
destination and whether an allowlist is needed. A finding is not proof of SSRF.

| Setting | Value |
| --- | --- |
| Default enablement | Enabled |
| Default severity | `warning` |
| CWE | CWE-918 |
| Applies to | VI-family resources (`.vi`, `.vit`, `.vim`) |
| Rule-specific options | None |

### `http-plaintext-url`

Reports a directly wired literal request URL without an explicit `https://`
prefix, and control-influenced URLs whose scheme is not statically established (CWE-319). The latter are review signals, not proof of plaintext traffic.
Other literal-only constructions, including concatenation, are incomplete
analysis rather than assumed safe. HTTPS alone does not establish that server
certificate validation is enabled.

| Setting | Value |
| --- | --- |
| Default enablement | Enabled |
| Default severity | `warning` |
| CWE | CWE-319 |
| Applies to | VI-family resources (`.vi`, `.vit`, `.vim`) |
| Rule-specific options | None |

### `http-server-verification`

Reports a directly wired `false` on `OpenHandle.vi` or `ConfigSSL.vi`'s
`verify server` input (CWE-295). An unwired input uses the NI VI's `true`
default. `false` means verification is disabled; it does not establish that
the request uses plaintext HTTP. Nonconstant values are incomplete analysis.
Later configuration changes and whether a handle is actually used are not
traced.

| Setting | Value |
| --- | --- |
| Default enablement | Enabled |
| Default severity | `warning` |
| CWE | CWE-295 |
| Applies to | VI-family resources (`.vi`, `.vit`, `.vim`) |
| Rule-specific options | None |

### Shared HTTP behavior

The request checks recognize NI GET, HEAD, DELETE, POST and PUT client VIs,
including their file, buffer and multipart variants, when saved as supported
static call links. URL slot 5 and verification slot 12 were checked against
LabVIEW 2024. The graph reader supports direct inputs and Concatenate Strings
for influence; it does not follow subVI bodies, tunnels, variables, dynamic
calls, redirects or sanitizers. A missing graph, ambiguous wiring, unsupported
transfer or unsupported saved link layout produces an analysis error, even
with `--fail-on none`. Absence of a finding is not a security guarantee.

For these rules, a linked ignore arrow suppresses only the referenced call;
unlinked diagram ignores are file-wide. Neither suppresses analysis errors.
