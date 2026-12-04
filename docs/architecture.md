# MailSentry Architecture

This document describes the confirmed architecture, the responsibility of each
layer and the reasoning behind structural decisions. It reflects the code as it
exists, and is extended at each development phase.

## 1. Layered design

```
              ┌──────────────────────────────┐
              │        mailsentry.py         │  entry point only
              └──────────────┬───────────────┘
                             │
              ┌──────────────▼───────────────┐
              │        cli/commands.py       │  parse input, orchestrate, exit codes
              │  cli/banner.py, cli/display.py│ present results (Rich); error boundary
              └──────────────┬───────────────┘
                             │
              ┌──────────────▼───────────────┐
              │   core/ (validator, models)  │  pure logic, no terminal I/O
              │   modules/ (DNS layer)       │  network access, added Phase 2+
              └──────────────┬───────────────┘
                             │
              ┌──────────────▼───────────────┐
              │ reports/ · storage/          │  output artifacts and history
              └──────────────────────────────┘
```

Rules that keep the layers honest:

1. `core/` and `modules/` never import Rich or Typer. They are usable from tests
   and future report generators.
2. Only `modules/` performs network I/O; only `reports/` and `storage/` write
   files.
3. The CLI never contains analysis logic, only input validation, calls and
   rendering.

## 2. Module responsibilities (current state)

| Path | Responsibility | Phase |
| --- | --- | --- |
| `mailsentry.py` | Entry point; delegates to `cli.commands.app` | 1 |
| `cli/banner.py` | Builds and prints the product banner | 1 |
| `cli/display.py` | Rich renderers for validation results, message helpers, `error_boundary` exception choke point | 1 |
| `cli/commands.py` | Typer app, global options, `check` and `domain` commands, interactive menu | 1 |
| `core/__init__.py` | Project identity constants and version | 1 |
| `core/exceptions.py` | `MailSentryError` hierarchy | 1 |
| `core/models.py` | `CheckStatus`, `AppSettings`, validation result models | 1 |
| `core/validator.py` | Offline email/domain validation and normalization | 1 |
| `utils/logger.py` | Single logging configuration for the project | 1 |
| `core/analyzer.py` | Coordinates all analysis modules | 6 |
| `core/scoring.py` | Transparent 100-point scoring | 6 |
| `core/recommendations.py` | Finding-driven remediation text | 6 |
| `core/runner.py` | End-to-end assessment orchestration used by CLI and bulk mode | 6 |
| `modules/dns_lookup.py` | A/AAAA/TXT resolution with typed errors | 2 |
| `modules/mx_checker.py` | MX records, null MX, host resolution | 2 |
| `modules/spf_checker.py` | SPF retrieval and policy analysis | 3 |
| `modules/dkim_checker.py` | Selector-based DKIM record inspection | 4 |
| `modules/dmarc_checker.py` | `_dmarc` policy analysis | 5 |
| `reports/*` | PDF, JSON, CSV generation | 7 |
| `storage/database.py` | SQLite scan history | 8 |
| `utils/helpers.py` | Shared helpers (only when a real second use appears) | 2+ |

## 3. Data flow of an assessment (target design)

```
raw input ──► validator ──► normalized domain
                                 │
                 ┌───────────────┼───────────────┬───────────────┐
                 ▼               ▼               ▼               ▼
            dns_lookup       mx_checker      spf_checker     dkim/dmarc
                 └───────────────┴───────┬───────┴───────────────┘
                                         ▼
                                   core/analyzer
                                         ▼
                              unified Assessment (model)
                                         ▼
                          scoring ──► recommendations
                                         ▼
                        display · pdf/json/csv · sqlite history
```

Every module returns a typed Pydantic result object with an explicit status:
`PASS`, `WARNING`, `FAIL`, `INFO` or `UNKNOWN`. Failures are recorded inside the
result (and never silently converted to `FAIL`) so the analyzer can continue when
one check breaks.

## 4. Key technical decisions (Phase 1)

### 4.1 Flat layout with a root script, no packaging yet

The requested interface is `python mailsentry.py`, and the project deliberately
uses top-level packages (`core`, `modules`, `cli`, …). Declaring a PEP 621
`[project]` with a build backend would require a non-trivial `packages = [...]`
configuration for this layout. Decision: `requirements.txt` is the dependency
source of truth, `pyproject.toml` carries tool configuration only, and a console
script / editable install is revisited in the release phase (Phase 10).

### 4.2 Offline syntax validation

`core.validator.validate_email_address` calls `email-validator` with
`check_deliverability=False`. Reason: syntax validation must not perform DNS
lookups. This keeps Phase 1 deterministic, fast and usable without a network,
and it keeps a clear separation between "is this address well-formed?" and "does
this domain publish a mail policy?".

### 4.3 Domain normalization lives in one place

`normalize_domain` is used both for email addresses and for domains typed
directly. It lowercases, strips one trailing root dot, converts IDN to punycode
for DNS use while preserving the Unicode form for display, validates every DNS
label, requires at least two labels and rejects numeric top-level labels (IP
literals). One rule set means `check user@EXAMPLE.com.` and `domain EXAMPLE.com.`
cannot disagree.

### 4.4 Results instead of exceptions for user input

Invalid user input returns `is_valid=False` plus a human-readable `error` rather
than raising. Only programmer/configuration faults raise `MailSentryError`.
This keeps the CLI rendering path free of `try/except` and makes tests assert on
data. Network and DNS failures (Phase 2) will raise typed exceptions, because
they are environmental rather than user errors.

### 4.5 One exception boundary at the CLI edge

`cli.display.error_boundary` is the only place that catches broad exceptions: it
maps `MailSentryError` to a clean message plus exit code 1, `KeyboardInterrupt`
to 130, and unexpected exceptions to a logged traceback with a
`--verbose` hint. Modules stay exception-agnostic and testable.

### 4.6 `StrEnum` for check status

`CheckStatus` uses `enum.StrEnum` (Python 3.11+) so it serializes to plain
strings in JSON reports while still being a real enum in code.

## 5. Security posture of the codebase

- No `eval`, no `exec`, no `shell=True`, no subprocess execution.
- Only `modules/` will perform network I/O, always with a configurable timeout.
- No email sending, no authentication attempts, no mailbox enumeration.
- Logs carry operational metadata only (domains, record types, error text).
- All user input passes through `core.validator` before use.
