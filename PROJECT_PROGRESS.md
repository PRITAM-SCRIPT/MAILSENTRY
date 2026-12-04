# MailSentry — Project Progress

> This file is the source of truth for project status. It is updated after every
> meaningful development task, before a session ends.

## 1. Project Overview

**MailSentry** is a modular Python CLI for email security assessment. It
validates email addresses, analyzes domain-level email security configuration
(DNS, MX, SPF, DKIM, DMARC), classifies findings, computes a transparent security
score with remediation guidance and generates PDF/JSON/CSV reports.

- Developer: Pritam Waghoskar
- Purpose: cybersecurity portfolio project; career goal is VAPT (Web, Network, API security)
- Target platform: Kali Linux / Linux, Python 3.11+
- Interface: CLI (Typer + Rich)
- Designed as read-only analysis: no email sending, no mailbox enumeration, no authentication attempts.

## 2. Current Environment

| Item | Value |
| --- | --- |
| Operating system | Linux (Kali), kernel shell `bash` |
| System Python | 3.14.10 (`/usr/bin/python3`) |
| Project Python | 3.14.10 inside `.venv` |
| Virtual environment | `/home/kali/tools/MAILSENTRY/.venv` |
| Project directory | `/home/kali/tools/MAILSENTRY` |
| Git branch | `main` (repository initialised in Phase 1) |
| Activation command | `source .venv/bin/activate` |

Installed dependencies actually present in `.venv`:

| Package | Version | Role |
| --- | --- | --- |
| typer | 0.29.3 | CLI commands |
| rich | 14.3.4 | terminal UI |
| dnspython | 2.9.2 | DNS queries (used from Phase 2) |
| email-validator | 2.4.0 | RFC email syntax / IDN |
| pydantic | 2.14.4 (pydantic_core 2.50.5) | typed models |
| reportlab | 4.5.1 | PDF reports (used from Phase 7) |
| pytest | 9.2.0 | tests |
| pytest-cov | 7.1.0 | coverage (not yet used in a run) |
| ruff | 0.17.6 | lint + format |

Note: the system Python is 3.14, which is newer than the 3.11 minimum. Everything
installed cleanly, including reportlab. Any Python 3.11-only requirement must be
avoided (none currently).

## 3. Current Development Phase

**Phase 1 — Foundation: COMPLETE.**
**Phase 2 — DNS and MX: NEXT (not started).**

## 4. Completed Work

Phase 1 deliverables:

1. Project directory confirmed empty before starting (`/home/kali/tools/MAILSENTRY`).
2. Virtual environment created at `.venv` and dependencies installed from
   `requirements.txt` / `requirements-dev.txt` (versions verified with `pip list`).
3. Folder structure created: `core/`, `modules/`, `reports/`, `cli/`, `storage/`,
   `utils/`, `tests/`, `docs/`, `output/`.
4. Tooling configuration: `pyproject.toml` (Ruff lint/format, Pytest with
   `integration` marker), `.gitignore`, MIT `LICENSE`.
5. Core foundation: exception hierarchy, Pydantic models, offline validator,
   logging configuration.
6. CLI foundation: banner, Rich renderers, central error boundary, Typer app with
   global options, `check` and `domain` commands, interactive menu.
7. Tests written and executed: 53 tests (validator + CLI), all passing.
8. Ruff check and format clean.
9. Documentation: `README.md`, `docs/architecture.md`, this progress file.

Files created in Phase 1:

- `mailsentry.py`
- `pyproject.toml`, `requirements.txt`, `requirements-dev.txt`
- `README.md`, `LICENSE`, `.gitignore`, `PROJECT_PROGRESS.md`
- `core/__init__.py`, `core/exceptions.py`, `core/models.py`, `core/validator.py`
- `cli/__init__.py`, `cli/banner.py`, `cli/display.py`, `cli/commands.py`
- `utils/__init__.py`, `utils/logger.py`
- `modules/__init__.py`, `reports/__init__.py`, `storage/__init__.py`
- `tests/test_validator.py`, `tests/test_cli.py`
- `docs/architecture.md`
- `output/.gitkeep`

## 5. Current File Structure

```
MAILSENTRY/
├── mailsentry.py
├── pyproject.toml
├── requirements.txt
├── requirements-dev.txt
├── README.md
├── LICENSE
├── .gitignore
├── PROJECT_PROGRESS.md
├── .venv/                     (not tracked)
├── core/
│   ├── __init__.py
│   ├── exceptions.py
│   ├── models.py
│   └── validator.py
├── cli/
│   ├── __init__.py
│   ├── banner.py
│   ├── commands.py
│   └── display.py
├── modules/
│   └── __init__.py
├── reports/
│   └── __init__.py
├── storage/
│   └── __init__.py
├── utils/
│   ├── __init__.py
│   └── logger.py
├── tests/
│   ├── test_validator.py
│   └── test_cli.py
├── output/
│   └── .gitkeep
└── docs/
    └── architecture.md
```

Not created yet (deliberate, no placeholder modules): `core/analyzer.py`,
`core/scoring.py`, `core/recommendations.py`, `core/runner.py`,
`modules/dns_lookup.py`, `modules/mx_checker.py`, `modules/spf_checker.py`,
`modules/dkim_checker.py`, `modules/dmarc_checker.py`,
`reports/pdf_report.py`, `reports/json_report.py`, `reports/csv_report.py`,
`storage/database.py`, `utils/helpers.py`, `docs/scoring_methodology.md`.

## 6. Implemented Features

| Module | Current behaviour |
| --- | --- |
| `mailsentry.py` | Entry point; calls `cli.commands.app()`. Works as `python mailsentry.py`. |
| `cli.banner` | Builds a cyan Rich panel with ASCII art, tagline, version and author. |
| `cli.display` | `console`, message helpers, status colour mapping, `render_email_validation`, `render_domain_validation`, `error_boundary` (MailSentryError → exit 1, KeyboardInterrupt → 130, unexpected → logged + exit 1). |
| `cli.commands` | Typer app; global options `--version/-V`, `--timeout/-t` (1–60 s), `--quiet/-q`, `--verbose/-v`, `--help`; commands `check EMAIL`, `domain DOMAIN`; interactive menu with 5 entries where unimplemented entries are shown with their target phase and refuse politely. |
| `core.models` | `CheckStatus` (StrEnum: PASS/WARNING/FAIL/INFO/UNKNOWN), `AppSettings` (frozen), `EmailValidationResult`, `DomainValidationResult`. |
| `core.validator` | `normalize_domain` (lowercase, trailing dot, IDN→punycode + Unicode form, label rules, ≥2 labels, rejects IP literals, length limits), `validate_email_address` (offline via email-validator with `check_deliverability=False`), `validate_domain`. Returns result objects, does not raise for bad user input. |
| `core.exceptions` | `MailSentryError`, `InputValidationError`, `ConfigurationError`. |
| `utils.logger` | `configure_logging(verbose, quiet)` (idempotent handler setup, Rich stderr, DEBUG with timestamps), `get_logger(name)` returning `mailsentry.<name>`. |

CLI behaviour verified by running it, not only by tests:

- `--version` → `MailSentry 0.1.0`
- `check security@example.com` → banner + table with `VALID`, domain `example.com`, plus an explicit "syntax only" note
- `check bad-email` → `INVALID` with reason, exit code 1
- interactive menu → option 1 validates, option 2/3/4 state the phase, option 5 exits
- `--quiet` suppresses the banner

## 7. Testing Status

Executed on 2026-12-04 (last run):

```
$ .venv/bin/python -m pytest -q
53 passed in 0.23s
```

| Metric | Value |
| --- | --- |
| Tests written | 53 |
| Tests executed | 53 |
| Tests passed | 53 |
| Tests failed | 0 |
| Skipped | 0 |
| Network required | none |

Coverage of Phase 1 scope:

- `tests/test_validator.py` (41 tests) — valid/invalid email addresses, part extraction, IDN→punycode, lowercase normalization, malformed input (empty, `@domain`, `user@`, double `@`, spaces, single-label, leading hyphen, empty label, IP address, over-length), `normalize_domain` (trailing dot, whitespace, IDN, invalid labels, numeric TLD, 64-char label, >253 chars), `validate_domain` fields (labels, TLD, IDN flag).
- `tests/test_cli.py` (12 tests) — `--help`, `--version`, `check` valid/invalid, `--quiet`, `domain` normalization/invalid, mutually exclusive `--quiet --verbose`, bounded `--timeout`, interactive menu exit/validation/unavailable option/invalid choice.

Lint: `ruff check .` → "All checks passed". Format: `ruff format` applied (1 file reformatted), re-check clean.

Bug found and fixed during Phase 1 testing (recorded because it changed behaviour):
the email path passed only `validated.ascii_domain` into `normalize_domain`, so
`unicode_domain` came back as punycode. Fixed by passing `validated.domain` (the
Unicode form) and letting `normalize_domain` derive the ASCII form.

Not yet run: `pytest --cov` coverage report; no tests exist yet for DNS/MX/SPF/DKIM/DMARC/scoring/reports/database.

## 8. Known Bugs and Issues

No known functional bugs in implemented code.

Known limitations (by design, to be resolved in later phases):

1. `core/validator.py` uses the stdlib `idna` codec (IDNA2003) rather than
   `idna` (IDNA2008). Adequate for typical domains; review in Phase 9 if
   unusual U-label inputs must be supported. No extra dependency added now.
2. `--timeout` is validated and stored in `AppSettings` but is not consumed
   until the DNS module exists (Phase 2). The help text says so.
3. `--output` and `--format` global/report options are intentionally absent
   until there is a report writer (Phase 7) and an output directory to use them.
   They are not exposed as no-op flags.
4. The interactive menu is basic; result panels and progress spinners will be
   refined once real analysis exists (Phase 6+).
5. The menu falls back to plain prompts when stdin is not a TTY; not an error.
6. `utils/helpers.py` was not created because nothing needs it yet (avoids dead code).

## 9. Important Technical Decisions

| Decision | Reasoning |
| --- | --- |
| Flat layout with root `mailsentry.py`, no PEP 621 packaging yet | Matches the requested `python mailsentry.py` interface and the specified folder layout. `pyproject.toml` holds Ruff/Pytest config only; `requirements.txt` is the dependency source of truth. Console-script packaging is deferred to the release phase and documented in `docs/architecture.md`. |
| Offline validation (`check_deliverability=False`) | Syntax checks must not hit DNS. Keeps Phase 1 deterministic and network-free, and separates syntax from policy analysis. |
| Result objects for user input, exceptions for environment faults | CLI renderers and tests work with data; only environmental/programming failures raise `MailSentryError`. |
| Single CLI exception boundary (`error_boundary`) | One place maps errors to messages and exit codes (1 for expected failure, 130 for Ctrl-C, 1 with logged traceback for unexpected). Avoids scattered `try/except`. |
| Single domain-normalization function used by both commands | Prevents `check` and `domain` from disagreeing about validity; IDN handled once. |
| At least two labels required; numeric TLD rejected | Security assessments need a real FQDN; IP literals are out of scope. |
| `CheckStatus` as `StrEnum` | JSON-friendly plain strings, still type-safe; `UNKNOWN` reserved so untested checks are never scored as failures. |
| Layer rule: `core/` and `modules/` must not import Rich or Typer | Keeps analysis testable and reusable by reports/bulk mode. |
| `frozen=True` Pydantic models for results/settings | Results are immutable value objects; prevents accidental mutation between modules. |
| Dependency versions constrained in `requirements*.txt` | Reproducible installs; `reportlab` installed now though used in Phase 7 so releases are not blocked later. |
| Deferred empty modules | Structure exists, but no module file is created without real responsibilities (project rule: no placeholder features). |

## 10. Pending Tasks

Phase 2 and beyond (in order):

1. **Phase 2** — `modules/dns_lookup.py`, `modules/mx_checker.py`; DNS exceptions
   (`DNSLookupError`, `DNSTimeoutError`, `NXDomainError`, `NoAnswerError`);
   `utils/helpers.py` once shared helpers are genuinely needed; `tests/test_dns.py`,
   `tests/test_mx.py` with mocked resolver; wire A/AAAA/TXT and MX results into
   `check`/`domain` output.
2. **Phase 3** — `modules/spf_checker.py` + `tests/test_spf.py` (multiple records,
   parsing, lookup limits, permissive `all`, redirect).
3. **Phase 4** — `modules/dkim_checker.py` + `--selectors` + `tests/test_dkim.py`
   (`NOT_CONFIRMED` for missing selectors, malformed `p=`).
4. **Phase 5** — `modules/dmarc_checker.py` + `tests/test_dmarc.py`.
5. **Phase 6** — `core/analyzer.py`, `core/scoring.py`, `core/recommendations.py`,
   `core/runner.py`, `docs/scoring_methodology.md`, `tests/test_scoring.py`.
6. **Phase 7** — `reports/pdf_report.py`, `json_report.py`, `csv_report.py`, `--format`, `--output`.
7. **Phase 8** — `storage/database.py`, `history` command, `bulk` command with controlled concurrency.
8. **Phase 9** — full test pass, coverage, Ruff clean, security review, README/docs polish.
9. **Phase 10** — release: sample reports, screenshots, tag `v1.0`.

Also pending: `tests` for report generation and database operations (Phases 7–8),
and CI configuration (optional, release phase).

## 11. Exact Next Step

**Task: Phase 2 — DNS lookup module (start here on resume).**

- **File to work on:** `modules/dns_lookup.py` (new), plus these exceptions added
  to `core/exceptions.py`: `DNSLookupError`, `DNSTimeoutError`, `NXDomainError`,
  `NoAnswerError`. Add result models to `core/models.py` (e.g. `DNSRecordSet`
  with `status`/`records`/`error`) and one DNS node in `AppSettings` if needed.
- **What to implement:** a `DNSResolver` wrapper around `dns.resolver.Resolver`
  configured with `settings.timeout` and a retry limit; methods
  `resolve_a(domain)`, `resolve_aaaa(domain)`, `resolve_txt(domain)` returning
  typed results; map `dns.resolver.NXDOMAIN` → `NXDomainError`,
  `dns.resolver.NoAnswer` → `NoAnswerError`, `dns.resolver.LifetimeTimeout` →
  `DNSTimeoutError`, other resolver errors → `DNSLookupError`. No recursion or
  expansion of TXT contents in this phase.
- **Prerequisites:** Phase 1 code as committed; `dnspython` already installed;
  keep `core/` free of Typer/Rich imports.
- **Expected result:** `resolve_txt("example.com")` returns the domain's TXT
  records; unavailable domains/timeouts produce typed exceptions with clear
  messages; the CLI `domain` command gains a DNS summary table (A/AAAA/TXT).
- **How to test:** add `tests/test_dns.py` using a mocked resolver
  (`unittest.mock.patch` on the resolver's `resolve`) for success, NXDOMAIN,
  NoAnswer and timeout; no real DNS in unit tests. Run
  `pytest tests/test_dns.py -q`, then the full `pytest -q` and `ruff check .`.
  Optionally verify manually against a domain you own:
  `python mailsentry.py domain <your-domain>`.
- **Then:** update this file (sections 4, 6, 7, 10, 11, 12).

## 12. Last Updated

**2026-12-04** — Phase 1 (Foundation) completed: environment set up, project
skeleton created, offline email/domain validation implemented, CLI banner +
interactive menu + `check`/`domain` commands working, 53 tests passing,
Ruff clean, documentation written.
