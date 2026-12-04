# MailSentry — Project Progress

> This file is the source of truth for project status. It is updated after every
> meaningful development task, before a session ends.
>
> **Standing rule (requested by the developer):** every change updates this file,
> and `README.md` is updated in the same task whenever the change is visible to
> users — new commands or options, output examples, test counts, dependency or
> phase-status changes. A phase is not "done" until both files match the code.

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
**Phase 2 — DNS and MX: COMPLETE (2026-12-04).**
**Phase 3 — SPF: COMPLETE (2026-12-04).**
**Phase 4 — DKIM: NEXT (not started).**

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

Phase 2 deliverables:

1. DNS exceptions added to `core/exceptions.py`: `DNSLookupError`,
   `DNSTimeoutError`, `NXDomainError`, `NoAnswerError` (the last three subclass
   `DNSLookupError`).
2. New models in `core/models.py`: `LookupStatus` (OK / NO_ANSWER / NOT_FOUND /
   TIMEOUT / ERROR / SKIPPED), `DNSRecordSet`, `MXRecord`, `MXRecordSet`.
3. `modules/dns_lookup.py`: `DNSResolver` wrapping `dns.resolver.Resolver`,
   configured from `AppSettings.timeout` (`timeout` and `lifetime`), with
   `resolve_a`, `resolve_aaaa`, `resolve_txt`, `resolve_mx`; dnspython
   exceptions translated to the typed DNS exceptions; TXT character-strings
   joined before decoding; results capped at `MAX_RECORDS = 100` (logged when
   truncated). `collect_dns_records` gathers A/AAAA/TXT as result sets, records
   per-type failures instead of raising, stops after NXDOMAIN/timeout/resolver
   error and marks the unqueried types `SKIPPED`.
4. `modules/mx_checker.py`: `check_mx` sorts exchangers by preference then host,
   recognises an RFC 7505 null MX (`0 .`), treats a domain without MX as
   `NO_ANSWER` (RFC 5321 A/AAAA fallback, not a failure), and resolves A/AAAA
   for every exchanger (partial failures kept as a per-record `error`).
   `resolve_hosts=False` skips host resolution.
5. CLI wiring: `check` and `domain` now run the DNS/MX pass and render a DNS
   table plus a Mail Exchangers table; menu option 2 is implemented as
   "Analyze Domain Security (DNS + MX)"; `domain` exits 1 when DNS reports the
   name does not exist (NXDOMAIN); a timeout is reported as incomplete results
   and exits 0.
6. Tests: `tests/test_dns.py` (mocked `dns.resolver.Resolver`) and
   `tests/test_mx.py` (mocked resolver methods); `tests/test_cli.py` stubs
   `cli.commands._collect_dns` so the CLI tests stay offline.

Phase 3 deliverables:

1. New models in `core/models.py`: `SPFMechanism` (raw token, name, qualifier,
   argument, prefix length, modifier flag) and `SPFResult` (status, records,
   mechanisms, effective `all` qualifier, lookup count against `lookup_limit`,
   `errors`, `warnings`, DNS `error`), plus the `SPF_LOOKUP_LIMIT = 10`
   constant and `record` / `is_valid` convenience properties.
2. `modules/spf_checker.py`: `check_spf(resolver, domain, *, txt_set=None)`
   selects the `v=spf1` TXT records, reports a missing or duplicate record, and
   parses every mechanism/modifier. Unknown names, bad qualifiers, invalid
   `ip4`/`ip6` addresses or prefix lengths, `all` with an argument and more
   than `MAX_TERMS` (100) terms are reported as permerror conditions, not
   raised. Lookup-requiring terms (`include`, `a`, `mx`, `ptr`, `exists`,
   `redirect`) are counted into the RFC 7208 budget of 10, and `include` /
   `redirect` targets are followed with the same counter, cycle detection and a
   hard stop once the budget is exceeded, so total work stays bounded.
   `all_qualifier` is the effective qualifier, following `redirect` when the
   record has no `all` of its own. Policy warnings cover `+all`, `?all`,
   `~all`, a missing `all`, terms after `all`, duplicate `all` and `ptr`.
   No macros are expanded and no mail is sent: the module is read-only.
3. CLI: `cli.display.render_spf` renders an SPF policy table (verdict, record,
   mechanisms, effective `all`, lookups used) and prints errors/warnings;
   `cli.commands._collect_dns` now returns a `DomainChecks` dataclass
   (`record_sets`, `mx_set`, `spf`) from a single resolver, and the TXT set from
   the DNS table is passed to `check_spf` so those records are not queried
   twice. Menu option 2 is now "Analyze Domain Security (DNS + MX + SPF)".
4. Tests: `tests/test_spf.py` (36 tests) with mocked TXT lookups;
   `tests/test_cli.py` updated for the `DomainChecks` seam and SPF rendering.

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

Files created/modified in Phase 2:

- `modules/dns_lookup.py`, `modules/mx_checker.py` (new)
- `tests/test_dns.py`, `tests/test_mx.py` (new)
- `core/exceptions.py`, `core/models.py` (extended)
- `cli/commands.py`, `cli/display.py` (DNS/MX wiring and rendering)
- `tests/test_cli.py` (offline DNS stub and new assertions)

Files created/modified in Phase 3:

- `modules/spf_checker.py`, `tests/test_spf.py` (new)
- `core/models.py` (SPF models + lookup-limit constant)
- `cli/display.py` (`render_spf`, qualifier meanings)
- `cli/commands.py` (`DomainChecks`, SPF collection/rendering, menu label, notes)
- `tests/test_cli.py` (offline `DomainChecks` stub, SPF assertions)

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
│   ├── __init__.py
│   ├── dns_lookup.py
│   ├── mx_checker.py
│   └── spf_checker.py
├── reports/
│   └── __init__.py
├── storage/
│   └── __init__.py
├── utils/
│   ├── __init__.py
│   └── logger.py
├── tests/
│   ├── test_validator.py
│   ├── test_cli.py
│   ├── test_dns.py
│   ├── test_mx.py
│   └── test_spf.py
├── output/
│   └── .gitkeep
└── docs/
    └── architecture.md
```

Not created yet (deliberate, no placeholder modules): `core/analyzer.py`,
`core/scoring.py`, `core/recommendations.py`, `core/runner.py`,
`modules/dkim_checker.py`, `modules/dmarc_checker.py`,
`reports/pdf_report.py`, `reports/json_report.py`, `reports/csv_report.py`,
`storage/database.py`, `utils/helpers.py`, `docs/scoring_methodology.md`.

## 6. Implemented Features

| Module | Current behaviour |
| --- | --- |
| `mailsentry.py` | Entry point; calls `cli.commands.app()`. Works as `python mailsentry.py`. |
| `cli.banner` | Builds a cyan Rich panel with ASCII art, tagline, version and author. |
| `cli.display` | `console`, message helpers, status colour mapping, `render_email_validation`, `render_domain_validation`, `render_dns_records` (A/AAAA/TXT table with per-type status), `render_mx_records` (priority, host, addresses; null MX and RFC 7505 warning), `render_spf` (validity, record, mechanisms, effective `all`, lookup usage, errors/warnings), `error_boundary` (MailSentryError → exit 1, KeyboardInterrupt → 130, unexpected → logged + exit 1). |
| `cli.commands` | Typer app; global options `--version/-V`, `--timeout/-t` (1–60 s), `--quiet/-q`, `--verbose/-v`, `--help`; commands `check EMAIL` (syntax + DNS/MX/SPF) and `domain DOMAIN` (validation + DNS/MX/SPF); `DomainChecks` dataclass and `_collect_dns` perform one resolver pass and reuse the TXT set for SPF; interactive menu with 5 entries where options 1 and 2 are live and unimplemented entries state their target phase and refuse politely. `domain` exits 1 on NXDOMAIN, 0 on timeout (reported as incomplete). |
| `core.models` | `CheckStatus` (StrEnum: PASS/WARNING/FAIL/INFO/UNKNOWN), `LookupStatus` (OK/NO_ANSWER/NOT_FOUND/TIMEOUT/ERROR/SKIPPED), `AppSettings` (frozen), `EmailValidationResult`, `DomainValidationResult`, `DNSRecordSet`, `MXRecord`, `MXRecordSet`, `SPFMechanism`, `SPFResult`, and `SPF_LOOKUP_LIMIT = 10`. |
| `core.validator` | `normalize_domain` (lowercase, trailing dot, IDN→punycode + Unicode form, label rules, ≥2 labels, rejects IP literals, length limits), `validate_email_address` (offline via email-validator with `check_deliverability=False`), `validate_domain`. Returns result objects, does not raise for bad user input. |
| `core.exceptions` | `MailSentryError`, `InputValidationError`, `ConfigurationError`, `DNSLookupError` (+ subclasses `DNSTimeoutError`, `NXDomainError`, `NoAnswerError`). |
| `modules.dns_lookup` | `DNSResolver` over `dns.resolver.Resolver`, using `AppSettings.timeout` for both `timeout` and `lifetime`; `resolve_a/aaaa/txt/mx`; dnspython errors mapped to typed exceptions; TXT character-strings joined and decoded with `errors="replace"`; answers capped at `MAX_RECORDS = 100`. `collect_dns_records` returns one `DNSRecordSet` per type, keeps per-type failures in the result, stops after NXDOMAIN/timeout/resolver error and marks the rest `SKIPPED`. |
| `modules.mx_checker` | `check_mx` sorts by (priority, host), flags RFC 7505 null MX, reports a domain without MX as `NO_ANSWER`, resolves A/AAAA for each exchanger (partial failures kept as a per-record error), and supports `resolve_hosts=False`. No scoring: meaning is Phase 6. |
| `modules.spf_checker` | `check_spf` selects `v=spf1` TXT records (case-insensitive, boundary-checked), reports a missing record (`NO_ANSWER`) or several records as permerror, parses mechanisms/modifiers into `SPFMechanism` (qualifier defaults to `+`, `a`/`mx`/`ptr` prefix lengths, `ip4`/`ip6` validated with `ipaddress`, RFC 7208 macros accepted as syntax), and enforces the lookup budget of 10 while following `include` and `redirect` with cycle detection. Reports the effective `all` qualifier, and warns on `+all`/`?all`/`~all`, missing `all`, unreachable terms after `all`, duplicate `all` and deprecated `ptr`. |
| `utils.logger` | `configure_logging(verbose, quiet)` (idempotent handler setup, Rich stderr, DEBUG with timestamps), `get_logger(name)` returning `mailsentry.<name>`. |

CLI behaviour verified by running it, not only by tests:

- `--version` → `MailSentry 0.1.0`
- `check security@example.com` → banner + validation table + DNS Records, Mail Exchangers and SPF Policy tables, plus a note that DKIM/DMARC arrive in Phases 4-5
- `check bad-email` → `INVALID` with reason, exit code 1, no DNS query
- `domain example.com` → validation + DNS/MX/SPF tables; NXDOMAIN input exits 1; timeout prints `TIMEOUT` and exits 0
- live `domain google.com` → `v=spf1 include:_spf.google.com ~all`, `~all (softfail)` warning, 1/10 lookups; `domain github.com` → 10/10 lookups (at the RFC limit) and valid; `domain iana.org` → `redirect=icann.org`, effective `-all` reported instead of a false "no all mechanism"
- interactive menu → option 1 validates an address, option 2 analyzes a domain, options 3/4 state their phase, option 5 exits
- `--quiet` suppresses the banner

## 7. Testing Status

Executed on 2026-12-04 (last run, after Phase 3):

```
$ .venv/bin/python -m pytest -q
124 passed in 0.58s
```

| Metric | Value |
| --- | --- |
| Tests written | 124 |
| Tests executed | 124 |
| Tests passed | 124 |
| Tests failed | 0 |
| Skipped | 0 |
| Network required | none (DNS is mocked everywhere) |

Coverage of Phase 1–3 scope:

- `tests/test_validator.py` (40 tests) — valid/invalid email addresses, part extraction, IDN→punycode, lowercase normalization, malformed input (empty, `@domain`, `user@`, double `@`, spaces, single-label, leading hyphen, empty label, IP address, over-length), `normalize_domain` (trailing dot, whitespace, IDN, invalid labels, numeric TLD, 64-char label, >253 chars), `validate_domain` fields (labels, TLD, IDN flag).
- `tests/test_cli.py` (17 tests) — `--help`, `--version`, `check` valid/invalid/quiet, DNS and MX tables rendered, NXDOMAIN exits 1, timeout exits 0, `domain` normalization/invalid, mutually exclusive `--quiet --verbose`, bounded `--timeout`, interactive menu exit/validation/domain analysis/unavailable option/invalid choice.
- `tests/test_dns.py` (21 tests) — timeout propagation to the backend resolver, A/AAAA parsing, TXT multi-string joining and undecodable-byte replacement, record cap, MX parsing (including null MX), translation of NXDOMAIN / NoAnswer / Timeout / LifetimeTimeout / NoNameservers / generic DNSException, unsupported type rejection, and `collect_dns_records` success, missing type, NXDOMAIN, timeout with `SKIPPED`, and generic error paths.
- `tests/test_mx.py` (10 tests) — priority/host ordering, exchanger address enrichment, null MX (alone and mixed), missing MX as `NO_ANSWER`, NXDOMAIN, timeout, generic error, unresolvable exchanger kept with error, partial A/AAAA failure, `resolve_hosts=False`.
- `tests/test_spf.py` (36 tests) — record selection from mixed TXT values, mechanism/qualifier parsing (default `+`, `ip4`/`ip6` address and prefix, macros in `exists`), duplicate SPF records, missing SPF (`NO_ANSWER`), NXDOMAIN, timeout, prefetched-vs-live TXT sets, `+all`/`?all`/`~all` warnings, `-all` producing none, missing `all`, terms after `all`, duplicate `all`, deprecated `ptr`, eight malformed-record cases, the `MAX_TERMS` cap, exactly-10 vs 11 lookups, include/redirect counting, include expansion and permerror when an include has no record, inconclusive include timeout, loop detection, redirect-provided `all`, and a 50-deep chain proving queries stop inside the budget.

Lint: `ruff check .` → "All checks passed". Format: `ruff format` applied (3 files reformatted), re-check clean.

Live checks (real DNS, run manually, not part of the unit suite): `google.com`
(1/10 lookups, `~all`), `github.com` (10/10 lookups, exactly at the limit),
`iana.org` (redirect ending in `-all`), `example.com` (0 lookups, `-all`). These
runs found and fixed two bugs, recorded under section 8.

Bug found and fixed during Phase 1 testing (recorded because it changed behaviour):
the email path passed only `validated.ascii_domain` into `normalize_domain`, so
`unicode_domain` came back as punycode. Fixed by passing `validated.domain` (the
Unicode form) and letting `normalize_domain` derive the ASCII form.

Not yet run: `pytest --cov` coverage report; no tests exist yet for DKIM/DMARC/scoring/reports/database.

## 8. Known Bugs and Issues

No known functional bugs in implemented code.

Bugs found and fixed during Phase 3 (recorded because they changed behaviour):

1. The SPF host check rejected RFC 7208 macros, so a real record such as
   `exists:%{i}._spf.mta.salesforce.com` was reported malformed. Macros are now
   substituted with a placeholder before validation (they are valid syntax; the
   project still does not expand them). Found by a live `github.com` run.
2. A record ending in `redirect=` was reported as "no all mechanism", although
   the redirect target supplies the ending. `all_qualifier` is now the
   effective qualifier followed through the redirect chain. Found by a live
   `iana.org` run (`v=spf1 redirect=icann.org`).

Known limitations (by design, to be resolved in later phases):

1. `core/validator.py` uses the stdlib `idna` codec (IDNA2003) rather than
   `idna` (IDNA2008). Adequate for typical domains; review in Phase 9 if
   unusual U-label inputs must be supported. No extra dependency added now.
2. `--timeout` now configures both the dnspython `timeout` and `lifetime`, so a
   single query and the whole resolution share the same budget. DNSSEC
   validation, custom nameservers and DoH are not supported yet.
3. `--output` and `--format` global/report options are intentionally absent
   until there is a report writer (Phase 7) and an output directory to use them.
   They are not exposed as no-op flags.
4. The interactive menu is basic; result panels and progress spinners will be
   refined once real analysis exists (Phase 6+).
5. The menu falls back to plain prompts when stdin is not a TTY; not an error.
6. `utils/helpers.py` was not created because nothing needs it yet (avoids dead code).
7. A/AAAA/TXT/MX lookups are sequential, not concurrent. Bulk mode (Phase 8)
   is where concurrency will be introduced and bounded.
8. `collect_dns_records` deliberately aborts the remaining record types after a
   timeout or resolver error and marks them `SKIPPED`; they are never reported
   as failures. If a future phase wants per-type retries, that belongs in the
   runner, not here.
9. TXT values are returned raw by the DNS layer; SPF parsing and lookup-limit
   accounting live in `modules/spf_checker.py`. DKIM/DMARC parsing is Phase 4-5
   work.
10. SPF macros (`%{i}`, `%{d}`, ...) are validated as syntax but never expanded:
    expanding them needs per-message context (`%{i}` is the sender IP), which a
    domain-only assessment does not have. `exists:` with macros is therefore
    counted as one lookup and reported verbatim.
11. The SPF lookup counter follows `include` and `redirect` only. `a`, `mx`,
    `ptr` and `exists` are counted as one lookup each but not resolved, because
    their targets do not change the term count. This is the RFC 7208 number a
    receiver would reach, but not a full evaluation.
12. `exp=` targets are not fetched, `ptr` is not resolved, and SPF is not
    checked for the 10-lookup limit across *multiple* policies (that cannot
    happen: multiple records are already a permerror). No scoring, no
    recommendations: those are Phase 6.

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
| DNS confined to `modules/dns_lookup.py` | Only this module imports dnspython. Checkers and the CLI see typed exceptions and plain tuples, so resolver errors are translated once and can be tested without a network. |
| Resolver injected through the constructor | `DNSResolver(settings, resolver=...)` lets tests pass a mock instead of patching globals; the production path still builds a real `dns.resolver.Resolver`. |
| Lookup failures stored in results, not raised | A timed-out TXT query must not hide the A/AAAA/MX answers. Exceptions remain for the single-query API; the collection API converts them to `LookupStatus` values. |
| `LookupStatus` separate from `CheckStatus` | A missing AAAA record is a factual `NO_ANSWER`, not a security `FAIL`; scoring semantics arrive in Phase 6 and must not be conflated with spreadsheet facts. |
| NXDOMAIN and timeout treated differently by the CLI | NXDOMAIN is definitive (exit 1, the domain cannot receive mail); a timeout is inconclusive (exit 0, results marked incomplete). Conflating them would report operator-side network problems as broken domains. |
| TXT character-strings joined before decoding | RFC 7208 (SPF) and long DKIM keys rely on this; returning the raw chunks would make Phase 3-4 parsers wrong. |
| Record cap of 100 with a warning log | Bounds memory and terminal output against hostile zones without silently discarding data. |
| SPF lookup counting follows `include`/`redirect` with a shared budget | This is the only way to detect the real RFC 7208 permerror: a top-level record with one include can still exceed 10 lookups. The budget also bounds the DNS queries, so a crafted include chain cannot amplify one assessment into unbounded traffic. |
| Cycle detection via a visited set in addition to the budget | Two domains that include each other would otherwise recurse until the counter stops them, wasting the whole budget on one loop; the loop is reported instead. |
| SPF syntax errors are `SPFResult.errors`, not exceptions | A published-but-broken record is a finding about the domain, not a failure of MailSentry; the CLI must show it, and later phases must be able to score it. |
| `SPFResult.status` (lookup) separated from `errors` (record health) | A malformed record is still a successful DNS answer (`OK`) carrying a permerror. Collapsing the two would make "DNS worked, policy is broken" indistinguishable from "DNS failed". |
| Effective `all` qualifier follows `redirect` | `v=spf1 redirect=example.net` is a complete policy; reporting "no all mechanism" for it was factually wrong for receivers and would mislead the Phase 6 score. |
| SPF macros accepted as syntax, never expanded | Real-world records use them (`exists:%{i}...`); rejecting them produced false "malformed record" findings. Expanding them needs message context the tool does not have. |
| TXT set from the DNS table passed into the SPF checker | Avoids a second identical TXT query per assessment, and keeps one DNS failure from being reported twice in different words. |
| `DomainChecks` dataclass instead of a growing tuple | One resolver pass now returns DNS, MX and SPF; a named shape keeps the CLI seam readable and testable as more checkers arrive. |
| README and this file are updated in the same task as the code | The project is a portfolio piece read by reviewers; a stale README that promises or omits features undermines it more than a missing feature. Documented output is copied from an actual CLI run, never hand-written. |
| No scoring in the SPF module | `+all` is valid syntax with zero protective value. Reporting it as a warning and leaving points to Phase 6 keeps facts and judgement separate, as the scoring rules require. |

## 10. Pending Tasks

Phase 4 and beyond (in order):

1. **Phase 4** — `modules/dkim_checker.py` + `--selectors` + `tests/test_dkim.py`
   (`NOT_CONFIRMED` for missing selectors, malformed `p=`).
2. **Phase 5** — `modules/dmarc_checker.py` + `tests/test_dmarc.py`.
3. **Phase 6** — `core/analyzer.py`, `core/scoring.py`, `core/recommendations.py`,
   `core/runner.py`, `docs/scoring_methodology.md`, `tests/test_scoring.py`.
4. **Phase 7** — `reports/pdf_report.py`, `json_report.py`, `csv_report.py`, `--format`, `--output`.
5. **Phase 8** — `storage/database.py`, `history` command, `bulk` command with controlled concurrency.
6. **Phase 9** — full test pass, coverage, Ruff clean, security review, README/docs polish.
7. **Phase 10** — release: sample reports, screenshots, tag `v1.0`.

Also pending: `utils/helpers.py` once shared helpers are genuinely needed;
`tests` for report generation and database operations (Phases 7–8); and CI
configuration (optional, release phase).

## 11. Exact Next Step

**Task: Phase 4 — DKIM selector checks (start here on resume).**

- **File to work on:** `modules/dkim_checker.py` (new), `tests/test_dkim.py`
  (new). Add `DKIMSelectorResult` / `DKIMResult` models to `core/models.py` and
  a `render_dkim` helper to `cli/display.py`.
- **What to implement:** `check_dkim(resolver, domain, selectors=...)` that
  queries `selector._domainkey.<domain>` TXT via `DNSResolver.resolve_txt`
  (never import dnspython), parses the `v=DKIM1; k=; p=; h=; s=; t=` tag list,
  and reports per selector: record found and parseable; record missing
  (`NOT_CONFIRMED` - never "DKIM disabled", because selectors cannot be
  enumerated); `p=` empty (key revoked); malformed tag list or unsupported key
  type. Validate the `p=` value as base64 and report the decoded key size, but
  do not claim to verify signatures.
- **CLI:** add `--selectors google,selector1` to `check` and `domain`; default to
  no selectors (report `SKIPPED` for each, with a note explaining why), and wire
  the result into `DomainChecks` the same way SPF is wired (`_collect_dns`).
- **What NOT to do yet:** no scoring, no recommendations, no reports, no
  signature verification. Do not modify `modules/dns_lookup.py` or
  `modules/spf_checker.py` semantics.
- **Prerequisites:** Phase 2 DNS layer and Phase 3 patterns (mocked resolver,
  per-checker errors in the result); reuse `AppSettings` and `LookupStatus`.
- **Expected result:** `domain example.com --selectors google` shows a DKIM
  table with one row per selector, and a missing selector reads
  `NOT_CONFIRMED`, not a failure.
- **How to test:** `tests/test_dkim.py` must cover a valid record with a public
  key, a missing selector (`NOT_CONFIRMED`), a revoked key (`p=`), malformed
  tags/keys, a TXT timeout, and query-name construction. No network in unit
  tests. Run `pytest tests/test_dkim.py -q`, then full `pytest -q` and
  `ruff check .`.
- **Then:** update this file (sections 3, 4, 5, 6, 7, 8, 9, 10, 11, 12).

## 12. Last Updated

**2026-12-04** — README brought in line with Phases 1–3: capability table,
network-use note (read-only DNS for `domain`), real `domain example.com` output
captured from the CLI, SPF semantics note, test count 53 → 124. Added the
standing rule above (update this file and README with every change).

**2026-12-04** — Phase 3 (SPF) completed: `modules/spf_checker.py` with a
bounded parser/evaluator, `SPFMechanism`/`SPFResult` models, `render_spf` and
`DomainChecks` wiring (one resolver pass, TXT reused), 124 tests passing (all
DNS mocked), Ruff clean. Two live-testing bugs fixed (macro syntax, redirect
`all`).
