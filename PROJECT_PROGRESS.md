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
**Phase 4 — DKIM: COMPLETE (2026-12-07).**
**Phase 5 — DMARC: COMPLETE (2026-12-07).**
**Phase 6 — Analyzer, scoring and recommendations: NEXT (not started).**

Phase progress: `▰▰▰▰▰▱▱▱▱▱` 5 / 10 (50%)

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

Phase 4 deliverables:

1. New models in `core/models.py`: `DKIMSelectorResult` (selector, query name,
   DNS `status`, raw `record`, ordered `tags`, `key_type`, `key_bits`,
   `revoked`, `errors`, `warnings`, `error`, plus `is_usable` and `tag()`), and
   `DKIMResult` (requested `selectors`, per-selector `results`, truncation
   `error`, plus `confirmed` / `not_confirmed`). Added
   `DKIM_SUPPORTED_KEY_TYPES = {rsa, ed25519}`.
2. `modules/dkim_checker.py`: `check_dkim(resolver, domain, selectors)` queries
   `<selector>._domainkey.<domain>` through `DNSResolver.resolve_txt` (never
   imports dnspython), validates the selector label before querying, and
   reports a missing selector (`NO_ANSWER`/`NXDOMAIN`) as NOT_CONFIRMED in the
   UI - never "DKIM disabled". Parses the `v/k/h/p/s/t/n` tag list with
   duplicate and malformed-tag detection, validates `p=` as base64 and decodes
   the key: DER modulus size for RSA (SubjectPublicKeyInfo, with a PKCS#1
   fallback) and a 32-byte check for ed25519. A revoked key (`p=` empty) is
   flagged separately from a broken record. Warns on SHA-1 in `h=`, `t=y`,
   `s=` without email, unknown tags, a missing `v=DKIM1`, an out-of-order
   version tag and RSA keys below 2048 bits; rejects keys below 1024 bits.
   Selectors are deduplicated before querying and capped at
   `MAX_SELECTORS = 20` per assessment (truncation reported, never silent).
3. `cli.display.render_dkim` renders one row per selector (verdict, decoded
   key type and size, query name), prints per-selector errors/warnings, and
   states that NOT_CONFIRMED does not mean "disabled" and that MailSentry does
   not verify signatures.
4. CLI: `check` and `domain` accept `--selectors google,selector1` (duplicates
   are removed, an empty value is a usage error); `DomainChecks` carries an
   optional `dkim` field; `_collect_dns` always builds a `DKIMResult`, so no
   selectors prints a "NOT TESTED" panel explaining why. Menu option 2 label
   now includes DKIM.
5. Tests: `tests/test_dkim.py` (26 tests) with mocked TXT lookups and real
   DER-encoded RSA fixtures; `tests/test_cli.py` extended for the DKIM table,
   selector forwarding/deduplication, the empty-value usage error, the "not
   tested" panel and the offline `DomainChecks` stub.
6. Live read-only checks: `github.com --selectors google` -> CONFIRMED
   `rsa (2048-bit)` through a SendGrid CNAME; `google.com` selectors `google`
   and `selector1` -> NOT_CONFIRMED (neither name resolves any more);
   `example.com --selectors google` -> REVOKED (`v=DKIM1; p=`), exercising the
   empty-key path. These runs found one display bug, recorded under section 8.

Phase 5 deliverables:

1. New models in `core/models.py`: `DMARCResult` (DNS `status`, single/duplicate
   `records`, parsed `tags`, `policy`, `subdomain_policy`, `pct`, `rua`, `ruf`,
   `adkim`, `aspf`, `fo`, `rf`, `ri`, errors/warnings, DNS `error`; plus
   `record`, `effective_subdomain_policy`, `effective_pct`, `is_valid` and
   `tag()`) and the constants `DMARC_POLICIES`, `DMARC_ALIGNMENT_MODES`,
   `DMARC_FAILURE_OPTIONS`, `DMARC_REPORT_FORMATS`.
2. `modules/dmarc_checker.py`: `check_dmarc(resolver, domain)` queries
   `_dmarc.<domain>` TXT through `DNSResolver.resolve_txt` (never imports
   dnspython). A missing record is `NO_ANSWER`/`NOT_FOUND`, a finding rather
   than a tool error. Records carrying a `v=DMARCn` tag are selected; more than
   one record is an error because receivers ignore DMARC in that state. The
   version must come first and be `DMARC1` (case-insensitive, whitespace
   tolerated). Parses and validates `p`, `sp`, `pct`, `rua`, `ruf`, `adkim`,
   `aspf`, `fo`, `rf`, `ri`: policy values, the 0-100 percentage, relaxed/strict
   alignment, `mailto:` report URIs, colon-separated failure options and report
   formats, and a positive report interval. Unknown tags are ignored with a
   warning; malformed chunks and duplicate tags are errors. The effective
   subdomain policy falls back from `sp` to `p` (RFC 7489), and `pct` falls back
   to 100. Warnings cover `p=none` (explicitly noting it can be a deliberate
   monitoring step), `pct` below 100, a missing `rua`, and `sp=none` bypassing a
   stronger parent policy. Nothing is fetched or mailed; record parsing is
   capped at 4096 characters.
3. `cli.display.render_dmarc` renders the verdict, record, policy, effective
   subdomain policy (showing whether it came from `sp` or `p`), `pct`, report
   URIs, alignment with RFC defaults made explicit, `fo`/`rf`/`ri`, then the
   errors/warnings and a read-only note.
4. CLI: `DomainChecks.dmarc`; `_collect_dns` always runs exactly one
   `check_dmarc` after DNS/MX/SPF/DKIM; `check` and `domain` render DMARC after
   DKIM; menu option 2 includes DMARC; the temporary "DMARC analysis is added
   in Phase 5" notes are removed.
5. Tests: `tests/test_dmarc.py` (49 tests) with mocked TXT lookups covering
   every parsed tag, percentage bounds, alignment values, report URIs and
   formats, `sp` fallback, duplicate records, version position and unsupported
   versions, malformed/duplicate tags, NXDOMAIN, timeout, resolver error and the
   no-record path; `tests/test_cli.py` extended (26 tests) for DMARC rendering,
   the missing-record finding, the `p=none` warning, `check` rendering and the
   menu label.
6. Live read-only checks: `google.com` `p=reject` with `rua`; `github.com`
   `p=quarantine`, `sp=reject`, `pct=100`, `rua`/`ruf`/`fo=1`; `iana.org`
   `p=none` (monitoring warning); `example.com` and `example.org` `p=reject`,
   `sp=reject`, strict alignment, no `rua` (warning); `neverssl.com`
   `NO_ANSWER`; a nonexistent domain also shows DMARC `NOT_FOUND`. No Phase 5
   bugs were found.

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

Files created/modified in Phase 4:

- `modules/dkim_checker.py`, `tests/test_dkim.py` (new)
- `core/models.py` (DKIM models + supported key-type constant)
- `cli/display.py` (`render_dkim`, verdict and key cells)
- `cli/commands.py` (`--selectors`, `DomainChecks.dkim`, `_collect_dns`, menu label)
- `tests/test_cli.py` (DKIM rendering and selector-option tests)

Files created/modified in Phase 5:

- `modules/dmarc_checker.py`, `tests/test_dmarc.py` (new)
- `core/models.py` (DMARC model + policy/alignment/option constants)
- `cli/display.py` (`render_dmarc`)
- `cli/commands.py` (`DomainChecks.dmarc`, DMARC collection/rendering, menu
  label, stale Phase 5 notes removed)
- `tests/test_cli.py` (DMARC rendering/finding/warning tests)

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
│   ├── spf_checker.py
│   ├── dkim_checker.py
│   └── dmarc_checker.py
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
│   ├── test_spf.py
│   ├── test_dkim.py
│   └── test_dmarc.py
├── output/
│   └── .gitkeep
└── docs/
    └── architecture.md
```

Not created yet (deliberate, no placeholder modules): `core/analyzer.py`,
`core/scoring.py`, `core/recommendations.py`, `core/runner.py`,
`reports/pdf_report.py`, `reports/json_report.py`,
`reports/csv_report.py`, `storage/database.py`, `utils/helpers.py`,
`docs/scoring_methodology.md`.

## 6. Implemented Features

| Module | Current behaviour |
| --- | --- |
| `mailsentry.py` | Entry point; calls `cli.commands.app()`. Works as `python mailsentry.py`. |
| `cli.banner` | Builds a cyan Rich panel with ASCII art, tagline, version and author. |
| `cli.display` | `console`, message helpers, status colour mapping, `render_email_validation`, `render_domain_validation`, `render_dns_records` (A/AAAA/TXT table with per-type status), `render_mx_records` (priority, host, addresses; null MX and RFC 7505 warning), `render_spf` (validity, record, mechanisms, effective `all`, lookup usage, errors/warnings), `render_dkim` (one row per selector with verdict, decoded key size and query name; prints per-selector findings and explains NOT_CONFIRMED), `render_dmarc` (verdict, record, effective policy and subdomain policy, pct, report URIs, alignment with defaults made explicit, fo/rf/ri, findings and a read-only note), `error_boundary` (MailSentryError → exit 1, KeyboardInterrupt → 130, unexpected → logged + exit 1). |
| `cli.commands` | Typer app; global options `--version/-V`, `--timeout/-t` (1–60 s), `--quiet/-q`, `--verbose/-v`, `--help`; commands `check EMAIL` (syntax + DNS/MX/SPF/DKIM/DMARC) and `domain DOMAIN` (validation + DNS/MX/SPF/DKIM/DMARC), both with `--selectors google,selector1`; `DomainChecks` dataclass and `_collect_dns` perform one resolver pass, reuse the TXT set for SPF and always query `_dmarc.<domain>` once; interactive menu with 5 entries where options 1 and 2 are live and unimplemented entries state their target phase and refuse politely. `domain` exits 1 on NXDOMAIN, 0 on timeout (reported as incomplete). |
| `core.models` | `CheckStatus` (StrEnum: PASS/WARNING/FAIL/INFO/UNKNOWN), `LookupStatus` (OK/NO_ANSWER/NOT_FOUND/TIMEOUT/ERROR/SKIPPED), `AppSettings` (frozen), `EmailValidationResult`, `DomainValidationResult`, `DNSRecordSet`, `MXRecord`, `MXRecordSet`, `SPFMechanism`, `SPFResult`, `DKIMSelectorResult`, `DKIMResult`, `DMARCResult`, `SPF_LOOKUP_LIMIT = 10`, `DKIM_SUPPORTED_KEY_TYPES`, `DMARC_POLICIES`, `DMARC_ALIGNMENT_MODES`, `DMARC_FAILURE_OPTIONS`, `DMARC_REPORT_FORMATS`. |
| `core.validator` | `normalize_domain` (lowercase, trailing dot, IDN→punycode + Unicode form, label rules, ≥2 labels, rejects IP literals, length limits), `validate_email_address` (offline via email-validator with `check_deliverability=False`), `validate_domain`. Returns result objects, does not raise for bad user input. |
| `core.exceptions` | `MailSentryError`, `InputValidationError`, `ConfigurationError`, `DNSLookupError` (+ subclasses `DNSTimeoutError`, `NXDomainError`, `NoAnswerError`). |
| `modules.dns_lookup` | `DNSResolver` over `dns.resolver.Resolver`, using `AppSettings.timeout` for both `timeout` and `lifetime`; `resolve_a/aaaa/txt/mx`; dnspython errors mapped to typed exceptions; TXT character-strings joined and decoded with `errors="replace"`; answers capped at `MAX_RECORDS = 100`. `collect_dns_records` returns one `DNSRecordSet` per type, keeps per-type failures in the result, stops after NXDOMAIN/timeout/resolver error and marks the rest `SKIPPED`. |
| `modules.mx_checker` | `check_mx` sorts by (priority, host), flags RFC 7505 null MX, reports a domain without MX as `NO_ANSWER`, resolves A/AAAA for each exchanger (partial failures kept as a per-record error), and supports `resolve_hosts=False`. No scoring: meaning is Phase 6. |
| `modules.spf_checker` | `check_spf` selects `v=spf1` TXT records (case-insensitive, boundary-checked), reports a missing record (`NO_ANSWER`) or several records as permerror, parses mechanisms/modifiers into `SPFMechanism` (qualifier defaults to `+`, `a`/`mx`/`ptr` prefix lengths, `ip4`/`ip6` validated with `ipaddress`, RFC 7208 macros accepted as syntax), and enforces the lookup budget of 10 while following `include` and `redirect` with cycle detection. Reports the effective `all` qualifier, and warns on `+all`/`?all`/`~all`, missing `all`, unreachable terms after `all`, duplicate `all` and deprecated `ptr`. |
| `modules.dkim_checker` | `check_dkim` queries `<selector>._domainkey.<domain>` TXT for user-supplied selectors only (no enumeration), validates selector labels, deduplicates and caps them at 20, and reports each result separately so one broken selector cannot hide the rest. Parses `v/k/h/p/s/t/n` tags with duplicate/malformed detection; validates and decodes `p=` (DER modulus size for RSA, 32-byte check for ed25519); distinguishes a revoked key (`p=` empty) from a malformed one; warns on SHA-1, `t=y`, non-email `s=`, unknown tags, missing/out-of-order `v=DKIM1` and RSA keys below 2048 bits; rejects keys below 1024 bits. Missing selectors are `NO_ANSWER`/`NOT_FOUND`, never a DKIM-disabled verdict. No signature verification. |
| `modules.dmarc_checker` | `check_dmarc` queries `_dmarc.<domain>` TXT (one extra query, because it is a different owner name) and reports a missing record as `NO_ANSWER`/`NOT_FOUND` with the explanation that receivers then have no handling instructions. Selects records carrying a `v=DMARCn` tag, rejects multiple records, and requires `v=DMARC1` as the first tag. Parses/validates `p`, `sp`, `pct`, `rua`, `ruf`, `adkim`, `aspf`, `fo`, `rf`, `ri`, validates report URIs as `mailto:`, ignores unknown tags with a warning, reports the effective subdomain policy (`sp` falling back to `p`) and the effective `pct` (default 100). Warns on `p=none` (monitoring can be deliberate), `pct<100`, missing `rua` and `sp=none` weakening enforcement. Never sends mail or fetches reports. |
| `utils.logger` | `configure_logging(verbose, quiet)` (idempotent handler setup, Rich stderr, DEBUG with timestamps), `get_logger(name)` returning `mailsentry.<name>`. |

CLI behaviour verified by running it, not only by tests:

- `--version` → `MailSentry 0.1.0`
- `check security@example.com` → banner + validation table + DNS Records, Mail Exchangers, SPF Policy, DKIM Selectors and DMARC Policy tables (DKIM is NOT TESTED without selectors)
- `check bad-email` → `INVALID` with reason, exit code 1, no DNS query
- `domain example.com` → validation + DNS/MX/SPF/DKIM/DMARC tables; NXDOMAIN input exits 1; timeout prints `TIMEOUT` and exits 0
- `domain example.org --selectors "bad selector"` → DKIM `SKIPPED` with a selector-label error and no query sent
- live `domain google.com` → `v=spf1 include:_spf.google.com ~all`, `~all (softfail)` warning, 1/10 lookups; `domain github.com` → 10/10 lookups (at the RFC limit) and valid; `domain iana.org` → `redirect=icann.org`, effective `-all` reported instead of a false "no all mechanism"
- interactive menu → option 1 validates an address, option 2 analyzes a domain, options 3/4 state their phase, option 5 exits
- `--quiet` suppresses the banner
- live `domain github.com --selectors google` → DKIM `CONFIRMED`, `rsa (2048-bit)` (key served through a SendGrid CNAME)
- live `domain google.com --selectors google,selector1` → both `NOT_CONFIRMED`
- live `domain example.com --selectors google` → `REVOKED` (`v=DKIM1; p=`)
- live `domain example.com` without `--selectors` → `DKIM Selectors ... NOT TESTED` with the explanation
- live `domain google.com --selectors google` → DMARC `VALID`, `p=reject`, `rua` shown
- live `domain github.com` → DMARC `VALID`, `p=quarantine`, `sp=reject`, `pct=100`, `ruf` and `fo=1`
- live `domain iana.org` → DMARC `VALID`, `p=none` with the monitoring-only warning
- live `domain example.com` / `example.org` → DMARC `VALID`, `p=reject`, strict alignment, no-`rua` warning
- live `domain neverssl.com` → DMARC `NO_ANSWER` with the "No DMARC record" finding

## 7. Testing Status

Executed on 2026-12-07 (last run, after Phase 5):

```
$ .venv/bin/python -m pytest -q
208 passed in 0.68s
```

| Metric | Value |
| --- | --- |
| Tests written | 208 |
| Tests executed | 208 |
| Tests passed | 208 |
| Tests failed | 0 |
| Skipped | 0 |
| Network required | none (DNS is mocked everywhere) |

Coverage of Phase 1–3 scope:

- `tests/test_validator.py` (40 tests) — valid/invalid email addresses, part extraction, IDN→punycode, lowercase normalization, malformed input (empty, `@domain`, `user@`, double `@`, spaces, single-label, leading hyphen, empty label, IP address, over-length), `normalize_domain` (trailing dot, whitespace, IDN, invalid labels, numeric TLD, 64-char label, >253 chars), `validate_domain` fields (labels, TLD, IDN flag).
- `tests/test_cli.py` (26 tests) — `--help`, `--version`, `check` valid/invalid/quiet, DNS/MX/SPF/DKIM/DMARC tables rendered, NXDOMAIN exits 1, timeout exits 0, `domain` normalization/invalid, mutually exclusive `--quiet --verbose`, bounded `--timeout`, interactive menu exit/validation/domain analysis/unavailable option/invalid choice/label, selector forwarding/deduplication, empty `--selectors` as a usage error, the "not tested" DKIM panel, DMARC rendering on both commands, the missing-record finding and the `p=none` warning.
- `tests/test_dns.py` (21 tests) — timeout propagation to the backend resolver, A/AAAA parsing, TXT multi-string joining and undecodable-byte replacement, record cap, MX parsing (including null MX), translation of NXDOMAIN / NoAnswer / Timeout / LifetimeTimeout / NoNameservers / generic DNSException, unsupported type rejection, and `collect_dns_records` success, missing type, NXDOMAIN, timeout with `SKIPPED`, and generic error paths.
- `tests/test_mx.py` (10 tests) — priority/host ordering, exchanger address enrichment, null MX (alone and mixed), missing MX as `NO_ANSWER`, NXDOMAIN, timeout, generic error, unresolvable exchanger kept with error, partial A/AAAA failure, `resolve_hosts=False`.
- `tests/test_spf.py` (36 tests) — record selection from mixed TXT values, mechanism/qualifier parsing (default `+`, `ip4`/`ip6` address and prefix, macros in `exists`), duplicate SPF records, missing SPF (`NO_ANSWER`), NXDOMAIN, timeout, prefetched-vs-live TXT sets, `+all`/`?all`/`~all` warnings, `-all` producing none, missing `all`, terms after `all`, duplicate `all`, deprecated `ptr`, eight malformed-record cases, the `MAX_TERMS` cap, exactly-10 vs 11 lookups, include/redirect counting, include expansion and permerror when an include has no record, inconclusive include timeout, loop detection, redirect-provided `all`, and a 50-deep chain proving queries stop inside the budget.
- `tests/test_dkim.py` (26 tests) — valid RSA record (real DER fixture, 2048-bit), missing selector as NOT_CONFIRMED, NXDOMAIN, TXT without a key record, revoked `p=`, timeout, generic resolver error, invalid selector rejected without a query, duplicate-selector deduplication, the selector cap, no-selectors "not tested", multiple key records, ed25519 size and length rejection, seven malformed-record cases, missing/out-of-order `v=DKIM1`, SHA-1 warning, 1024-bit warning vs 512-bit rejection, and `t=y`/unknown-tag warnings.
- `tests/test_dmarc.py` (49 tests) — a full valid reject policy with every tag, missing record, NXDOMAIN, empty/dirrelevant TXT, timeout, resolver error, `p=none`/`quarantine`/`reject`, `sp` fallback and explicit `sp`, invalid/weak `sp`, missing/invalid `p`, `pct` bounds and default, `pct<100` warning, multiple `mailto:` URIs, non-mailto/empty `rua`, `ruf`, alignment values, `fo`/`rf`/`ri` validation, unknown tags, missing `rua`, duplicate records, `v` position and unsupported version, case-insensitivity, whitespace tolerance, malformed and duplicate tags, and a record without `v=` not being treated as DMARC.

Lint: `ruff check .` → "All checks passed". Format: `ruff format --check .` →
28 files already formatted (the two new files were formatted once with Ruff).

Live checks (real DNS, run manually, not part of the unit suite): `google.com`
(1/10 lookups, `~all`), `github.com` (10/10 lookups, exactly at the limit),
`iana.org` (redirect ending in `-all`), `example.com` (0 lookups, `-all`).
DKIM checks: `github.com --selectors google` → CONFIRMED `rsa (2048-bit)` via a
SendGrid CNAME; `google.com --selectors google,selector1` → both NOT_CONFIRMED;
`example.com --selectors google` → REVOKED. These runs found and fixed the bugs
recorded under section 8.
DMARC checks: `google.com` → `p=reject`; `github.com` → `p=quarantine`,
`sp=reject`, `pct=100`, `rua`/`ruf`/`fo=1`; `iana.org` → `p=none` with the
monitoring warning; `example.com`/`example.org` → `p=reject`, strict alignment,
no `rua`; `neverssl.com` → `NO_ANSWER`. A nonexistent domain shows DMARC
`NOT_FOUND` alongside the other checks.

Bug found and fixed during Phase 1 testing (recorded because it changed behaviour):
the email path passed only `validated.ascii_domain` into `normalize_domain`, so
`unicode_domain` came back as punycode. Fixed by passing `validated.domain` (the
Unicode form) and letting `normalize_domain` derive the ASCII form.

Not yet run: `pytest --cov` coverage report; no tests exist yet for
scoring/reports/database.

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

Bugs found and fixed during Phase 4 (recorded because they changed behaviour):

1. The DKIM key column showed `rsa` for a revoked record (`v=DKIM1; p=`),
   although no key was decoded: the `k=` default is RSA, so the type was known
   but the key was not. The column now shows a key type and size only when a
   key was actually decoded. Found by a live `example.com --selectors google`
   run.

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
   accounting live in `modules/spf_checker.py`, DKIM parsing in
   `modules/dkim_checker.py`. DMARC parsing lives in
   `modules/dmarc_checker.py`.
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
13. DKIM is checked only for selectors the user supplies. There is no selector
    discovery and no attempt to guess common names: NOT_CONFIRMED is the
    documented way to say "this selector was not found".
14. DKIM signatures are never verified. MailSentry checks published key
    records only; it has no message to verify and no private key.
15. Key size is derived locally from the decoded key: the DER modulus for RSA
    (SubjectPublicKeyInfo, PKCS#1 fallback) and the 32-byte length for ed25519.
    Other algorithms are reported as unsupported rather than guessed at.
16. DKIM selector checks are sequential and capped at 20 per assessment. A
    selector whose name resolves through a CNAME is followed by the resolver,
    so the key can live at another provider while the result stays attributed
    to the selector name the user supplied.
17. No scoring, recommendations or reports include DKIM yet: Phase 6 wires the
    result into the assessment, Phase 7 turns it into report output.
18. DMARC is read only for the exact domain queried. RFC 7489 lets a subdomain
    without its own record inherit the organizational domain's policy; MailSentry
    does not yet walk up to the organizational domain, so such a subdomain shows
    `NO_ANSWER` rather than the inherited policy. Deliberately deferred; a
    candidate for the Phase 6 analyzer.
19. `rua=`/`ruf=` destinations are validated as `mailto:` URIs but are never
    fetched, and aggregate/forensic report XML is not parsed. MailSentry sends
    no mail and makes no outbound connections beyond DNS.
20. DMARC alignment (`adkim`/`aspf`) is reported, not evaluated: evaluating it
    needs a signed message and its From domain, which a domain-only assessment
    does not have.
21. `pct` is reported as published. MailSentry does not model receiver sampling
    or predict how many messages are affected.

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
| `DomainChecks` dataclass instead of a growing tuple | One resolver pass now returns DNS, MX, SPF, DKIM and DMARC; a named shape keeps the CLI seam readable and testable as more checkers arrive. |
| README and this file are updated in the same task as the code | The project is a portfolio piece read by reviewers; a stale README that promises or omits features undermines it more than a missing feature. Documented output is copied from an actual CLI run, never hand-written. |
| No scoring in the SPF module | `+all` is valid syntax with zero protective value. Reporting it as a warning and leaving points to Phase 6 keeps facts and judgement separate, as the scoring rules require. |
| DKIM selectors are never guessed or enumerated | DNS has no selector index, so any list of "common selectors" would be a guess. Reporting a guess as a finding is worse than reporting NOT_CONFIRMED for the selectors the user actually named. |
| DKIM `NOT_CONFIRMED` is separate from `FAIL` | A selector that was not found is unknown coverage, not proof that the domain does not sign mail. The scoring engine must be able to tell those apart (Phase 6). |
| Revoked keys get their own `revoked` flag | `p=` empty is a deliberate RFC 6376 state, not a malformed record. Keeping it separate lets the display and later scoring distinguish "key rotated out" from "record broken". |
| Tiny in-house DER reader instead of a crypto dependency | Only the RSA modulus length is needed, so ~40 lines of TLV parsing avoids adding `cryptography` or `pyasn1` to a read-only assessment tool. Invalid DER is reported as a malformed key, never trusted. |
| Per-assessment selector cap of 20 | Each selector costs one TXT query; an unbounded user list (or a Phase 8 bulk import) could amplify one assessment into thousands of requests. The truncation is reported, not silent. |
| DKIM key type/size shown only when a key was decoded | A revoked record still has a default `k=rsa`, so showing "rsa" implied a key existed. The display now reports what was actually learned, matching the project's honesty rule. |
| Missing DMARC record is a finding, not an error | Many domains genuinely publish no DMARC; that is exactly what the assessment should report. `NO_ANSWER` with an explanation keeps the CLI exit code and the future score meaningful, unlike raising. |
| DMARC effective subdomain policy is computed, not just echoed | Most records omit `sp`, and receivers then apply `p` to subdomains. Reporting only the raw tags would hide the effective policy, which is what a reader needs. |
| `p=none` is a warning, not a failure | A monitoring-only policy is a common, deliberate first deployment step. Calling it broken would be wrong; the warning states that it does not block spoofing so Phase 6 can price it. |
| Version position and duplicate records are errors | Receivers ignore a DMARC record whose `v=` is not first and ignore DMARC entirely when several records exist. Treating those as cosmetic warnings would overstate the policy in force. |
| Report URIs validated but never fetched | `rua`/`ruf` can point anywhere; fetching them would turn a read-only assessment into outbound traffic to third parties. Syntax validation is enough for a config review. |
| DMARC always costs exactly one extra TXT query | `_dmarc.<domain>` is a different owner name from the domain's own TXT records, so the set already collected for the DNS table cannot be reused. One bounded query per assessment is cheap and predictable. |
| No organizational-domain fallback in Phase 5 | Walking up labels changes which policy is reported and needs its own rules (public-suffix aware). Reporting the exact name queried is honest and keeps Phase 5 bounded; the limitation is documented and can be added with the analyzer. |

## 10. Pending Tasks

Phase 6 and beyond (in order):

1. **Phase 6** — `core/analyzer.py`, `core/scoring.py`, `core/recommendations.py`,
   `core/runner.py`, `docs/scoring_methodology.md`, `tests/test_scoring.py`.
2. **Phase 7** — `reports/pdf_report.py`, `json_report.py`, `csv_report.py`, `--format`, `--output`.
3. **Phase 8** — `storage/database.py`, `history` command, `bulk` command with controlled concurrency.
4. **Phase 9** — full test pass, coverage, Ruff clean, security review, README/docs polish.
5. **Phase 10** — release: sample reports, screenshots, tag `v1.0`.

Also pending: `utils/helpers.py` once shared helpers are genuinely needed;
`tests` for report generation and database operations (Phases 7–8); and CI
configuration (optional, release phase).

## 11. Exact Next Step

**Task: Phase 6 — unified analyzer, scoring and recommendations (start here on resume).**

- **Files to work on:** `core/analyzer.py`, `core/scoring.py`,
  `core/recommendations.py`, `core/runner.py`, `docs/scoring_methodology.md`
  and `tests/test_scoring.py` (new); wire the result into `cli/display.py` and
  `cli/commands.py`.
- **What to implement:** one assessment object that turns the existing
  `DomainChecks` (DNS, MX, SPF, DKIM, DMARC) into a list of findings with
  `CheckStatus` and a human reason. Score 0-100 with documented, deterministic
  weights: the score must be reproducible, explainable per component, and must
  never count `UNKNOWN`/`NOT TESTED` as a failure (DKIM without selectors and a
  DNS timeout are coverage gaps, not bad configuration). Add prioritized
  remediation text per finding. `core/runner.py` exposes the one orchestration
  call that CLI, reports (Phase 7) and bulk mode (Phase 8) can share.
- **CLI:** render a score summary and breakdown after the existing tables; no
  new flags and no change to the meaning of existing checks. Reports/output
  flags stay in Phase 7.
- **What NOT to do yet:** no report writers, no database/history, no bulk mode,
  no signature verification, no message-level SPF/DKIM alignment, and no extra
  network traffic beyond the existing checkers.
- **Prerequisites:** Phases 2-5 result models, the `LookupStatus` vs
  `CheckStatus` split, and the deliberate "findings are stored, not raised"
  pattern.
- **Expected result:** `domain example.com` shows a total score with a
  component breakdown; a missing DMARC record visibly lowers the score while
  untested DKIM does not silently count as a failure; each weakened finding
  has a remediation line.
- **How to test:** unit-test score boundaries, determinism, `UNKNOWN`
  exclusion, component weights and recommendation mapping with constructed
  results (no network); extend the offline CLI stub for the score panel. Run
  `pytest tests/test_scoring.py -q`, then full `pytest -q`, `ruff check .` and
  `ruff format --check .`.
- **Then:** update this file (sections 3-12) and README in the same task, then
  start Phase 7 (PDF/JSON/CSV reports, `--format`, `--output`).

## 12. Last Updated

**2026-12-07** — Phase 5 (DMARC) completed: `modules/dmarc_checker.py` with
`_dmarc.<domain>` lookup, `v/p/sp/pct/rua/ruf/adkim/aspf/fo/rf/ri` parsing and
validation, effective subdomain-policy fallback, missing/duplicate record
handling and monitoring-only warnings; `DMARCResult` model, `render_dmarc`,
`DomainChecks.dmarc`, one extra TXT query per assessment, 49 new DMARC tests and
5 new CLI tests (208 total passing), Ruff check and format clean. Live checks
covered `google.com` (`p=reject`), `github.com` (`p=quarantine`/`sp=reject`),
`iana.org` (`p=none`), `example.com`/`example.org` (strict, no `rua`) and
`neverssl.com` (no DMARC record). No Phase 5 bugs were found. README updated in
the same task.

**2026-12-07** — Phase 4 (DKIM) completed: `modules/dkim_checker.py` with
selector validation, tag parsing, base64/DER key inspection, revoked-key
handling and a 20-selector cap; `DKIMSelectorResult`/`DKIMResult` models,
`render_dkim`, `--selectors` on `check`/`domain`, 26 new DKIM tests (154 total
passing) and Ruff clean. Live checks against `github.com`, `google.com` and
`example.com` found and fixed one display bug (a revoked key showed a key
size). README updated in the same task.

**2026-12-04** — README brought in line with Phases 1–3: capability table,
network-use note (read-only DNS for `domain`), real `domain example.com` output
captured from the CLI, SPF semantics note, test count 53 → 124. Added the
standing rule above (update this file and README with every change).

**2026-12-04** — Phase 3 (SPF) completed: `modules/spf_checker.py` with a
bounded parser/evaluator, `SPFMechanism`/`SPFResult` models, `render_spf` and
`DomainChecks` wiring (one resolver pass, TXT reused), 124 tests passing (all
DNS mocked), Ruff clean. Two live-testing bugs fixed (macro syntax, redirect
`all`).
