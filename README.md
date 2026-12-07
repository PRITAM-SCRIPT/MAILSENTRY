# MailSentry

**Email Security Assessment Tool** — a modular Python CLI that checks email address syntax and domain-level email security configuration (DNS, MX, SPF, DKIM, DMARC), classifies findings, scores posture and produces assessment reports.

Developed by **Pritam Waghoskar** · Python 3.11+ · CLI · Kali Linux / Linux

> **Status: Phase 5 of 10 complete.** Syntax validation, DNS/MX lookup, SPF policy analysis, DKIM selector checks and DMARC policy analysis work today. Scoring, reporting, history and bulk mode are still being built. This README is updated at every phase and only claims implemented features.

Phase progress: `▰▰▰▰▰▱▱▱▱▱` 5 / 10 (50%)

---

## What works today (v0.1.0)

| Capability | State |
| --- | --- |
| Interactive menu and banner | Implemented |
| `check` — email syntax validation, part extraction, domain normalization | Implemented |
| `domain` — domain validation and DNS/MX/SPF/DKIM/DMARC assessment | Implemented |
| A / AAAA / TXT record overview | Implemented |
| MX lookup, null-MX detection, host resolution | Implemented |
| SPF parsing, bounded include/redirect walk, lookup-limit reporting | Implemented |
| DKIM selector checks via `--selectors` (RSA/ed25519 keys, revoked keys) | Implemented |
| DMARC policy parsing, effective subdomain policy, reports and alignment | Implemented |
| Global options `--version`, `--timeout`, `--quiet`, `--verbose` | Implemented |
| Unified scoring + recommendations | Phase 6 |
| PDF / JSON / CSV reports | Phase 7 |
| SQLite history, bulk analysis | Phase 8 |

## Requirements

- Python 3.11 or newer (developed and tested on Python 3.14)
- Network access for DNS lookups (the `check` and `domain` commands)
- No API keys and no account required

## Installation

```bash
cd MailSentry
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt        # runtime dependencies
pip install -r requirements-dev.txt    # runtime + pytest + ruff
```

## Usage

```bash
# Interactive menu
python mailsentry.py

# Validate an email address and assess its domain
python mailsentry.py check security@example.com

# Validate a domain and assess DNS + MX + SPF + DMARC
python mailsentry.py domain example.com

# Add DKIM checks (selectors cannot be discovered from DNS, so name them)
python mailsentry.py domain example.com --selectors google,selector1
python mailsentry.py check security@example.com --selectors google

# Options
python mailsentry.py --version
python mailsentry.py --help
python mailsentry.py --timeout 3 --verbose domain example.com
python mailsentry.py --quiet check security@example.com
```

### Command reference

| Command | Purpose |
| --- | --- |
| `python mailsentry.py` | Interactive menu: validate an email, analyze a domain, or exit |
| `python mailsentry.py check EMAIL` | Validate the address offline, then assess its domain |
| `python mailsentry.py domain DOMAIN` | Validate the domain, then assess DNS/MX/SPF/DKIM/DMARC |
| `python mailsentry.py --version` | Print `MailSentry 0.1.0` |
| `python mailsentry.py --help` | Show commands and global options |

| Option | Applies to | Meaning |
| --- | --- | --- |
| `--timeout SECONDS` / `-t` | global | DNS timeout, 1–60 s (default 5) |
| `--quiet` / `-q` | global | Hide the banner; print results only |
| `--verbose` / `-v` | global | Debug logging and tracebacks |
| `--selectors LIST` | `check`, `domain` | Comma-separated DKIM selectors, e.g. `google,selector1` |
| `--version` / `-V` | global | Print the version and exit |
| `--help` | global | Show help |

`--quiet` and `--verbose` are mutually exclusive. `--selectors` belongs after the
subcommand, and an empty value is a usage error.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Command completed. DNS timeouts are reported as incomplete results, not fatal errors. |
| `1` | Invalid email/domain input, or the domain does not exist in DNS (NXDOMAIN). |
| `2` | Usage error (unknown option, bad timeout, empty `--selectors`, conflicting flags). |
| `130` | Interrupted with Ctrl-C. |

## Network use

`check` validates the address offline, then performs the same **read-only DNS
queries** as `domain` for its domain: A, AAAA, TXT, MX, the SPF
`include`/`redirect` chain, one TXT query per supplied DKIM selector, and one
TXT query for `_dmarc.<domain>`.

MailSentry never sends email, never authenticates, never enumerates mailboxes,
never fetches DMARC report destinations, and never verifies DKIM signatures. It
only reads published DNS records.

## Example output

Example output (`check`):

```
╭───────────────────── MailSentry ─────────────────────╮
│   __  __       _ _ ____            _                 │
│  |  \/  | __ _(_) / ___|  ___ _ __ | |_ _ __ _   _   │
│  | |\/| |/ _` | | \___ \ / _ \ '_ \| __| '__| | | |  │
│  | |  | | (_| | | |___) |  __/ | | | |_| |  | |_| |  │
│  |_|  |_|\__,_|_|_|____/ \___|_| |_|\__|_|   \__, |  │
│                                             |___/    │
│  Email Security Assessment Tool  v0.1.0              │
│  Developed by Pritam Waghoskar                       │
╰──────────────────────────────────────────────────────╯
Email Syntax Validation
Field           Value
Input           security@example.com
Normalized      security@example.com
Local part      security
Domain (ASCII)  example.com
Status          VALID
Syntax only: MailSentry does not confirm that this mailbox exists.
```

`domain` prints one table per check (box borders omitted here):

```
DNS Records
Type  Status  Value
A     OK      172.66.147.243, 104.20.23.154
AAAA  OK      2606:4700:10::6814:179a, 2606:4700:10::ac42:93f3
TXT   OK      _k2n1y4vw3qtb4skdx9e7dxt97qrmmq9, v=spf1 -all

Mail Exchangers (MX)
Priority  Host         Addresses
       0  . (null MX)  domain does not accept mail (RFC 7505)

SPF Policy
Field          Value
Domain         example.com
Status         VALID
Record         v=spf1 -all
Mechanisms     -all
all qualifier  -all (fail)
DNS lookups    0 / 10

DKIM Selectors
Field   Value
Domain  example.com
Status  NOT TESTED
Note    DKIM selectors cannot be discovered from DNS; supply one or more with
        --selectors (e.g. --selectors google,selector1).

DMARC Policy
Field                    Value
Domain                   example.com
Status                   VALID
Record                   v=DMARC1;p=reject;sp=reject;adkim=s;aspf=s
Policy (p)               reject
Subdomain policy         reject (sp)
pct                      100% (default)
Aggregate reports (rua)  none requested
Alignment                DKIM strict, SPF strict
! No rua= tag: no aggregate reports are requested, so DMARC failures will not be
reported back to the domain owner.
MailSentry reads the published DMARC policy only: it does not send mail and does
not fetch aggregate or forensic reports.
```

With `--selectors`, each DKIM name gets one row (live `github.com` output):

```
DKIM Selectors
Selector  Verdict    Key             Query name
google    CONFIRMED  rsa (2048-bit)  google._domainkey.github.com
```

## Understanding the results

**DNS status is not a security verdict.** `LookupStatus` (`OK`, `NO_ANSWER`,
`NOT_FOUND`, `TIMEOUT`, `ERROR`, `SKIPPED`) says what DNS returned.
`CheckStatus` (`PASS`, `WARNING`, `FAIL`, `INFO`, `UNKNOWN`) is reserved for the
security meaning, which arrives with scoring in Phase 6. A missing AAAA record
is a factual `NO_ANSWER`, not a failure.

**SPF.** `Status: VALID` means the record was obtained and parses. It does not
mean the policy is strong: `+all` is valid syntax with no protective value.
`DNS lookups n / 10` counts `include`/`redirect` hops against the RFC 7208
limit. A published but malformed policy is `OK` at the DNS level while carrying
a permerror, because "DNS worked, policy is broken" must stay distinguishable
from "DNS failed".

**DKIM.** Selectors cannot be discovered from DNS, so a selector is checked only
when you name it with `--selectors`. A selector that returns no key is
`NOT_CONFIRMED`, never "DKIM disabled". A published record with an empty `p=`
is shown as `REVOKED`. MailSentry inspects published key records only; it does
not verify message signatures.

**DMARC.** A missing `_dmarc.<domain>` record is reported as `NO_ANSWER` with an
explanation — it is a finding, not a tool error. `Policy (p)` is the published
policy; `Subdomain policy` is the **effective** policy, using `sp` when present
and falling back to `p`. `p=none` is flagged because it monitors but does not
block spoofed mail, and the warning states that this is often a deliberate first
step. A policy published more than once, an unsupported version, or a version
tag that is not first is an error, because receivers ignore DMARC in those
states. `rua`/`ruf` destinations are validated as `mailto:` URIs but never
fetched, and MailSentry does not send mail or parse aggregate reports.

**Scope note.** DMARC is checked for the exact domain you pass. RFC 7489 lets a
subdomain without its own record inherit its organizational domain's policy;
that fallback is not implemented yet, so such a subdomain reports `NO_ANSWER`.

## Testing and linting

```bash
pytest                       # 208 offline unit/CLI tests
pytest tests/test_dmarc.py   # DMARC checker only (49 tests)
ruff check .                 # lint
ruff format --check .        # formatting check
ruff format .                # format in place
```

All tests use no network access: every DNS interaction is mocked. Live DNS
checks are run manually against public reference domains (`google.com`,
`github.com`, `iana.org`, `example.com`).

## Architecture

```
mailsentry.py → cli/commands.py ─┬→ core/validator.py       (syntax, offline)
                                 ├→ modules/dns_lookup.py  (A/AAAA/TXT/MX)
                                 ├→ modules/mx_checker.py
                                 ├→ modules/spf_checker.py
                                 ├→ modules/dkim_checker.py
                                 └→ modules/dmarc_checker.py
                      ↓
               cli/display.py (Rich rendering)
```

`core/` and `modules/` never import Rich or Typer, so every check is usable by
scoring, reports and bulk mode without going through the terminal. DNS is
confined to `modules/dns_lookup.py`; checkers see typed exceptions and result
objects.

Full details and the module map: [`docs/architecture.md`](docs/architecture.md).
Project status and the exact next step: [`PROJECT_PROGRESS.md`](PROJECT_PROGRESS.md).

## Design principles

- **Read-only analysis.** MailSentry never sends email, never attempts authentication or mailbox enumeration, and never fetches report destinations.
- **Honest results.** A missing DKIM selector is `NOT_CONFIRMED`, never "DKIM disabled"; a missing DMARC record is a finding; untested checks stay `UNKNOWN` and are never counted as failures.
- **Facts before judgement.** DNS outcome, record health and policy strength are reported separately. Scoring and recommendations are Phase 6.
- **Bounded work.** DNS answers are capped, SPF lookups follow the RFC 7208 budget with cycle detection, and DKIM selectors are capped at 20 per assessment.
- **Modular.** CLI, validation, DNS and checkers are separate layers joined by typed Pydantic models.
- **Fail gracefully.** One failing check does not abort an assessment.

## Known limitations

- No scoring, recommendations or reports yet (Phases 6–7).
- DMARC organizational-domain fallback is not implemented; only the exact domain is queried.
- DKIM selectors must be supplied manually and signatures are never verified.
- SPF macros are validated as syntax but not expanded (they need per-message context).
- A/AAAA/TXT/MX queries are sequential; concurrency arrives with bulk mode (Phase 8).

## Ethical use

Only assess domains you own or have written permission to test. MailSentry is an
assessment tool for authorized security reviews, not a reconnaissance or abuse
tool.

## License

MIT — see [LICENSE](LICENSE).
