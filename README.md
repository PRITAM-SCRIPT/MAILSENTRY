# MailSentry

**Email Security Assessment Tool** — a modular Python CLI that checks email address syntax and domain-level email security configuration (DNS, MX, SPF, DKIM, DMARC), classifies findings, scores posture and produces assessment reports.

Developed by **Pritam Waghoskar** · Python 3.11+ · CLI · Kali Linux / Linux

> **Status: Phase 3 of 10 complete.** Syntax validation, DNS/MX lookup and SPF policy analysis work today. DKIM, DMARC, scoring, reporting, history and bulk mode are still being built. This README is updated at every phase and only claims implemented features.

---

## What works today (v0.1.0)

| Capability | State |
| --- | --- |
| Interactive menu and banner | Implemented |
| `check` — email syntax validation, part extraction, domain normalization | Implemented |
| `domain` — domain normalization, syntax validation, DNS + MX + SPF assessment | Implemented |
| A / AAAA / TXT / NS record overview | Implemented |
| MX lookup, null-MX detection, host resolution | Implemented |
| SPF parsing, bounded include/redirect walk, lookup-limit reporting | Implemented |
| Global options `--version`, `--timeout`, `--quiet`, `--verbose` | Implemented |
| DKIM selector checks | Phase 4 |
| DMARC analysis | Phase 5 |
| Unified scoring + recommendations | Phase 6 |
| PDF / JSON / CSV reports | Phase 7 |
| SQLite history, bulk analysis | Phase 8 |

## Installation

```bash
cd MailSentry
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt        # runtime dependencies
pip install -r requirements-dev.txt    # runtime + pytest + ruff
```

`check` is fully offline (syntax only). `domain` performs **read-only DNS queries**
(A, AAAA, TXT, NS, MX, and the SPF `include`/`redirect` chain) — it never sends
email, never authenticates and never enumerates mailboxes.

## Usage

```bash
# Interactive menu
python mailsentry.py

# Validate an email address (syntax only, offline)
python mailsentry.py check security@example.com

# Validate a domain and assess DNS + MX + SPF
python mailsentry.py domain example.com

# Options
python mailsentry.py --version
python mailsentry.py --timeout 3 --verbose domain example.com
python mailsentry.py --quiet check security@example.com
python mailsentry.py --help
```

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
```

`Status: VALID` means the DNS answer was obtained and the record parses — it is
not a judgement of policy strength (`-all` vs `~all` vs `+all` is scored in
Phase 6). SPF results keep **DNS outcome** (`Status`) separate from **record
health** (errors/warnings): a published but malformed policy is reported as a
valid DNS answer carrying a permerror, not as a failed lookup. `DNS lookups
n / 10` counts `include`/`redirect` hops against the RFC 7208 limit. A domain
with no SPF record reports `NO_ANSWER` with an explanatory note, which is a
finding — not a tool error.

## Testing and linting

```bash
pytest              # 124 offline unit/CLI tests
ruff check .        # lint
ruff format .       # format
```

Tests use no network access: every DNS interaction is mocked in unit tests. Live
DNS checks are run manually against domains we control or public reference
domains (`google.com`, `github.com`, `iana.org`).

## Design principles

- **Read-only analysis.** MailSentry never sends email, never attempts authentication or mailbox enumeration.
- **Honest results.** A missing DKIM selector is reported as `NOT_CONFIRMED`, never as "DKIM disabled". Untested checks are `UNKNOWN`, never silent failures.
- **Modular.** CLI, validation, DNS modules, scoring and reporting are separate layers with typed Pydantic models between them.
- **Fail gracefully.** One failing check does not abort an assessment.

## Architecture

```
mailsentry.py → cli/commands.py ─┬→ core/validator.py   (syntax, offline)
                                 ├→ modules/dns_lookup.py  (A/AAAA/TXT/NS/MX)
                                 ├→ modules/mx_checker.py
                                 └→ modules/spf_checker.py
                      ↓
               cli/display.py (Rich rendering)
```

`core/` and `modules/` never import Rich or Typer, so every check is usable by
scoring, reports and bulk mode without going through the terminal.

Full details and the module map: [`docs/architecture.md`](docs/architecture.md).
Project status and the exact next step: [`PROJECT_PROGRESS.md`](PROJECT_PROGRESS.md).

## Ethical use

Only assess domains you own or have written permission to test. MailSentry is an assessment tool for authorized security reviews, not a reconnaissance or abuse tool.

## License

MIT — see [LICENSE](LICENSE).
