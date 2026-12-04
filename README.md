# MailSentry

**Email Security Assessment Tool** — a modular Python CLI that checks email address syntax and domain-level email security configuration (DNS, MX, SPF, DKIM, DMARC), classifies findings, scores posture and produces assessment reports.

Developed by **Pritam Waghoskar** · Python 3.11+ · CLI · Kali Linux / Linux

> **Status: Phase 1 of 10 complete.** Syntax validation and the CLI foundation work today. DNS, MX, SPF, DKIM, DMARC analysis, scoring, reporting, history and bulk mode are still being built. This README is updated at every phase and only claims implemented features.

---

## What works today (v0.1.0)

| Capability | State |
| --- | --- |
| Interactive menu and banner | Implemented |
| `check` — email syntax validation, part extraction, domain normalization | Implemented |
| `domain` — domain normalization and syntax validation | Implemented |
| Global options `--version`, `--timeout`, `--quiet`, `--verbose` | Implemented |
| DNS / MX analysis | Phase 2 |
| SPF analysis | Phase 3 |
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

Phase 1 performs **no network requests**, so the tool is safe to run anywhere.

## Usage

```bash
# Interactive menu
python mailsentry.py

# Validate an email address (syntax only, offline)
python mailsentry.py check security@example.com

# Validate and normalize a domain
python mailsentry.py domain example.com

# Options
python mailsentry.py --version
python mailsentry.py --timeout 3 --verbose check security@example.com
python mailsentry.py --quiet domain example.com
python mailsentry.py --help
```

Example output:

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

## Testing and linting

```bash
pytest              # 53 offline unit/CLI tests
ruff check .        # lint
ruff format .       # format
```

Tests use no network access; every DNS interaction in later phases will be mocked for unit tests, with real-DNS tests marked `integration`.

## Design principles

- **Read-only analysis.** MailSentry never sends email, never attempts authentication or mailbox enumeration.
- **Honest results.** A missing DKIM selector is reported as `NOT_CONFIRMED`, never as "DKIM disabled". Untested checks are `UNKNOWN`, never silent failures.
- **Modular.** CLI, validation, DNS modules, scoring and reporting are separate layers with typed Pydantic models between them.
- **Fail gracefully.** One failing check does not abort an assessment.

## Architecture

```
mailsentry.py → cli/commands.py → core/validator.py
                      ↓
               cli/display.py (Rich rendering)
```

Full details and the module map: [`docs/architecture.md`](docs/architecture.md).
Project status and the exact next step: [`PROJECT_PROGRESS.md`](PROJECT_PROGRESS.md).

## Ethical use

Only assess domains you own or have written permission to test. MailSentry is an assessment tool for authorized security reviews, not a reconnaissance or abuse tool.

## License

MIT — see [LICENSE](LICENSE).
