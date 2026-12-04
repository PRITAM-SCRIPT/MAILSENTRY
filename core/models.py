"""Typed data models shared across MailSentry.

Pydantic models are used instead of plain dictionaries so that every module
exchanges the same validated shape of data. Failures are represented inside the
result objects (``is_valid`` / ``error`` fields) rather than by raising, which is
what allows the core analyzer to keep running other checks when one check fails.
"""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field


class CheckStatus(StrEnum):
    """Outcome of a single security check.

    ``UNKNOWN`` exists so an untested or untestable check is never silently
    counted as a failure by the scoring engine.
    """

    PASS = "PASS"
    WARNING = "WARNING"
    FAIL = "FAIL"
    INFO = "INFO"
    UNKNOWN = "UNKNOWN"


class AppSettings(BaseModel):
    """Global runtime settings coming from CLI options.

    The DNS timeout is stored from Phase 1 onwards so commands and tests already
    share one settings object; it is consumed by the DNS module in Phase 2.
    """

    model_config = ConfigDict(frozen=True)

    timeout: float = Field(default=5.0, ge=1.0, le=60.0)
    quiet: bool = False
    verbose: bool = False
    output_dir: str = "output"


class EmailValidationResult(BaseModel):
    """Result of offline email syntax validation.

    ``domain`` is always the canonical ASCII (punycode) form suitable for DNS
    queries. ``unicode_domain`` keeps the human-readable form for display.
    """

    model_config = ConfigDict(frozen=True)

    raw: str
    is_valid: bool
    normalized: str | None = None
    local_part: str | None = None
    domain: str | None = None
    unicode_domain: str | None = None
    is_idn: bool = False
    error: str | None = None


class DomainValidationResult(BaseModel):
    """Result of domain normalization and syntax validation."""

    model_config = ConfigDict(frozen=True)

    raw: str
    is_valid: bool
    domain: str | None = None
    unicode_domain: str | None = None
    is_idn: bool = False
    label_count: int | None = None
    tld: str | None = None
    error: str | None = None
