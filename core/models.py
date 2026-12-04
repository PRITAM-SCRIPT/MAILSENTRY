"""Typed data models shared across MailSentry.

Pydantic models are used instead of plain dictionaries so that every module
exchanges the same validated shape of data. Failures are represented inside the
result objects (``is_valid`` / ``error`` fields) rather than by raising, which is
what allows the core analyzer to keep running other checks when one check fails.
"""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field

SPF_LOOKUP_LIMIT = 10
"""DNS-querying terms allowed per SPF evaluation (RFC 7208 section 4.6.4)."""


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


class LookupStatus(StrEnum):
    """Outcome of a single DNS lookup.

    Kept separate from :class:`CheckStatus`: a lookup reports what the resolver
    returned, while a security check reports what that means for mail security.
    A missing AAAA record is ``NO_ANSWER`` here and would be ``INFO``, not
    ``FAIL``, in a later assessment.

    ``SKIPPED`` means the query was never sent because an earlier lookup for the
    same name failed in a way that affects every record type (a timeout or a
    dead resolver). It is deliberately not reported as a failure of that record
    type, because nothing was learned about it.
    """

    OK = "OK"
    NO_ANSWER = "NO_ANSWER"
    NOT_FOUND = "NOT_FOUND"
    TIMEOUT = "TIMEOUT"
    ERROR = "ERROR"
    SKIPPED = "SKIPPED"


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


class DNSRecordSet(BaseModel):
    """Records of one type for one name.

    Failures are carried in ``status``/``error`` instead of being raised, so a
    timed-out TXT query does not prevent the A and MX results from being shown.
    ``records`` is a tuple because results are immutable value objects.
    """

    model_config = ConfigDict(frozen=True)

    record_type: str
    name: str
    status: LookupStatus
    records: tuple[str, ...] = ()
    error: str | None = None


class MXRecord(BaseModel):
    """One MX target with its preference and resolved addresses."""

    model_config = ConfigDict(frozen=True)

    host: str
    priority: int = Field(ge=0, le=65535)
    addresses: tuple[str, ...] = ()
    error: str | None = None


class MXRecordSet(BaseModel):
    """Mail exchanger configuration of one domain.

    ``null_mx`` marks an RFC 7505 null MX (a single ``0 .`` record), which is a
    deliberate "this domain does not accept mail" statement, not a failure.
    """

    model_config = ConfigDict(frozen=True)

    domain: str
    status: LookupStatus
    records: tuple[MXRecord, ...] = ()
    null_mx: bool = False
    error: str | None = None


class SPFMechanism(BaseModel):
    """One parsed SPF term (mechanism or modifier).

    ``raw`` keeps the original token so output can show exactly what the zone
    publishes, while ``name``/``qualifier``/``argument``/``cidr`` are the parsed
    parts used for policy checks. ``qualifier`` is ``"+"`` (the SPF default)
    when the record omits it. Modifiers (``redirect=``, ``exp=``) carry no
    qualifier and are flagged with ``is_modifier``.
    """

    model_config = ConfigDict(frozen=True)

    raw: str
    name: str
    qualifier: str = "+"
    argument: str | None = None
    cidr: str | None = None
    is_modifier: bool = False


class SPFResult(BaseModel):
    """Result of analysing one domain's SPF policy.

    ``status`` reports the DNS lookup outcome, while ``errors``/``warnings``
    report what the record means. An SPF record that is published but invalid
    (two records, bad syntax, lookup limit exceeded) is therefore ``OK`` at the
    DNS level and carries an error, which matters because RFC 7208 turns each of
    those conditions into a ``permerror`` for receivers.

    ``lookup_count`` is the number of DNS-querying terms evaluated, including
    those reached through ``include`` and ``redirect``; it is compared against
    the RFC 7208 limit of 10 held in ``lookup_limit``.

    ``all_qualifier`` is the *effective* qualifier: when the record ends in
    ``redirect=`` instead of ``all``, the qualifier reached through the redirect
    is reported, because that is the result receivers apply.
    """

    model_config = ConfigDict(frozen=True)

    domain: str
    status: LookupStatus
    records: tuple[str, ...] = ()
    mechanisms: tuple[SPFMechanism, ...] = ()
    all_qualifier: str | None = None
    lookup_count: int = 0
    lookup_limit: int = SPF_LOOKUP_LIMIT
    errors: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()
    error: str | None = None

    @property
    def record(self) -> str | None:
        """The single SPF record, or ``None`` when zero or several exist."""
        return self.records[0] if len(self.records) == 1 else None

    @property
    def is_valid(self) -> bool:
        """Whether the published record parses and is RFC 7208 compliant."""
        return self.status is LookupStatus.OK and not self.errors
