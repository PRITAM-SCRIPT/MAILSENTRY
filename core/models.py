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

DKIM_SUPPORTED_KEY_TYPES = frozenset({"rsa", "ed25519"})
"""Key algorithms this project can describe (RFC 6376 and RFC 8463)."""

DMARC_POLICIES = frozenset({"none", "quarantine", "reject"})
"""Values allowed in the DMARC ``p=`` and ``sp=`` tags (RFC 7489 section 6.3)."""

DMARC_ALIGNMENT_MODES = frozenset({"r", "s"})
"""Values allowed in ``adkim=`` and ``aspf=``: relaxed or strict alignment."""

DMARC_FAILURE_OPTIONS = frozenset({"0", "1", "d", "s"})
"""Values allowed in the DMARC failure-reporting ``fo=`` tag."""

DMARC_REPORT_FORMATS = frozenset({"afrf", "iodef"})
"""Report formats RFC 7489 defines for the ``rf=`` tag."""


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


class DKIMSelectorResult(BaseModel):
    """Result of checking one DKIM selector of one domain.

    A DKIM key lives at ``selector._domainkey.<domain>``, and selectors cannot
    be enumerated from DNS, so a missing answer only means "this selector was
    not found": it is reported as ``NO_ANSWER``/``NOT_FOUND`` and must never be
    presented as "DKIM is disabled".

    ``status`` is the DNS outcome; ``errors``/``warnings`` describe record
    health. A published record with an empty ``p=`` tag is *revoked*, a
    deliberate state, so it is flagged by ``revoked`` instead of being treated
    as a malformed record.

    ``tags`` keeps the parsed tag/value pairs in record order (a tuple, so the
    model stays immutable and serialises to JSON without surprises).
    """

    model_config = ConfigDict(frozen=True)

    domain: str
    selector: str
    query_name: str
    status: LookupStatus
    record: str | None = None
    tags: tuple[tuple[str, str], ...] = ()
    key_type: str | None = None
    key_bits: int | None = None
    revoked: bool = False
    errors: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()
    error: str | None = None

    @property
    def is_usable(self) -> bool:
        """Whether a parseable, non-revoked public key was found."""
        return (
            self.status is LookupStatus.OK
            and self.record is not None
            and not self.errors
            and not self.revoked
        )

    def tag(self, name: str) -> str | None:
        """Return the value of one parsed tag, or ``None`` when absent."""
        return dict(self.tags).get(name)


class DKIMResult(BaseModel):
    """Result of checking every requested DKIM selector for one domain.

    ``selectors`` is what was requested and ``results`` what was learned. An
    empty ``selectors`` tuple means DKIM was not tested (no selectors supplied),
    which is a gap in coverage, not a failure of the domain.
    """

    model_config = ConfigDict(frozen=True)

    domain: str
    selectors: tuple[str, ...] = ()
    results: tuple[DKIMSelectorResult, ...] = ()
    error: str | None = None

    @property
    def confirmed(self) -> tuple[DKIMSelectorResult, ...]:
        """Selector checks that found a usable public key."""
        return tuple(result for result in self.results if result.is_usable)

    @property
    def not_confirmed(self) -> tuple[DKIMSelectorResult, ...]:
        """Selector checks where no usable key was found (not a verdict)."""
        return tuple(result for result in self.results if not result.is_usable)


class DMARCResult(BaseModel):
    """Result of analysing one domain's DMARC policy record.

    DMARC (RFC 7489) publishes a policy in a TXT record at
    ``_dmarc.<domain>``. That name is different from the domain's own TXT
    records, so a DMARC check is always one extra query (unlike SPF, which
    reuses the TXT set already collected for the DNS table).

    ``status`` reports the DNS outcome; ``errors``/``warnings`` describe record
    health and policy strength. A record that is published but invalid is
    therefore ``OK`` at the DNS level and carries an error, exactly like SPF:
    receivers may ignore an invalid DMARC record, and the tool must be able to
    show both facts separately.

    ``policy`` is the ``p=`` value, while ``effective_subdomain_policy`` is the
    :attr:`subdomain_policy` (``sp=``) when explicitly published, otherwise the
    parent policy. ``effective_pct`` applies the RFC 7489 default of 100 when
    ``pct=`` is absent.
    """

    model_config = ConfigDict(frozen=True)

    domain: str
    status: LookupStatus
    records: tuple[str, ...] = ()
    tags: tuple[tuple[str, str], ...] = ()
    policy: str | None = None
    subdomain_policy: str | None = None
    pct: int | None = None
    rua: tuple[str, ...] = ()
    ruf: tuple[str, ...] = ()
    adkim: str | None = None
    aspf: str | None = None
    fo: str | None = None
    rf: str | None = None
    ri: int | None = None
    errors: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()
    error: str | None = None

    @property
    def record(self) -> str | None:
        """The single DMARC record, or ``None`` when zero or several exist."""
        return self.records[0] if len(self.records) == 1 else None

    @property
    def effective_subdomain_policy(self) -> str | None:
        """``sp=`` when published, otherwise the parent ``p=`` policy."""
        return self.subdomain_policy or self.policy

    @property
    def effective_pct(self) -> int:
        """``pct=`` when published, otherwise the RFC 7489 default of 100."""
        return self.pct if self.pct is not None else 100

    @property
    def is_valid(self) -> bool:
        """Whether the published record parses and is RFC 7489 compliant."""
        return self.status is LookupStatus.OK and not self.errors

    def tag(self, name: str) -> str | None:
        """Return the value of one parsed tag, or ``None`` when absent."""
        return dict(self.tags).get(name)
