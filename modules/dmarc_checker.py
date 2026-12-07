"""DMARC policy analysis for MailSentry (Phase 5).

DMARC (Domain-based Message Authentication, Reporting and Conformance,
RFC 7489) publishes a policy in a TXT record at ``_dmarc.<domain>``. The policy
tells receivers what to do with mail that fails SPF/DKIM alignment and where to
send reports about it.

This module answers three questions and nothing more:

1. Is a DMARC policy published, and is exactly one policy published? Receivers
   ignore DMARC when several records exist, because they cannot tell which one
   is intended.
2. What does the policy say? ``v``, ``p``, ``sp``, ``pct``, ``rua``, ``ruf``,
   ``adkim``, ``aspf``, ``fo``, ``rf`` and ``ri`` are parsed and validated, so
   the effective policy (including the subdomain fallback) is inspectable
   rather than hidden inside a string.
3. Is anything about the record malformed or weak? Problems are findings in the
   result, never exceptions: one broken record must not abort an assessment.

Design notes
------------
* The query name is ``_dmarc.<domain>``, which is a different owner name from
  the domain's own TXT records. One extra TXT query is therefore expected and
  cannot reuse the DNS table's TXT set.
* Nothing here sends mail, fetches report URIs or parses aggregate reports.
  MailSentry reads the published policy only.
* No scoring and no recommendations. A ``p=none`` policy is reported as a
  warning because it does not block spoofed mail, but the text also states that
  monitoring-only is often a deliberate first step. Phase 6 decides points.
"""

from __future__ import annotations

import logging
import re

from core.exceptions import DNSLookupError, DNSTimeoutError, NoAnswerError, NXDomainError
from core.models import (
    DMARC_ALIGNMENT_MODES,
    DMARC_FAILURE_OPTIONS,
    DMARC_POLICIES,
    DMARC_REPORT_FORMATS,
    DMARCResult,
    LookupStatus,
)
from modules.dns_lookup import DNSResolver

_log = logging.getLogger("mailsentry.dmarc")

DMARC_VERSION = "DMARC1"
"""The only DMARC version defined by RFC 7489."""

RECORD_NAME = "_dmarc"
"""Fixed owner label of a DMARC policy record (RFC 7489 section 6.6.3)."""

MAX_RECORD_LENGTH = 4096
"""Upper bound on a record parsed into tags.

A TXT record is limited to 255-byte character-strings, but a resolver can hand
over a long joined value. Refusing to parse an absurd one keeps a hostile zone
from turning into thousands of tag objects, in the same spirit as the record cap
in :mod:`modules.dns_lookup`.
"""

KNOWN_TAGS = frozenset({"v", "p", "sp", "pct", "rua", "ruf", "adkim", "aspf", "fo", "rf", "ri"})
"""Tags defined by RFC 7489; anything else is ignored by receivers."""

_DMARC_TOKEN_RE = re.compile(r"(?:^|;)\s*v\s*=\s*dmarc\d+\s*(?:;|$)", re.IGNORECASE)
_TAG_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")
_DIGITS_RE = re.compile(r"^\d{1,3}$")
_INTERVAL_RE = re.compile(r"^\d{1,10}$")
_MAILTO_RE = re.compile(r"^mailto:[^@\s,]+@[^@\s,]+$", re.IGNORECASE)


def check_dmarc(resolver: DNSResolver, domain: str) -> DMARCResult:
    """Assess the DMARC policy published for ``domain``.

    Args:
        resolver: Configured DNS resolver.
        domain: Normalized ASCII domain.

    Returns:
        A :class:`~core.models.DMARCResult`. A missing record is reported as
        ``NO_ANSWER``/``NOT_FOUND`` and is a finding, not a tool error.
        Malformed or weak policies are carried in ``errors``/``warnings``.
    """
    query_name = f"{RECORD_NAME}.{domain}"

    try:
        values = resolver.resolve_txt(query_name)
    except NoAnswerError:
        return _missing(domain, LookupStatus.NO_ANSWER)
    except NXDomainError:
        return _missing(domain, LookupStatus.NOT_FOUND)
    except DNSTimeoutError as exc:
        return DMARCResult(domain=domain, status=LookupStatus.TIMEOUT, error=str(exc))
    except DNSLookupError as exc:
        return DMARCResult(domain=domain, status=LookupStatus.ERROR, error=str(exc))

    candidates = tuple(value.strip() for value in values if _looks_like_dmarc(value))
    if not candidates:
        return _missing(domain, LookupStatus.NO_ANSWER)

    parsed = _parse_record(candidates[0])
    errors = list(parsed.errors)
    if len(candidates) > 1:
        errors.insert(
            0,
            f"{len(candidates)} DMARC records are published at {query_name}; "
            "receivers ignore DMARC when more than one record exists.",
        )

    return DMARCResult(
        domain=domain,
        status=LookupStatus.OK,
        records=candidates,
        tags=parsed.tags,
        policy=parsed.policy,
        subdomain_policy=parsed.subdomain_policy,
        pct=parsed.pct,
        rua=tuple(parsed.rua),
        ruf=tuple(parsed.ruf),
        adkim=parsed.adkim,
        aspf=parsed.aspf,
        fo=parsed.fo,
        rf=parsed.rf,
        ri=parsed.ri,
        errors=tuple(errors),
        warnings=tuple(parsed.warnings),
    )


def _missing(domain: str, status: LookupStatus) -> DMARCResult:
    """Build a result for ``_dmarc.<domain>`` having no DMARC record."""
    return DMARCResult(domain=domain, status=status)


def _looks_like_dmarc(value: str) -> bool:
    """Whether a TXT value carries a DMARC ``v=`` tag.

    The version tag must be first in a valid record, but the record is still
    inspected when it is not: reporting "version not first" is more useful than
    pretending no DMARC record exists at all.
    """
    return bool(_DMARC_TOKEN_RE.search(value))


class _ParsedPolicy:
    """Mutable parse output for one DMARC record, turned into a model by the caller."""

    __slots__ = (
        "tags",
        "errors",
        "warnings",
        "policy",
        "subdomain_policy",
        "pct",
        "rua",
        "ruf",
        "adkim",
        "aspf",
        "fo",
        "rf",
        "ri",
    )

    def __init__(self) -> None:
        self.tags: tuple[tuple[str, str], ...] = ()
        self.errors: list[str] = []
        self.warnings: list[str] = []
        self.policy: str | None = None
        self.subdomain_policy: str | None = None
        self.pct: int | None = None
        self.rua: list[str] = []
        self.ruf: list[str] = []
        self.adkim: str | None = None
        self.aspf: str | None = None
        self.fo: str | None = None
        self.rf: str | None = None
        self.ri: int | None = None


def _parse_record(record: str) -> _ParsedPolicy:
    """Parse and validate one DMARC tag list."""
    parsed = _ParsedPolicy()
    tags = _parse_tags(record, parsed)
    parsed.tags = tags

    names = [name for name, _ in tags]
    for name in sorted({name for name in names if names.count(name) > 1}):
        parsed.errors.append(f"Tag {name}= is published more than once.")

    values = dict(tags)
    _check_version(tags, values, parsed)
    _check_policy(values, parsed)
    _check_pct(values, parsed)
    _check_report_uris(values, parsed)
    _check_alignment(values, parsed)
    _check_failure_options(values, parsed)
    _check_report_formats(values, parsed)
    _check_report_interval(values, parsed)
    _check_unknown_tags(values, parsed)
    _check_policy_strength(values, parsed)
    return parsed


def _parse_tags(record: str, parsed: _ParsedPolicy) -> tuple[tuple[str, str], ...]:
    """Split a record into ``(name, value)`` pairs, recording malformed chunks."""
    if len(record) > MAX_RECORD_LENGTH:
        parsed.errors.append(
            f"The DMARC record is longer than {MAX_RECORD_LENGTH} characters and was truncated."
        )
        record = record[:MAX_RECORD_LENGTH]

    tags: list[tuple[str, str]] = []
    for chunk in record.split(";"):
        chunk = chunk.strip()
        if not chunk:
            continue
        name, separator, value = chunk.partition("=")
        name = name.strip().lower()
        if not separator:
            parsed.errors.append(f"Malformed tag {chunk!r}: expected name=value.")
            continue
        if not _TAG_NAME_RE.match(name):
            parsed.errors.append(f"Malformed tag name {name!r}.")
            continue
        tags.append((name, value.strip()))
    if not tags:
        parsed.errors.append("The DMARC record contains no tags.")
    return tuple(tags)


def _check_version(
    tags: tuple[tuple[str, str], ...],
    values: dict[str, str],
    parsed: _ParsedPolicy,
) -> None:
    """Validate the mandatory ``v=DMARC1`` tag and its first position."""
    version = values.get("v")
    if version is None:
        parsed.errors.append(
            f"Record does not declare v={DMARC_VERSION}; it is mandatory (RFC 7489)."
        )
        return
    if version.strip().lower() != DMARC_VERSION.lower():
        parsed.errors.append(
            f"Unsupported DMARC version {version!r}; only v={DMARC_VERSION} is valid."
        )
        return
    if tags and tags[0][0] != "v":
        parsed.errors.append(
            f"v={DMARC_VERSION} must be the first tag (RFC 7489 section 6.3); "
            "receivers ignore a record that does not start with it."
        )


def _check_policy(values: dict[str, str], parsed: _ParsedPolicy) -> None:
    """Validate the mandatory ``p=`` policy and the optional ``sp=`` policy."""
    policy = values.get("p")
    if policy is None:
        parsed.errors.append(
            "Record has no p= policy tag, which is mandatory; receivers cannot act on it."
        )
    else:
        normalized = policy.strip().lower()
        if normalized in DMARC_POLICIES:
            parsed.policy = normalized
        else:
            parsed.errors.append(
                f"Invalid p={policy!r}; allowed values are {', '.join(sorted(DMARC_POLICIES))}."
            )

    subdomain = values.get("sp")
    if subdomain is None:
        return
    normalized = subdomain.strip().lower()
    if normalized in DMARC_POLICIES:
        parsed.subdomain_policy = normalized
    else:
        parsed.errors.append(
            f"Invalid sp={subdomain!r}; allowed values are {', '.join(sorted(DMARC_POLICIES))}."
        )


def _check_pct(values: dict[str, str], parsed: _ParsedPolicy) -> None:
    """Validate ``pct=`` as an integer percentage from 0 to 100."""
    raw = values.get("pct")
    if raw is None:
        return
    if not _DIGITS_RE.match(raw.strip()):
        parsed.errors.append(f"Invalid pct={raw!r}; it must be a whole number from 0 to 100.")
        return
    percentage = int(raw)
    if percentage > 100:
        parsed.errors.append(f"Invalid pct={raw!r}; the maximum is 100.")
        return
    parsed.pct = percentage


def _check_report_uris(values: dict[str, str], parsed: _ParsedPolicy) -> None:
    """Parse ``rua=``/``ruf=`` lists and validate each URI."""
    for tag, target in (("rua", parsed.rua), ("ruf", parsed.ruf)):
        raw = values.get(tag)
        if raw is None:
            continue
        uris = [uri.strip() for uri in raw.split(",") if uri.strip()]
        if not uris:
            parsed.errors.append(f"{tag}= is present but empty; remove it or publish a URI.")
            continue
        for uri in uris:
            if not _MAILTO_RE.match(uri):
                parsed.errors.append(
                    f"{tag} contains {uri!r}, which is not a mailto: URI. "
                    "RFC 7489 report destinations are mailto: URIs."
                )
        target.extend(uris)


def _check_alignment(values: dict[str, str], parsed: _ParsedPolicy) -> None:
    """Validate ``adkim=`` and ``aspf=`` as relaxed or strict alignment."""
    for tag in ("adkim", "aspf"):
        raw = values.get(tag)
        if raw is None:
            continue
        normalized = raw.strip().lower()
        if normalized not in DMARC_ALIGNMENT_MODES:
            parsed.errors.append(f"Invalid {tag}={raw!r}; use 'r' (relaxed) or 's' (strict).")
            continue
        setattr(parsed, tag, normalized)


def _check_failure_options(values: dict[str, str], parsed: _ParsedPolicy) -> None:
    """Validate ``fo=`` as a colon-separated list of reporting options."""
    raw = values.get("fo")
    if raw is None:
        return
    options = [option.strip().lower() for option in raw.split(":") if option.strip()]
    if not options:
        parsed.errors.append("fo= is present but empty; remove it or list reporting options.")
        return
    invalid = sorted(set(options) - DMARC_FAILURE_OPTIONS)
    if invalid:
        parsed.errors.append(
            f"Invalid fo={raw!r}; allowed options are {', '.join(sorted(DMARC_FAILURE_OPTIONS))}."
        )
        return
    parsed.fo = raw.strip().lower()


def _check_report_formats(values: dict[str, str], parsed: _ParsedPolicy) -> None:
    """Validate ``rf=`` as a colon-separated list of report formats."""
    raw = values.get("rf")
    if raw is None:
        return
    formats = [item.strip().lower() for item in raw.split(":") if item.strip()]
    if not formats:
        parsed.errors.append("rf= is present but empty; remove it or list report formats.")
        return
    invalid = sorted(set(formats) - DMARC_REPORT_FORMATS)
    if invalid:
        parsed.errors.append(
            f"Invalid rf={raw!r}; RFC 7489 defines {', '.join(sorted(DMARC_REPORT_FORMATS))}."
        )
        return
    parsed.rf = raw.strip().lower()


def _check_report_interval(values: dict[str, str], parsed: _ParsedPolicy) -> None:
    """Validate ``ri=`` as a positive interval in seconds."""
    raw = values.get("ri")
    if raw is None:
        return
    normalized = raw.strip()
    if not _INTERVAL_RE.match(normalized) or int(normalized) == 0:
        parsed.errors.append(f"Invalid ri={raw!r}; it must be a positive number of seconds.")
        return
    parsed.ri = int(normalized)


def _check_unknown_tags(values: dict[str, str], parsed: _ParsedPolicy) -> None:
    """Warn about tags RFC 7489 does not define (receivers ignore them)."""
    unknown = sorted(set(values) - KNOWN_TAGS)
    if unknown:
        parsed.warnings.append(f"Unknown tags are ignored by receivers: {', '.join(unknown)}.")


def _check_policy_strength(values: dict[str, str], parsed: _ParsedPolicy) -> None:
    """Warn about monitoring-only, partial and bypassable policies.

    These are facts about the published policy, not a score: ``p=none`` can be a
    deliberate monitoring phase, and the warning says so instead of calling it
    wrong.
    """
    if parsed.policy == "none":
        parsed.warnings.append(
            "p=none only monitors: it asks receivers to deliver failing mail normally "
            "and does not block spoofing. This is often a deliberate first step before "
            "enforcement."
        )

    if parsed.pct is not None and parsed.pct < 100:
        parsed.warnings.append(
            f"pct={parsed.pct} applies the policy to only {parsed.pct}% of messages; "
            "the remainder is monitored."
        )

    if "rua" not in values:
        parsed.warnings.append(
            "No rua= tag: no aggregate reports are requested, so DMARC failures "
            "will not be reported back to the domain owner."
        )

    if parsed.subdomain_policy == "none" and parsed.policy in {"quarantine", "reject"}:
        parsed.warnings.append(
            f"sp=none lets subdomains bypass the stronger p={parsed.policy} policy."
        )
