"""Email and domain syntax validation (Phase 1).

Design notes
------------
* ``email-validator`` performs RFC-compliant parsing, handles quoted local
  parts and IDN. We call it with ``check_deliverability=False`` so that Phase 1
  never performs DNS lookups: syntax checking must stay offline, fast and
  deterministic in tests.
* Domain normalization is done locally so the same rules apply to domains taken
  from an email address and to domains typed directly by the user.
* Useful reminder encoded in this module: a syntactically valid address says
  nothing about whether the mailbox exists.
"""

from __future__ import annotations

import re

from email_validator import EmailNotValidError, validate_email

from core.exceptions import InputValidationError
from core.models import DomainValidationResult, EmailValidationResult

MAX_EMAIL_LENGTH = 254
"""Maximum total email length, per RFC 5321 path limits."""

MAX_DOMAIN_LENGTH = 253
"""Maximum domain length in ASCII presentation form, per RFC 1035."""

MAX_LABEL_LENGTH = 63
"""Maximum length of a single DNS label."""

_ASCII_LABEL_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")


def _to_ascii_domain(candidate: str) -> str:
    """Convert a Unicode domain to its ASCII (punycode) form.

    Raises:
        InputValidationError: If the domain cannot be encoded as IDNA.
    """
    try:
        return candidate.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise InputValidationError(
            f"Domain contains invalid international characters: {exc}"
        ) from exc


def normalize_domain(raw: str) -> tuple[str, str]:
    """Normalize a domain and return ``(ascii_domain, unicode_domain)``.

    Normalization lowercases the input, removes a single trailing root dot,
    converts IDN labels to punycode and validates every DNS label. A fully
    qualified domain with at least two labels is required; IP literals are
    rejected because they are out of scope for email security assessment.

    Args:
        raw: Domain supplied by the user or extracted from an email address.

    Returns:
        Tuple of the canonical ASCII domain and the Unicode display form.

    Raises:
        InputValidationError: If the domain is empty, too long, uses an invalid
            label, has a numeric top-level label (an IP address) or has fewer
            than two labels.
    """
    candidate = (raw or "").strip()
    if candidate.endswith("."):
        candidate = candidate[:-1]
    candidate = candidate.lower()

    if not candidate:
        raise InputValidationError("Domain is empty.")
    if len(candidate) > MAX_DOMAIN_LENGTH:
        raise InputValidationError(f"Domain exceeds {MAX_DOMAIN_LENGTH} characters.")
    if ".." in candidate:
        raise InputValidationError("Domain contains an empty label.")

    ascii_domain = _to_ascii_domain(candidate)
    if len(ascii_domain) > MAX_DOMAIN_LENGTH:
        raise InputValidationError(
            f"Domain exceeds {MAX_DOMAIN_LENGTH} characters in punycode form."
        )

    labels = ascii_domain.split(".")
    if len(labels) < 2:
        raise InputValidationError(
            "Domain must contain at least two labels (for example example.com)."
        )

    for label in labels:
        if not _ASCII_LABEL_RE.match(label):
            raise InputValidationError(
                f"Invalid DNS label {label!r}: labels are 1-63 characters, "
                "may not start or end with a hyphen, and may only contain a-z, 0-9 and '-'."
            )

    if labels[-1].isdigit():
        raise InputValidationError(
            "Domain ends with a numeric label; IP addresses are not supported."
        )

    return ascii_domain, candidate


def validate_email_address(raw: str) -> EmailValidationResult:
    """Validate an email address offline and extract its parts.

    Args:
        raw: Email address exactly as supplied by the user.

    Returns:
        An :class:`EmailValidationResult`. Invalid input returns
        ``is_valid=False`` with a human-readable ``error`` instead of raising,
        so callers can render the problem without exception handling.
    """
    candidate = (raw or "").strip()
    if not candidate:
        return EmailValidationResult(raw=raw, is_valid=False, error="Email address is empty.")
    if len(candidate) > MAX_EMAIL_LENGTH:
        return EmailValidationResult(
            raw=raw,
            is_valid=False,
            error=f"Email address exceeds {MAX_EMAIL_LENGTH} characters.",
        )

    try:
        # check_deliverability=False keeps this check offline: no DNS queries.
        validated = validate_email(candidate, check_deliverability=False)
    except EmailNotValidError as exc:
        return EmailValidationResult(raw=raw, is_valid=False, error=str(exc))

    try:
        # ``validated.domain`` is the Unicode form; it keeps the display form
        # intact while normalize_domain derives the ASCII form for DNS.
        ascii_domain, unicode_domain = normalize_domain(validated.domain)
    except InputValidationError as exc:
        return EmailValidationResult(raw=raw, is_valid=False, error=str(exc))

    return EmailValidationResult(
        raw=raw,
        is_valid=True,
        normalized=validated.normalized,
        local_part=validated.local_part,
        domain=ascii_domain,
        unicode_domain=unicode_domain,
        is_idn=ascii_domain != unicode_domain,
    )


def validate_domain(raw: str) -> DomainValidationResult:
    """Validate and normalize a domain typed directly by the user.

    Args:
        raw: Domain as supplied on the command line.

    Returns:
        A :class:`DomainValidationResult`; invalid input returns
        ``is_valid=False`` with an ``error`` message.
    """
    try:
        ascii_domain, unicode_domain = normalize_domain(raw)
    except InputValidationError as exc:
        return DomainValidationResult(raw=raw, is_valid=False, error=str(exc))

    unicode_labels = unicode_domain.split(".")
    return DomainValidationResult(
        raw=raw,
        is_valid=True,
        domain=ascii_domain,
        unicode_domain=unicode_domain,
        is_idn=ascii_domain != unicode_domain,
        label_count=len(ascii_domain.split(".")),
        tld=unicode_labels[-1],
    )
