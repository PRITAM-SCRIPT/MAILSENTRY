"""DKIM public-key record checks for MailSentry (Phase 4).

DKIM (DomainKeys Identified Mail, RFC 6376) publishes a public key in a TXT
record at ``<selector>._domainkey.<domain>``. This module inspects those records;
it does **not** verify signatures, because MailSentry never sees a signed message.

Design notes
------------
* Selectors cannot be discovered from DNS. There is no record that lists them,
  so a selector only exists in this tool when the user supplies it with
  ``--selectors``. A selector that returns no key is reported as
  ``NOT_CONFIRMED``; it is never reported as "DKIM is disabled".
* Every selector is one TXT query and nothing is expanded recursively, so a
  selector list cannot amplify into unbounded DNS traffic.
* Problems with a published record (malformed tags, bad base64, an unsupported
  key type, a revoked key) are findings in the result, not exceptions: one bad
  selector must not hide the others.
* No scoring and no recommendations. Phase 6 decides what a finding costs.
"""

from __future__ import annotations

import base64
import binascii
import logging
import re

from core.exceptions import DNSLookupError, DNSTimeoutError, NoAnswerError, NXDomainError
from core.models import (
    DKIM_SUPPORTED_KEY_TYPES,
    DKIMResult,
    DKIMSelectorResult,
    LookupStatus,
)
from modules.dns_lookup import DNSResolver

_log = logging.getLogger("mailsentry.dkim")

DKIM_VERSION = "v=DKIM1"
DKIM_VERSION_VALUE = "dkim1"
"""Value of the ``v=`` tag (the name itself is lower-cased while parsing)."""

KEY_RECORD_SUFFIX = "_domainkey"
"""The fixed label between a selector and the domain (RFC 6376 section 3.6.2.1)."""

DEFAULT_KEY_TYPE = "rsa"
"""RFC 6376's default for the ``k=`` tag when it is omitted."""

MAX_SELECTORS = 20
"""Upper bound on selectors checked per assessment.

Every selector is one TXT query, so a long list (for example from a bulk
import in Phase 8) must not turn one assessment into unbounded DNS traffic.
The truncation is reported in :attr:`DKIMResult.error`, never silently dropped.
"""

KNOWN_TAGS = frozenset({"v", "k", "h", "p", "s", "t", "n"})
"""Tags defined for DKIM key records; anything else is ignored by verifiers."""

_SELECTOR_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9_-]{0,62}[A-Za-z0-9])?$")
_TAG_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")
_VERSION_RE = re.compile(rf"^{re.escape(DKIM_VERSION)}(?:\s*;|\s*$)", re.IGNORECASE)
_P_TAG_RE = re.compile(r"(?:^|;)\s*p\s*=", re.IGNORECASE)
_WHITESPACE_RE = re.compile(r"\s+")


def check_dkim(
    resolver: DNSResolver,
    domain: str,
    selectors: tuple[str, ...] = (),
) -> DKIMResult:
    """Check the requested DKIM selectors for ``domain``.

    Args:
        resolver: Configured DNS resolver.
        domain: Normalized ASCII domain.
        selectors: Selector labels chosen by the user. Duplicates are removed
            while keeping the user's order. An empty tuple means DKIM was not
            tested, which the result reports as a coverage gap.

    Returns:
        A :class:`DKIMResult` with one entry per valid selector. Selector syntax
        errors and DNS failures are recorded in the entries, never raised.
        Selectors beyond :data:`MAX_SELECTORS` are not queried; the result
        records that in ``error``.
    """
    ordered = _unique_selectors(selectors)
    error: str | None = None
    if len(ordered) > MAX_SELECTORS:
        error = (
            f"Only the first {MAX_SELECTORS} selectors were checked; "
            f"{len(ordered) - MAX_SELECTORS} more were not queried."
        )
        ordered = ordered[:MAX_SELECTORS]
    results = tuple(_check_selector(resolver, domain, selector) for selector in ordered)
    return DKIMResult(domain=domain, selectors=ordered, results=results, error=error)


def _unique_selectors(selectors: tuple[str, ...]) -> tuple[str, ...]:
    """Strip, drop empty entries and remove duplicates without reordering."""
    seen: set[str] = set()
    ordered: list[str] = []
    for selector in selectors:
        candidate = selector.strip()
        if candidate and candidate not in seen:
            seen.add(candidate)
            ordered.append(candidate)
    return tuple(ordered)


def _check_selector(resolver: DNSResolver, domain: str, selector: str) -> DKIMSelectorResult:
    """Query and parse one ``selector._domainkey.domain`` key record."""
    query_name = f"{selector}.{KEY_RECORD_SUFFIX}.{domain}"

    if not _SELECTOR_RE.match(selector):
        return DKIMSelectorResult(
            domain=domain,
            selector=selector,
            query_name=query_name,
            status=LookupStatus.SKIPPED,
            error=(
                f"{selector!r} is not a valid DKIM selector label, so no query was "
                "sent. Use letters, digits, '-' and '_'."
            ),
        )

    try:
        values = resolver.resolve_txt(query_name)
    except NoAnswerError:
        return _missing(domain, selector, query_name, LookupStatus.NO_ANSWER)
    except NXDomainError:
        return _missing(domain, selector, query_name, LookupStatus.NOT_FOUND)
    except DNSTimeoutError as exc:
        return DKIMSelectorResult(
            domain=domain,
            selector=selector,
            query_name=query_name,
            status=LookupStatus.TIMEOUT,
            error=str(exc),
        )
    except DNSLookupError as exc:
        return DKIMSelectorResult(
            domain=domain,
            selector=selector,
            query_name=query_name,
            status=LookupStatus.ERROR,
            error=str(exc),
        )

    candidates = tuple(value.strip() for value in values if _looks_like_key_record(value))
    if not candidates:
        return _missing(domain, selector, query_name, LookupStatus.NO_ANSWER)
    if len(candidates) > 1:
        return DKIMSelectorResult(
            domain=domain,
            selector=selector,
            query_name=query_name,
            status=LookupStatus.OK,
            record=candidates[0],
            errors=(
                f"{len(candidates)} DKIM key records are published at {query_name}; "
                "receivers cannot tell which key is intended.",
            ),
        )

    parsed = _parse_key_record(candidates[0])
    return DKIMSelectorResult(
        domain=domain,
        selector=selector,
        query_name=query_name,
        status=LookupStatus.OK,
        record=candidates[0],
        tags=parsed.tags,
        key_type=parsed.key_type,
        key_bits=parsed.key_bits,
        revoked=parsed.revoked,
        errors=tuple(parsed.errors),
        warnings=tuple(parsed.warnings),
    )


def _missing(
    domain: str,
    selector: str,
    query_name: str,
    status: LookupStatus,
) -> DKIMSelectorResult:
    """Build a "selector not confirmed" result (never a DKIM-disabled verdict)."""
    return DKIMSelectorResult(
        domain=domain,
        selector=selector,
        query_name=query_name,
        status=status,
    )


def _looks_like_key_record(value: str) -> bool:
    """Whether a TXT value is a DKIM key record.

    ``v=DKIM1`` is mandatory and must come first, but a few older deployments
    omit it, so a record that carries a ``p=`` tag is accepted too. That only
    decides which TXT value to inspect; the missing version tag is still warned
    about during parsing.
    """
    candidate = value.strip()
    return bool(_VERSION_RE.match(candidate) or _P_TAG_RE.search(candidate))


class _ParsedRecord:
    """Mutable parse output for one DKIM record, turned into a model by the caller."""

    __slots__ = ("tags", "errors", "warnings", "key_type", "key_bits", "revoked")

    def __init__(self) -> None:
        self.tags: tuple[tuple[str, str], ...] = ()
        self.errors: list[str] = []
        self.warnings: list[str] = []
        self.key_type: str | None = None
        self.key_bits: int | None = None
        self.revoked: bool = False


def _parse_key_record(record: str) -> _ParsedRecord:
    """Parse the tag list of a DKIM key record.

    The tag list is ``;``-separated ``name=value`` pairs (RFC 6376 section 3.6.1).
    Values may be empty (a revoked key is ``p=``). Unknown tags are ignored by
    receivers, so they are warnings here rather than errors.
    """
    parsed = _ParsedRecord()
    tags = _parse_tags(record, parsed)

    names = [name for name, _ in tags]
    for name in sorted({name for name in names if names.count(name) > 1}):
        parsed.errors.append(f"Tag {name}= is published more than once.")

    values = dict(tags)
    parsed.tags = tags

    _check_version(tags, values, parsed)
    key_type = _check_key_type(values, parsed)
    _check_public_key(values, key_type, parsed)
    _check_hash_algorithms(values, parsed)
    _check_flags(values, parsed)
    _check_services(values, parsed)
    _check_unknown_tags(values, parsed)
    return parsed


def _parse_tags(record: str, parsed: _ParsedRecord) -> tuple[tuple[str, str], ...]:
    """Split a record into ``(name, value)`` pairs, recording malformed chunks."""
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
        parsed.errors.append("The DKIM record contains no tags.")
    return tuple(tags)


def _check_version(
    tags: tuple[tuple[str, str], ...],
    values: dict[str, str],
    parsed: _ParsedRecord,
) -> None:
    """Validate the mandatory ``v=DKIM1`` tag and its position."""
    version = values.get("v")
    if version is None:
        parsed.warnings.append(
            f"Record does not declare {DKIM_VERSION}; RFC 6376 requires it as the first tag."
        )
        return
    if version.strip().lower() != DKIM_VERSION_VALUE:
        parsed.errors.append(f"Unsupported DKIM version {version!r}; only {DKIM_VERSION} is valid.")
        return
    if tags and tags[0][0] != "v":
        parsed.warnings.append(
            f"{DKIM_VERSION} is not the first tag; RFC 6376 requires it to come first."
        )


def _check_key_type(values: dict[str, str], parsed: _ParsedRecord) -> str:
    """Return the ``k=`` key type, defaulting to RSA as the RFC allows."""
    key_type = values.get("k", DEFAULT_KEY_TYPE).strip().lower()
    parsed.key_type = key_type
    if key_type not in DKIM_SUPPORTED_KEY_TYPES:
        parsed.errors.append(
            f"Unsupported key type k={key_type!r}; supported types are "
            f"{', '.join(sorted(DKIM_SUPPORTED_KEY_TYPES))}."
        )
    return key_type


def _check_public_key(
    values: dict[str, str],
    key_type: str,
    parsed: _ParsedRecord,
) -> None:
    """Validate the mandatory ``p=`` public key and record its size."""
    if "p" not in values:
        parsed.errors.append("Record has no p= tag; the public key is mandatory.")
        return

    encoded = _WHITESPACE_RE.sub("", values["p"])
    if not encoded:
        # RFC 6376 section 3.6.1: an empty p= is how a key is revoked.
        parsed.revoked = True
        parsed.warnings.append(
            "Public key is revoked (p= is empty); this selector cannot verify signatures."
        )
        return

    try:
        der = base64.b64decode(encoded, validate=True)
    except (binascii.Error, ValueError):
        parsed.errors.append("p= is not valid base64, so the public key cannot be decoded.")
        return
    if not der:
        parsed.errors.append("p= decodes to an empty value.")
        return

    if key_type == "rsa":
        bits = _rsa_modulus_bits(der)
        if bits is None:
            parsed.errors.append(
                "p= does not contain a parseable RSA public key (expected a DER-encoded key)."
            )
            return
        parsed.key_bits = bits
        if bits < 1024:
            parsed.errors.append(
                f"RSA key is {bits} bits; keys below 1024 bits are rejected by "
                "verifiers (RFC 8301)."
            )
        elif bits < 2048:
            parsed.warnings.append(
                f"RSA key is {bits} bits; 2048 bits or more is the current recommendation."
            )
        return

    if key_type == "ed25519":
        if len(der) != 32:
            parsed.errors.append(
                f"ed25519 key is {len(der)} bytes; a valid ed25519 public key is 32 bytes."
            )
            return
        parsed.key_bits = len(der) * 8


def _check_hash_algorithms(values: dict[str, str], parsed: _ParsedRecord) -> None:
    """Warn when ``h=`` allows the deprecated SHA-1 algorithm."""
    header = values.get("h")
    if not header:
        return
    algorithms = [algorithm.strip().lower() for algorithm in header.split(":") if algorithm.strip()]
    if "sha1" in algorithms:
        parsed.warnings.append(
            "h= allows sha1, which is deprecated for DKIM signing; publish h=sha256 only."
        )
    unknown = sorted(set(algorithms) - {"sha1", "sha256"})
    if unknown:
        parsed.warnings.append(f"h= lists unrecognised hash algorithms: {', '.join(unknown)}.")


def _check_flags(values: dict[str, str], parsed: _ParsedRecord) -> None:
    """Warn when ``t=y`` marks the selector as testing-only."""
    flags = values.get("t")
    if not flags:
        return
    if "y" in (flag.strip().lower() for flag in flags.split(":")):
        parsed.warnings.append(
            "t=y marks this key as testing; receivers may treat its signatures as unsigned."
        )


def _check_services(values: dict[str, str], parsed: _ParsedRecord) -> None:
    """Warn when ``s=`` restricts the key away from email."""
    services = values.get("s")
    if not services:
        return
    allowed = {service.strip().lower() for service in services.split(":") if service.strip()}
    if "*" not in allowed and "email" not in allowed:
        parsed.warnings.append(
            "s= does not include 'email', so this key is not valid for mail signatures."
        )


def _check_unknown_tags(values: dict[str, str], parsed: _ParsedRecord) -> None:
    """Warn about tags that RFC 6376 does not define (they are ignored by receivers)."""
    unknown = sorted(set(values) - KNOWN_TAGS)
    if unknown:
        parsed.warnings.append(f"Unknown tags are ignored by verifiers: {', '.join(unknown)}.")


def _rsa_modulus_bits(der: bytes) -> int | None:
    """Return the RSA modulus size in bits from a DER public key.

    DKIM publishes a SubjectPublicKeyInfo structure, but raw PKCS#1 keys are
    accepted as a fallback. Only the modulus length is needed, so this is a tiny
    DER reader rather than a crypto dependency.
    """
    for extract in (_spki_modulus, _pkcs1_modulus):
        try:
            modulus = extract(der)
        except ValueError:
            continue
        value = modulus.lstrip(b"\x00")
        if value:
            return (len(value) - 1) * 8 + value[0].bit_length()
    return None


def _spki_modulus(der: bytes) -> bytes:
    """Extract the modulus from a SubjectPublicKeyInfo DER structure."""
    sequence, offset = _read_tlv(der, 0, 0x30)
    if offset != len(der):
        raise ValueError("trailing data after SubjectPublicKeyInfo")
    _, offset = _read_tlv(sequence, 0, 0x30)
    bit_string, offset = _read_tlv(sequence, offset, 0x03)
    if not bit_string or bit_string[0] != 0:
        raise ValueError("invalid bit string")
    key_sequence, _ = _read_tlv(bit_string[1:], 0, 0x30)
    modulus, _ = _read_tlv(key_sequence, 0, 0x02)
    return modulus


def _pkcs1_modulus(der: bytes) -> bytes:
    """Extract the modulus from a bare PKCS#1 RSAPublicKey structure."""
    sequence, offset = _read_tlv(der, 0, 0x30)
    if offset != len(der):
        raise ValueError("trailing data after RSAPublicKey")
    modulus, _ = _read_tlv(sequence, 0, 0x02)
    return modulus


def _read_tlv(data: bytes, offset: int, expected_tag: int) -> tuple[bytes, int]:
    """Read one DER tag-length-value element.

    Raises:
        ValueError: If the element is truncated, has the wrong tag or uses an
            unsupported length encoding (indefinite or longer than 4 bytes).
    """
    if offset >= len(data):
        raise ValueError("truncated DER element")
    tag = data[offset]
    offset += 1
    if tag != expected_tag:
        raise ValueError(f"expected DER tag 0x{expected_tag:02x}, found 0x{tag:02x}")

    if offset >= len(data):
        raise ValueError("truncated DER length")
    first = data[offset]
    offset += 1
    if first < 0x80:
        length = first
    else:
        count = first & 0x7F
        if count == 0 or count > 4 or offset + count > len(data):
            raise ValueError("unsupported DER length")
        length = int.from_bytes(data[offset : offset + count], "big")
        offset += count

    end = offset + length
    if end > len(data):
        raise ValueError("truncated DER content")
    return data[offset:end], end
