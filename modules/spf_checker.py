"""SPF policy analysis for MailSentry (Phase 3).

SPF (Sender Policy Framework, RFC 7208) is a TXT record that lists which hosts
may send mail for a domain. This module answers three questions and nothing
more:

1. Is an SPF policy published, and is exactly one policy published?
   Receivers treat a missing record as "no statement" and *two or more* records
   as a permanent error, because they cannot guess which one is intended.
2. What does the record actually say? Every mechanism and modifier is parsed
   into :class:`~core.models.SPFMechanism`, so the qualifiers and the ``all``
   behaviour are inspectable rather than hidden inside a string.
3. Would evaluating this record stay inside the RFC 7208 budget of 10
   DNS-querying terms? The counter follows ``include`` and ``redirect``, which
   is where real-world records blow the limit.

Design notes
------------
* No recursive expansion without a budget: the walk stops as soon as the count
  exceeds the limit, so a crafted ``include`` chain can never turn one
  assessment into unbounded DNS traffic. Each include/redirect costs one lookup,
  and lookups are capped at ``limit + 1``, which also bounds the TXT queries.
* The walk is read-only. Nothing here sends mail, validates signatures or
  contacts a mail server.
* A DNS failure while expanding an ``include`` is reported, never raised: the
  rest of the policy is still worth showing, and the caller cannot tell a
  broken included domain from a broken assessment otherwise.
* No scoring and no recommendations. The module states facts; Phase 6 decides
  what they cost.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field

from core.exceptions import DNSLookupError, DNSTimeoutError, NoAnswerError, NXDomainError
from core.models import (
    SPF_LOOKUP_LIMIT,
    DNSRecordSet,
    LookupStatus,
    SPFMechanism,
    SPFResult,
)
from modules.dns_lookup import DNSResolver

VERSION_TAG = "v=spf1"
"""The only SPF version this project evaluates (RFC 7208 section 4.5)."""

MAX_TERMS = 100
"""Upper bound on terms parsed from one record.

A published TXT record is limited to 255-byte character-strings, but a resolver
can still hand over a long joined value. Refusing to parse more than this keeps
a hostile record from turning into thousands of objects, in the same spirit as
the record cap in :mod:`modules.dns_lookup`.
"""

_SPF_VERSION_RE = re.compile(r"^v=spf1(?:\s|$)", re.IGNORECASE)
_TERM_RE = re.compile(r"^(?P<name>[A-Za-z][A-Za-z0-9_.-]*)(?P<sep>[:=]?)(?P<value>.*)$")
_CIDR_RE = re.compile(r"^(?P<host>[^/]*)(?P<cidr>(?:/{1,2}\d{1,3})?)$")
_HOST_RE = re.compile(r"^[A-Za-z0-9_](?:[A-Za-z0-9_.-]*[A-Za-z0-9_])?\.?$")
_MACRO_RE = re.compile(r"%\{[^}]*\}|%%|%_|%-")
"""SPF macro syntax (RFC 7208 section 7), e.g. ``%{i}`` or ``%{d2}``."""

_QUALIFIERS = frozenset({"+", "-", "~", "?"})
_LOOKUP_MECHANISMS = frozenset({"include", "a", "mx", "ptr", "exists"})
_MECHANISMS = _LOOKUP_MECHANISMS | {"all", "ip4", "ip6"}
_MODIFIERS = frozenset({"redirect", "exp"})

_QUALIFIER_MEANING: dict[str, str] = {
    "+": "pass",
    "-": "fail",
    "~": "softfail",
    "?": "neutral",
}


class SPFSyntaxError(ValueError):
    """Raised internally when an SPF term cannot be parsed.

    Private to this module: the public API reports problems through
    :class:`~core.models.SPFResult` instead of raising.
    """


@dataclass
class _Evaluation:
    """Mutable state for one SPF walk.

    Kept out of the result model so the walk can count and collect problems
    while parsing, and only build the immutable result at the end.
    """

    resolver: DNSResolver
    limit: int = SPF_LOOKUP_LIMIT
    lookups: int = 0
    visited: set[str] = field(default_factory=set)
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    exceeded: bool = False

    def count_lookup(self) -> bool:
        """Count one DNS-querying term.

        Returns:
            ``True`` while the walk is still inside the RFC 7208 budget. Once
            the limit is crossed the condition is recorded once and ``False`` is
            returned, so callers stop instead of querying forever.
        """
        self.lookups += 1
        if self.lookups <= self.limit:
            return True
        if not self.exceeded:
            self.exceeded = True
            self.errors.append(
                f"SPF DNS lookup limit exceeded: more than {self.limit} lookups are "
                "required, so receivers will return permerror (RFC 7208 section 4.6.4)."
            )
        return False


def check_spf(
    resolver: DNSResolver,
    domain: str,
    *,
    txt_set: DNSRecordSet | None = None,
) -> SPFResult:
    """Assess the SPF policy published for ``domain``.

    Args:
        resolver: Configured DNS resolver; also used to expand ``include`` and
            ``redirect`` targets.
        domain: Normalized ASCII domain.
        txt_set: Already-collected TXT records for ``domain``. Passing it
            avoids a second identical query; when omitted the records are
            looked up here.

    Returns:
        An :class:`SPFResult`. DNS failures and RFC 7208 ``permerror``
        conditions are reported in the result, never raised.
    """
    if txt_set is None:
        try:
            values = resolver.resolve_txt(domain)
        except NoAnswerError:
            return SPFResult(domain=domain, status=LookupStatus.NO_ANSWER)
        except NXDomainError as exc:
            return SPFResult(domain=domain, status=LookupStatus.NOT_FOUND, error=str(exc))
        except DNSTimeoutError as exc:
            return SPFResult(domain=domain, status=LookupStatus.TIMEOUT, error=str(exc))
        except DNSLookupError as exc:
            return SPFResult(domain=domain, status=LookupStatus.ERROR, error=str(exc))
    else:
        if txt_set.status not in {LookupStatus.OK, LookupStatus.NO_ANSWER}:
            # The TXT lookup itself failed; that is not the same as "no SPF".
            return SPFResult(
                domain=domain,
                status=txt_set.status,
                error=txt_set.error or f"TXT lookup returned {txt_set.status.value}.",
            )
        values = txt_set.records

    records = tuple(value for value in (raw.strip() for raw in values) if _is_spf(value))
    if not records:
        return SPFResult(domain=domain, status=LookupStatus.NO_ANSWER)

    if len(records) > 1:
        return SPFResult(
            domain=domain,
            status=LookupStatus.OK,
            records=records,
            errors=(
                f"{len(records)} SPF records are published; RFC 7208 requires "
                "exactly one, so receivers return permerror.",
            ),
        )

    state = _Evaluation(resolver=resolver, visited={domain})
    mechanisms, all_qualifier = _walk(records[0], domain, state)
    warnings = _policy_warnings(mechanisms, all_qualifier) if mechanisms else ()

    return SPFResult(
        domain=domain,
        status=LookupStatus.OK,
        records=records,
        mechanisms=mechanisms,
        all_qualifier=all_qualifier,
        lookup_count=state.lookups,
        errors=tuple(state.errors),
        warnings=tuple(warnings) + tuple(state.warnings),
    )


def _is_spf(value: str) -> bool:
    """Whether a TXT value is an SPF record (``v=spf1`` plus a boundary)."""
    return _SPF_VERSION_RE.match(value) is not None


def _walk(
    record: str,
    domain: str,
    state: _Evaluation,
) -> tuple[tuple[SPFMechanism, ...], str | None]:
    """Parse ``record``, count its lookups and expand includes/redirects.

    Args:
        record: The raw SPF record text.
        domain: Domain that publishes ``record`` (used in messages).
        state: Shared walk state carrying the lookup budget and findings.

    Returns:
        The parsed terms of ``record`` (empty when parsing failed) and the
        effective ``all`` qualifier. The latter is the record's own ``all``, or
        the qualifier reached through ``redirect`` when the record has none,
        because ``redirect`` replaces the remaining evaluation instead of
        adding to it (RFC 7208 section 6.1).
    """
    try:
        terms = _parse_terms(record)
    except SPFSyntaxError as exc:
        state.errors.append(f"Malformed SPF record for {domain}: {exc}")
        return (), None

    mechanisms = [term for term in terms if not term.is_modifier]
    all_terms = [term for term in mechanisms if term.name == "all"]
    effective_all = all_terms[0].qualifier if all_terms else None
    redirected_all: str | None = None

    for term in terms:
        if term.is_modifier:
            if term.name != "redirect":
                continue
            if not state.count_lookup():
                break
            redirected_all = _expand(term.argument or "", state)
            continue

        if term.name not in _LOOKUP_MECHANISMS:
            continue
        if not state.count_lookup():
            break
        if term.name == "include":
            _expand(term.argument or "", state)

    return terms, effective_all if effective_all is not None else redirected_all


def _expand(target: str, state: _Evaluation) -> str | None:
    """Follow one ``include``/``redirect`` target, within the budget.

    A target that publishes no SPF record, several records or an unparseable
    record is a ``permerror`` for the whole evaluation, so it is recorded as an
    error. A DNS failure is inconclusive and is only a warning.

    Returns:
        The effective ``all`` qualifier of the target, used only when the target
        was reached through ``redirect``; ``None`` when nothing could be walked.
    """
    if not target:
        state.errors.append("SPF include/redirect target is empty (permerror).")
        return None
    if target in state.visited:
        # A cycle would otherwise recurse forever; RFC 7208 caps lookups anyway.
        state.warnings.append(f"SPF include/redirect loop detected at {target}; stopped.")
        return None
    state.visited.add(target)

    try:
        values = state.resolver.resolve_txt(target)
    except NoAnswerError:
        state.errors.append(f"{target} publishes no SPF record (include/redirect permerror).")
        return None
    except DNSLookupError as exc:
        state.warnings.append(f"Could not expand {target}: {exc}")
        return None

    records = tuple(value for value in (raw.strip() for raw in values) if _is_spf(value))
    if not records:
        state.errors.append(f"{target} publishes no SPF record (include/redirect permerror).")
        return None
    if len(records) > 1:
        state.errors.append(
            f"{target} publishes {len(records)} SPF records; receivers return permerror."
        )
        return None

    _, all_qualifier = _walk(records[0], target, state)
    return all_qualifier


def _parse_terms(record: str) -> tuple[SPFMechanism, ...]:
    """Parse every term after the version tag.

    Raises:
        SPFSyntaxError: On an unknown mechanism/modifier, a bad qualifier, an
            invalid address or prefix, or an unreasonable number of terms.
    """
    tokens = record.split()
    if not tokens or tokens[0].lower() != VERSION_TAG:
        raise SPFSyntaxError(f"record does not start with {VERSION_TAG}")
    if len(tokens) - 1 > MAX_TERMS:
        raise SPFSyntaxError(
            f"record contains more than {MAX_TERMS} terms, which no legitimate policy needs"
        )
    return tuple(_parse_term(token) for token in tokens[1:])


def _parse_term(token: str) -> SPFMechanism:
    """Parse one mechanism or modifier token.

    Raises:
        SPFSyntaxError: If the token is not a valid SPF term.
    """
    qualifier = "+"
    body = token
    has_qualifier = body[:1] in _QUALIFIERS
    if has_qualifier:
        qualifier, body = body[0], body[1:]

    match = _TERM_RE.match(body)
    if match is None:
        raise SPFSyntaxError(f"{token!r} is not a valid mechanism or modifier")

    name = match["name"].lower()
    separator = match["sep"]
    value = match["value"]

    if separator == "=":
        if has_qualifier:
            raise SPFSyntaxError(f"modifier {token!r} must not carry a qualifier")
        if name not in _MODIFIERS:
            raise SPFSyntaxError(f"unknown modifier {name!r}")
        if not value:
            raise SPFSyntaxError(f"modifier {name!r} requires a value")
        if not _is_host(value):
            raise SPFSyntaxError(f"modifier {name!r} has an invalid domain {value!r}")
        return SPFMechanism(
            raw=token,
            name=name,
            argument=value.rstrip("."),
            is_modifier=True,
        )

    if name not in _MECHANISMS:
        raise SPFSyntaxError(f"unknown mechanism {name!r}")

    if name == "all":
        if value:
            raise SPFSyntaxError(f"the all mechanism takes no argument (got {value!r})")
        return SPFMechanism(raw=token, name=name, qualifier=qualifier)

    if name in {"ip4", "ip6"}:
        address, cidr = _split_network(name, value, token)
        return SPFMechanism(
            raw=token,
            name=name,
            qualifier=qualifier,
            argument=address,
            cidr=cidr,
        )

    if name in {"include", "exists"}:
        if not value:
            raise SPFSyntaxError(f"mechanism {name!r} requires a domain")
        if "/" in value:
            raise SPFSyntaxError(f"mechanism {name!r} does not accept a prefix length")
        if not _is_host(value):
            raise SPFSyntaxError(f"mechanism {name!r} has an invalid domain {value!r}")
        return SPFMechanism(
            raw=token,
            name=name,
            qualifier=qualifier,
            argument=value.rstrip("."),
        )

    # a, mx and ptr: optional domain and optional prefix length.
    host, cidr = _split_host_prefix(value, token)
    return SPFMechanism(
        raw=token,
        name=name,
        qualifier=qualifier,
        argument=host.rstrip(".") if host else None,
        cidr=cidr,
    )


def _split_network(name: str, value: str, token: str) -> tuple[str, str | None]:
    """Validate an ``ip4:``/``ip6:`` argument and its prefix length.

    Returns:
        The normalized address and the prefix (``"/24"``) or ``None``.
    """
    if not value:
        raise SPFSyntaxError(f"mechanism {name!r} requires an address")

    match = _CIDR_RE.match(value)
    if match is None:  # pragma: no cover - the pattern matches every string
        raise SPFSyntaxError(f"{token!r} has an invalid address")
    host, cidr = match["host"], match["cidr"]

    if "//" in cidr:
        raise SPFSyntaxError(f"{token!r}: {name} accepts a single prefix length only")

    try:
        address = ipaddress.IPv4Address(host) if name == "ip4" else ipaddress.IPv6Address(host)
    except ValueError as exc:
        raise SPFSyntaxError(f"{token!r} does not contain a valid {name} address") from exc

    maximum = 32 if name == "ip4" else 128
    if cidr and int(cidr[1:]) > maximum:
        raise SPFSyntaxError(f"{token!r}: prefix length is larger than {maximum}")

    return str(address), cidr or None


def _split_host_prefix(value: str, token: str) -> tuple[str, str | None]:
    """Split the optional domain and optional prefix of an ``a``/``mx``/``ptr`` term."""
    match = _CIDR_RE.match(value)
    if match is None:  # pragma: no cover - the pattern matches every string
        raise SPFSyntaxError(f"{token!r} has an invalid domain")

    host, cidr = match["host"], match["cidr"]
    if cidr.startswith("//"):
        maximum, length = 128, int(cidr[2:])
    elif cidr.startswith("/"):
        maximum, length = 32, int(cidr[1:])
    else:
        maximum, length = 0, 0
    if length > maximum:
        raise SPFSyntaxError(f"{token!r}: prefix length is larger than {maximum}")

    if host and not _is_host(host):
        raise SPFSyntaxError(f"{token!r} has an invalid domain {host!r}")
    return host, cidr or None


def _is_host(value: str) -> bool:
    """Cheap syntax check for a domain used as an SPF argument.

    Deliberately not :func:`core.validator.normalize_domain`: SPF arguments may
    be single labels (``include:_spf``), and their validity as a real name is
    decided by the resolver, not by this parser.

    Macros are substituted with a placeholder before checking, because
    ``exists:%{i}._spf.example.com`` expands to a real name at evaluation time
    (RFC 7208 section 7) and is therefore valid syntax here. MailSentry does not
    expand macros: it has no message context to expand ``%{i}`` from.
    """
    candidate = _MACRO_RE.sub("x", value)
    return (
        bool(candidate)
        and len(candidate) <= 253
        and ".." not in candidate
        and _HOST_RE.match(candidate) is not None
    )


def _policy_warnings(
    terms: tuple[SPFMechanism, ...],
    effective_all: str | None,
) -> tuple[str, ...]:
    """Describe policy weaknesses that are valid syntax but poor security.

    ``effective_all`` may come from a ``redirect`` target, so the wording talks
    about the effective qualifier rather than claiming the top-level record
    contains an ``all`` mechanism.

    These are observations for the Phase 6 scoring engine, not verdicts: only
    ``fail`` (``-all``) actually rejects unauthorized senders, so every other
    ending is surfaced here.
    """
    warnings: list[str] = []
    mechanisms = [term for term in terms if not term.is_modifier]
    all_terms = [term for term in mechanisms if term.name == "all"]

    if effective_all is None:
        warnings.append(
            "No all mechanism: senders that match nothing get a Neutral result, "
            "so forged mail is not rejected."
        )
    elif effective_all == "+":
        warnings.append(
            "Effective all qualifier is +all: every sender passes, so the policy "
            "gives no protection against spoofing."
        )
    elif effective_all == "?":
        warnings.append(
            "Effective all qualifier is ?all (neutral): forged mail is neither rejected nor marked."
        )
    elif effective_all == "~":
        warnings.append(
            "Effective all qualifier is ~all (softfail): unauthorized mail is only "
            "marked, not rejected; -all is the strict setting."
        )

    if all_terms:
        first_all = mechanisms.index(all_terms[0])
        if first_all < len(mechanisms) - 1:
            warnings.append(
                "Mechanisms after the first all are never evaluated and should be removed."
            )
        if len(all_terms) > 1:
            warnings.append("More than one all mechanism is published; only the first is used.")

    if any(term.name == "ptr" for term in mechanisms):
        warnings.append(
            "ptr mechanism is deprecated (RFC 7208 section 5.5) and costs a slow "
            "reverse lookup; remove it."
        )

    return tuple(warnings)
