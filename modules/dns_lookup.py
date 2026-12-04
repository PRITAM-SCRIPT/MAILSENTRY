"""DNS lookups for MailSentry (Phase 2).

This is the only module that talks to a name server. It wraps
:class:`dns.resolver.Resolver` so that the rest of the project never imports
dnspython or deals with its exception types.

Design notes
------------
* One resolver object per assessment, configured with the ``--timeout`` value
  from :class:`~core.models.AppSettings`. Both ``timeout`` (single query) and
  ``lifetime`` (whole resolution, including retries) are set, otherwise
  dnspython would keep its own defaults and ``--timeout`` would be a lie.
* dnspython failures are translated into the typed exceptions from
  :mod:`core.exceptions`. "No answer" and "name does not exist" are different
  facts and stay distinguishable at the call site.
* TXT records may be split into several character-strings; they are joined
  before decoding because that is what the record means (RFC 7208 requires this
  for SPF, and DKIM keys are commonly split too).
* Nothing here expands or evaluates record contents. Parsing a TXT value is the
  job of the SPF/DKIM/DMARC checkers.
"""

from __future__ import annotations

import logging
from collections.abc import Iterable

import dns.exception
import dns.resolver

from core.exceptions import (
    DNSLookupError,
    DNSTimeoutError,
    NoAnswerError,
    NXDomainError,
)
from core.models import AppSettings, DNSRecordSet, LookupStatus, MXRecord

_log = logging.getLogger("mailsentry.dns")

MAX_RECORDS = 100
"""Upper bound on records kept per query.

A hostile or broken zone can return a very large RRset. Truncating keeps memory
and terminal output bounded; the truncation is logged so it is never silent.
"""

DEFAULT_RECORD_TYPES: tuple[str, ...] = ("A", "AAAA", "TXT")
"""Record types collected for the default DNS overview."""

_RECORD_METHODS: dict[str, str] = {
    "A": "resolve_a",
    "AAAA": "resolve_aaaa",
    "TXT": "resolve_txt",
}

_SUPPORTED_RECORD_TYPES = frozenset({"A", "AAAA", "TXT", "MX"})


class DNSResolver:
    """Thin, typed wrapper around a dnspython resolver.

    Args:
        settings: Runtime settings; only ``timeout`` is used here.
        resolver: Optional pre-built resolver, injected by tests so unit tests
            never touch the network.
    """

    def __init__(
        self,
        settings: AppSettings,
        resolver: dns.resolver.Resolver | None = None,
    ) -> None:
        """Store the settings and configure (or accept) the backend resolver."""
        self._settings = settings
        self._resolver = resolver if resolver is not None else dns.resolver.Resolver()
        self._resolver.timeout = settings.timeout
        self._resolver.lifetime = settings.timeout

    @property
    def timeout(self) -> float:
        """Configured query timeout in seconds."""
        return self._settings.timeout

    def resolve_a(self, domain: str) -> tuple[str, ...]:
        """Return the IPv4 addresses of ``domain``.

        Raises:
            DNSLookupError: On any DNS failure, with subclasses for NXDOMAIN,
                missing records and timeouts.
        """
        return tuple(str(rdata.address) for rdata in self._answers(domain, "A"))

    def resolve_aaaa(self, domain: str) -> tuple[str, ...]:
        """Return the IPv6 addresses of ``domain``.

        Raises:
            DNSLookupError: On any DNS failure, with subclasses for NXDOMAIN,
                missing records and timeouts.
        """
        return tuple(str(rdata.address) for rdata in self._answers(domain, "AAAA"))

    def resolve_txt(self, domain: str) -> tuple[str, ...]:
        """Return the TXT records of ``domain`` as decoded strings.

        Multi-string records are concatenated before decoding, which is the
        value a DNS client is supposed to see (RFC 1035 / RFC 7208).

        Raises:
            DNSLookupError: On any DNS failure, with subclasses for NXDOMAIN,
                missing records and timeouts.
        """
        values: list[str] = []
        for rdata in self._answers(domain, "TXT"):
            raw = b"".join(rdata.strings)
            # TXT bytes are arbitrary; replace undecodable sequences lazily
            # instead of crashing the whole assessment on one bad record.
            values.append(raw.decode("utf-8", errors="replace"))
        return tuple(values)

    def resolve_mx(self, domain: str) -> tuple[MXRecord, ...]:
        """Return the MX targets of ``domain``, preserving answer order.

        The root exchange ``.`` (RFC 7505 null MX) is kept as ``.`` so the MX
        checker can recognise it; every other host loses its trailing root dot.

        Raises:
            DNSLookupError: On any DNS failure, with subclasses for NXDOMAIN,
                missing records and timeouts.
        """
        records: list[MXRecord] = []
        for rdata in self._answers(domain, "MX"):
            host = str(rdata.exchange).rstrip(".") or "."
            records.append(MXRecord(host=host, priority=int(rdata.preference)))
        return tuple(records)

    def _answers(self, name: str, record_type: str) -> list:
        """Run one query and translate dnspython exceptions.

        Args:
            name: Domain or host name to query.
            record_type: One of the types in ``_SUPPORTED_RECORD_TYPES``.

        Returns:
            The answer records, capped at :data:`MAX_RECORDS`.

        Raises:
            DNSLookupError: For unsupported record types and any resolver error.
        """
        if record_type not in _SUPPORTED_RECORD_TYPES:
            raise DNSLookupError(
                f"Unsupported DNS record type {record_type!r}; "
                f"supported types are {', '.join(sorted(_SUPPORTED_RECORD_TYPES))}."
            )

        try:
            answer = self._resolver.resolve(name, record_type)
        except dns.resolver.NXDOMAIN as exc:
            raise NXDomainError(f"{name} does not exist in DNS (NXDOMAIN).") from exc
        except dns.resolver.NoAnswer as exc:
            raise NoAnswerError(f"No {record_type} record is published for {name}.") from exc
        except (dns.resolver.LifetimeTimeout, dns.exception.Timeout) as exc:
            raise DNSTimeoutError(
                f"DNS query for {record_type} {name} timed out after {self._settings.timeout:g}s."
            ) from exc
        except dns.resolver.NoNameservers as exc:
            raise DNSLookupError(
                f"No nameserver returned a usable {record_type} answer for {name}."
            ) from exc
        except dns.exception.DNSException as exc:
            raise DNSLookupError(f"DNS query for {record_type} {name} failed: {exc}") from exc

        records = list(answer)
        if len(records) > MAX_RECORDS:
            _log.warning(
                "%s query for %s returned %d records; keeping the first %d.",
                record_type,
                name,
                len(records),
                MAX_RECORDS,
            )
            records = records[:MAX_RECORDS]
        return records


def collect_dns_records(
    resolver: DNSResolver,
    domain: str,
    record_types: Iterable[str] = DEFAULT_RECORD_TYPES,
) -> tuple[DNSRecordSet, ...]:
    """Look up several record types and return them as result sets.

    DNS failures are recorded per type instead of raised, so ``domain`` can
    still show partial results. Two failures stop further queries because they
    apply to the whole name: NXDOMAIN (nothing exists) and a timeout or resolver
    error (every remaining query would spend the same timeout again). In that
    case the types that were never queried are marked ``SKIPPED`` rather than
    blamed for a failure that was not theirs.

    Args:
        resolver: Configured resolver.
        domain: Normalized ASCII domain.
        record_types: Record types to query; only A, AAAA and TXT are supported.

    Returns:
        One :class:`DNSRecordSet` per requested type, in request order.

    Raises:
        DNSLookupError: If a requested record type cannot be collected here.
    """
    types = tuple(record_types)
    for record_type in types:
        if record_type not in _RECORD_METHODS:
            raise DNSLookupError(
                f"Cannot collect {record_type!r} records here; "
                f"supported types are {', '.join(sorted(_RECORD_METHODS))}."
            )

    results: list[DNSRecordSet] = []
    for index, record_type in enumerate(types):
        method = getattr(resolver, _RECORD_METHODS[record_type])
        try:
            values = method(domain)
        except NoAnswerError:
            results.append(
                DNSRecordSet(
                    record_type=record_type,
                    name=domain,
                    status=LookupStatus.NO_ANSWER,
                )
            )
            continue
        except (NXDomainError, DNSTimeoutError, DNSLookupError) as exc:
            if isinstance(exc, NXDomainError):
                # NXDOMAIN is about the name, so every type really is absent.
                results.extend(
                    DNSRecordSet(
                        record_type=remaining,
                        name=domain,
                        status=LookupStatus.NOT_FOUND,
                        error=str(exc),
                    )
                    for remaining in types[index:]
                )
            else:
                failed = isinstance(exc, DNSTimeoutError)
                status = LookupStatus.TIMEOUT if failed else LookupStatus.ERROR
                reason = "timed out" if failed else "failed"
                results.append(
                    DNSRecordSet(
                        record_type=record_type,
                        name=domain,
                        status=status,
                        error=str(exc),
                    )
                )
                results.extend(
                    DNSRecordSet(
                        record_type=remaining,
                        name=domain,
                        status=LookupStatus.SKIPPED,
                        error=f"Not queried: the {record_type} lookup {reason}.",
                    )
                    for remaining in types[index + 1 :]
                )
            break
        results.append(
            DNSRecordSet(
                record_type=record_type,
                name=domain,
                status=LookupStatus.OK,
                records=values,
            )
        )
    return tuple(results)
