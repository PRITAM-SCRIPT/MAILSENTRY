"""MX (mail exchanger) analysis for MailSentry (Phase 2).

The MX records decide which servers receive mail for a domain, so they are the
first place an attacker or a misconfiguration shows up. This module adds the
mail-routing semantics that a raw DNS answer does not carry:

* records are ordered by preference (lower value = tried first);
* an RFC 7505 null MX (``0 .``) is a deliberate "no mail here" statement;
* the A/AAAA addresses of every exchanger are resolved, because an MX pointing
  at a host that does not resolve cannot deliver mail;
* a domain without MX records is reported as ``NO_ANSWER`` (mail then falls
  back to the domain's A/AAAA record per RFC 5321), never as a failure.

No scoring happens here. The module reports what exists; Phase 6 decides what
it means.
"""

from __future__ import annotations

from core.exceptions import DNSLookupError, DNSTimeoutError, NoAnswerError, NXDomainError
from core.models import LookupStatus, MXRecord, MXRecordSet
from modules.dns_lookup import DNSResolver

NULL_MX_HOST = "."
"""Root name used by an RFC 7505 null MX record."""


def check_mx(
    resolver: DNSResolver,
    domain: str,
    *,
    resolve_hosts: bool = True,
) -> MXRecordSet:
    """Assess the MX configuration of ``domain``.

    Args:
        resolver: Configured DNS resolver.
        domain: Normalized ASCII domain.
        resolve_hosts: Set to ``False`` to skip A/AAAA lookups for the
            exchangers (used when only the published records matter).

    Returns:
        An :class:`MXRecordSet`. DNS failures are reported through ``status``
        and ``error`` rather than raised, so one unreachable check cannot abort
        an assessment.
    """
    try:
        records = resolver.resolve_mx(domain)
    except NoAnswerError:
        return MXRecordSet(domain=domain, status=LookupStatus.NO_ANSWER)
    except NXDomainError as exc:
        return MXRecordSet(domain=domain, status=LookupStatus.NOT_FOUND, error=str(exc))
    except DNSTimeoutError as exc:
        return MXRecordSet(domain=domain, status=LookupStatus.TIMEOUT, error=str(exc))
    except DNSLookupError as exc:
        return MXRecordSet(domain=domain, status=LookupStatus.ERROR, error=str(exc))

    # RFC 5321 preference order: lowest number is tried first, ties by host so
    # output is deterministic across resolvers that shuffle equal priorities.
    ordered = tuple(sorted(records, key=lambda record: (record.priority, record.host)))
    null_mx = any(record.host == NULL_MX_HOST for record in ordered)

    if not resolve_hosts or null_mx:
        return MXRecordSet(
            domain=domain,
            status=LookupStatus.OK,
            records=ordered,
            null_mx=null_mx,
        )

    enriched = tuple(_resolve_host(resolver, record) for record in ordered)
    return MXRecordSet(
        domain=domain,
        status=LookupStatus.OK,
        records=enriched,
        null_mx=null_mx,
    )


def _resolve_host(resolver: DNSResolver, record: MXRecord) -> MXRecord:
    """Attach the IP addresses of one MX host.

    A host with no address, or with a broken lookup, keeps its record and gains
    an ``error`` note; the rest of the MX set is still returned.
    """
    addresses: list[str] = []
    errors: list[str] = []
    for lookup in (resolver.resolve_a, resolver.resolve_aaaa):
        try:
            addresses.extend(lookup(record.host))
        except NoAnswerError:
            continue
        except DNSLookupError as exc:
            errors.append(str(exc))

    return record.model_copy(
        update={
            "addresses": tuple(addresses),
            "error": "; ".join(errors) or None,
        }
    )
