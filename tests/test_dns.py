"""Tests for the DNS layer, using a mocked resolver (no network access).

The mock replaces ``dns.resolver.Resolver`` itself, so these tests never send a
packet and never depend on the machine's resolver configuration.
"""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import MagicMock

import dns.exception
import dns.resolver
import pytest

from core.exceptions import (
    DNSLookupError,
    DNSTimeoutError,
    NoAnswerError,
    NXDomainError,
)
from core.models import AppSettings, LookupStatus
from modules.dns_lookup import MAX_RECORDS, DNSResolver, collect_dns_records

TIMEOUT = 2.0


def _client() -> tuple[DNSResolver, MagicMock]:
    """Return a resolver plus the mocked dnspython backend it talks to."""
    backend = MagicMock()
    return DNSResolver(AppSettings(timeout=TIMEOUT), resolver=backend), backend


def _a(address: str) -> SimpleNamespace:
    """Fake A/AAAA rdata (dnspython exposes ``.address``)."""
    return SimpleNamespace(address=address)


def _txt(*chunks: str) -> SimpleNamespace:
    """Fake TXT rdata split into character-strings."""
    return SimpleNamespace(strings=[chunk.encode("utf-8") for chunk in chunks])


def _mx(preference: int, exchange: str) -> SimpleNamespace:
    """Fake MX rdata with a preference and an exchange name."""
    return SimpleNamespace(preference=preference, exchange=exchange)


def _answers_by_type(mapping: dict[str, object]):
    """Build a ``resolve`` side effect that answers per record type."""

    def side_effect(name: str, record_type: str):
        value = mapping[record_type]
        if isinstance(value, BaseException):
            raise value
        return value

    return side_effect


def test_resolver_applies_configured_timeout() -> None:
    _, backend = _client()

    assert backend.timeout == TIMEOUT
    assert backend.lifetime == TIMEOUT


def test_resolve_a_returns_addresses() -> None:
    resolver, backend = _client()
    backend.resolve.return_value = [_a("192.0.2.10"), _a("192.0.2.11")]

    assert resolver.resolve_a("example.com") == ("192.0.2.10", "192.0.2.11")
    backend.resolve.assert_called_once_with("example.com", "A")


def test_resolve_aaaa_returns_addresses() -> None:
    resolver, backend = _client()
    backend.resolve.return_value = [_a("2001:db8::1")]

    assert resolver.resolve_aaaa("example.com") == ("2001:db8::1",)
    backend.resolve.assert_called_once_with("example.com", "AAAA")


def test_resolve_txt_joins_character_strings() -> None:
    resolver, backend = _client()
    backend.resolve.return_value = [_txt("v=spf1 ", "include:_spf.", "example.com -all")]

    assert resolver.resolve_txt("example.com") == ("v=spf1 include:_spf.example.com -all",)


def test_resolve_txt_keeps_records_separate() -> None:
    resolver, backend = _client()
    backend.resolve.return_value = [_txt("v=spf1 -all"), _txt("google-site-verification=abc")]

    assert resolver.resolve_txt("example.com") == (
        "v=spf1 -all",
        "google-site-verification=abc",
    )


def test_resolve_txt_replaces_undecodable_bytes() -> None:
    resolver, backend = _client()
    backend.resolve.return_value = [SimpleNamespace(strings=[b"v=spf1 \xff -all"])]

    assert "\ufffd" in resolver.resolve_txt("example.com")[0]


def test_resolve_a_caps_record_count() -> None:
    resolver, backend = _client()
    backend.resolve.return_value = [_a(f"192.0.2.{index}") for index in range(MAX_RECORDS + 5)]

    assert len(resolver.resolve_a("example.com")) == MAX_RECORDS


def test_resolve_mx_parses_preference_and_host() -> None:
    resolver, backend = _client()
    backend.resolve.return_value = [_mx(10, "mx1.example.com."), _mx(0, ".")]

    records = resolver.resolve_mx("example.com")

    assert records[0].host == "mx1.example.com"
    assert records[0].priority == 10
    assert records[1].host == "."
    assert records[1].priority == 0


@pytest.mark.parametrize(
    ("error", "expected", "match"),
    [
        (dns.resolver.NXDOMAIN(), NXDomainError, "does not exist"),
        (dns.resolver.NoAnswer(), NoAnswerError, "No A record"),
        (dns.exception.Timeout(TIMEOUT), DNSTimeoutError, "timed out"),
        (dns.resolver.LifetimeTimeout(TIMEOUT), DNSTimeoutError, "timed out"),
        (dns.resolver.NoNameservers(), DNSLookupError, "No nameserver"),
        (dns.exception.DNSException("boom"), DNSLookupError, "failed: boom"),
    ],
)
def test_dns_failures_are_translated(
    error: Exception, expected: type[Exception], match: str
) -> None:
    resolver, backend = _client()
    backend.resolve.side_effect = error

    with pytest.raises(expected, match=match):
        resolver.resolve_a("example.com")


def test_unsupported_record_type_is_rejected() -> None:
    resolver, _ = _client()

    with pytest.raises(DNSLookupError, match="Unsupported DNS record type"):
        resolver._answers("example.com", "CNAME")


def test_collect_rejects_record_types_it_cannot_return() -> None:
    resolver, _ = _client()

    with pytest.raises(DNSLookupError, match="Cannot collect"):
        collect_dns_records(resolver, "example.com", ("CNAME",))


def test_collect_returns_one_result_per_type() -> None:
    resolver, backend = _client()
    backend.resolve.side_effect = _answers_by_type(
        {
            "A": [_a("192.0.2.10")],
            "AAAA": [_a("2001:db8::1")],
            "TXT": [_txt("v=spf1 -all")],
        }
    )

    record_sets = collect_dns_records(resolver, "example.com")

    assert [record_set.record_type for record_set in record_sets] == ["A", "AAAA", "TXT"]
    assert all(record_set.status is LookupStatus.OK for record_set in record_sets)
    assert record_sets[0].records == ("192.0.2.10",)
    assert record_sets[2].records == ("v=spf1 -all",)


def test_collect_reports_missing_type_without_stopping() -> None:
    resolver, backend = _client()
    backend.resolve.side_effect = _answers_by_type(
        {
            "A": [_a("192.0.2.10")],
            "AAAA": dns.resolver.NoAnswer(),
            "TXT": [_txt("v=spf1 -all")],
        }
    )

    record_sets = collect_dns_records(resolver, "example.com")

    assert [record_set.status for record_set in record_sets] == [
        LookupStatus.OK,
        LookupStatus.NO_ANSWER,
        LookupStatus.OK,
    ]
    assert record_sets[1].records == ()
    assert record_sets[1].error is None
    assert backend.resolve.call_count == 3


def test_collect_stops_on_nxdomain_and_marks_every_type() -> None:
    resolver, backend = _client()
    backend.resolve.side_effect = dns.resolver.NXDOMAIN()

    record_sets = collect_dns_records(resolver, "gone.example")

    assert all(record_set.status is LookupStatus.NOT_FOUND for record_set in record_sets)
    assert "does not exist" in (record_sets[0].error or "")
    assert backend.resolve.call_count == 1


def test_collect_stops_on_timeout_and_marks_remaining_types_skipped() -> None:
    resolver, backend = _client()
    backend.resolve.side_effect = dns.exception.Timeout(TIMEOUT)

    record_sets = collect_dns_records(resolver, "example.com")

    assert [record_set.status for record_set in record_sets] == [
        LookupStatus.TIMEOUT,
        LookupStatus.SKIPPED,
        LookupStatus.SKIPPED,
    ]
    assert "timed out" in (record_sets[0].error or "")
    assert "Not queried" in (record_sets[1].error or "")
    assert backend.resolve.call_count == 1


def test_collect_reports_generic_lookup_error() -> None:
    resolver, backend = _client()
    backend.resolve.side_effect = dns.resolver.NoNameservers()

    record_sets = collect_dns_records(resolver, "example.com")

    assert [record_set.status for record_set in record_sets] == [
        LookupStatus.ERROR,
        LookupStatus.SKIPPED,
        LookupStatus.SKIPPED,
    ]
    assert "No nameserver" in (record_sets[0].error or "")
