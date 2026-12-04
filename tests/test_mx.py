"""Tests for MX analysis, with the resolver's lookup methods mocked.

These tests cover the mail-routing semantics only: ordering, null MX, missing
MX records and exchanger host resolution. No network access is used.
"""

from __future__ import annotations

from unittest.mock import MagicMock

from core.exceptions import DNSLookupError, DNSTimeoutError, NoAnswerError, NXDomainError
from core.models import AppSettings, LookupStatus, MXRecord
from modules.dns_lookup import DNSResolver
from modules.mx_checker import check_mx


def _client() -> DNSResolver:
    """Build a resolver whose lookup methods are mocks."""
    client = DNSResolver(AppSettings(timeout=2.0), resolver=MagicMock())
    client.resolve_mx = MagicMock()
    client.resolve_a = MagicMock()
    client.resolve_aaaa = MagicMock()
    return client


def test_mx_records_are_sorted_by_priority_and_hosts_resolved() -> None:
    client = _client()
    client.resolve_mx.return_value = (
        MXRecord(host="mx2.example.com", priority=20),
        MXRecord(host="mx1.example.com", priority=10),
    )
    client.resolve_a.return_value = ("192.0.2.25",)
    client.resolve_aaaa.side_effect = NoAnswerError("No AAAA record is published.")

    result = check_mx(client, "example.com")

    assert result.status is LookupStatus.OK
    assert [record.priority for record in result.records] == [10, 20]
    assert result.records[0].host == "mx1.example.com"
    assert result.records[0].addresses == ("192.0.2.25",)
    assert result.records[0].error is None
    assert result.null_mx is False
    assert client.resolve_a.call_count == 2


def test_null_mx_is_reported_and_not_resolved() -> None:
    client = _client()
    client.resolve_mx.return_value = (MXRecord(host=".", priority=0),)

    result = check_mx(client, "example.com")

    assert result.status is LookupStatus.OK
    assert result.null_mx is True
    assert result.records[0].host == "."
    client.resolve_a.assert_not_called()
    client.resolve_aaaa.assert_not_called()


def test_null_mx_with_other_exchangers_keeps_all_records() -> None:
    client = _client()
    client.resolve_mx.return_value = (
        MXRecord(host="mx1.example.com", priority=10),
        MXRecord(host=".", priority=0),
    )

    result = check_mx(client, "example.com")

    assert result.null_mx is True
    assert len(result.records) == 2
    assert [record.priority for record in result.records] == [0, 10]
    client.resolve_a.assert_not_called()


def test_domain_without_mx_is_no_answer() -> None:
    client = _client()
    client.resolve_mx.side_effect = NoAnswerError("No MX record is published for example.com.")

    result = check_mx(client, "example.com")

    assert result.status is LookupStatus.NO_ANSWER
    assert result.records == ()
    assert result.error is None
    client.resolve_a.assert_not_called()


def test_nonexistent_domain_is_not_found() -> None:
    client = _client()
    client.resolve_mx.side_effect = NXDomainError("gone.example does not exist in DNS (NXDOMAIN).")

    result = check_mx(client, "gone.example")

    assert result.status is LookupStatus.NOT_FOUND
    assert "does not exist" in (result.error or "")


def test_mx_timeout_is_reported_without_host_lookups() -> None:
    client = _client()
    client.resolve_mx.side_effect = DNSTimeoutError(
        "DNS query for MX example.com timed out after 2s."
    )

    result = check_mx(client, "example.com")

    assert result.status is LookupStatus.TIMEOUT
    assert "timed out" in (result.error or "")
    client.resolve_a.assert_not_called()


def test_generic_dns_error_is_reported() -> None:
    client = _client()
    client.resolve_mx.side_effect = DNSLookupError("No nameserver answered.")

    result = check_mx(client, "example.com")

    assert result.status is LookupStatus.ERROR
    assert result.error == "No nameserver answered."


def test_unresolvable_exchanger_is_kept_with_error() -> None:
    client = _client()
    client.resolve_mx.return_value = (MXRecord(host="mx1.example.com", priority=10),)
    client.resolve_a.side_effect = NXDomainError(
        "mx1.example.com does not exist in DNS (NXDOMAIN)."
    )
    client.resolve_aaaa.side_effect = NoAnswerError("No AAAA record is published.")

    result = check_mx(client, "example.com")

    record = result.records[0]
    assert result.status is LookupStatus.OK
    assert record.host == "mx1.example.com"
    assert record.addresses == ()
    assert "does not exist" in (record.error or "")


def test_partial_address_failure_keeps_successful_family() -> None:
    client = _client()
    client.resolve_mx.return_value = (MXRecord(host="mx1.example.com", priority=10),)
    client.resolve_a.return_value = ("192.0.2.25",)
    client.resolve_aaaa.side_effect = DNSLookupError("AAAA lookup failed.")

    result = check_mx(client, "example.com")

    record = result.records[0]
    assert record.addresses == ("192.0.2.25",)
    assert record.error == "AAAA lookup failed."


def test_resolve_hosts_false_skips_address_lookups() -> None:
    client = _client()
    client.resolve_mx.return_value = (MXRecord(host="mx1.example.com", priority=10),)

    result = check_mx(client, "example.com", resolve_hosts=False)

    assert result.records[0].addresses == ()
    client.resolve_a.assert_not_called()
    client.resolve_aaaa.assert_not_called()
