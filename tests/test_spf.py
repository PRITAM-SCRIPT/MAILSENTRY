"""Tests for SPF analysis, with DNS mocked (no network access).

Coverage follows RFC 7208 behaviour a receiver would apply: selecting the SPF
record, permerror conditions (several records, bad syntax, lookup limit),
permissive ``all`` qualifiers, and the bounded ``include``/``redirect`` walk.
"""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from core.exceptions import DNSTimeoutError, NoAnswerError, NXDomainError
from core.models import AppSettings, DNSRecordSet, LookupStatus
from modules.dns_lookup import DNSResolver
from modules.spf_checker import MAX_TERMS, check_spf


def _client() -> DNSResolver:
    """Build a resolver whose TXT lookup is a mock."""
    client = DNSResolver(AppSettings(timeout=2.0), resolver=MagicMock())
    client.resolve_txt = MagicMock()
    return client


def test_valid_record_is_parsed_into_mechanisms() -> None:
    def txt(name: str) -> tuple[str, ...]:
        return {
            "example.com": (
                "google-site-verification=abc",
                "v=spf1 mx include:_spf.example.com ip4:192.0.2.0/24 -all",
            ),
            "_spf.example.com": ("v=spf1 ip4:192.0.2.0/24 -all",),
        }[name]

    client = _client()
    client.resolve_txt.side_effect = txt

    result = check_spf(client, "example.com")

    assert result.status is LookupStatus.OK
    assert result.is_valid is True
    assert result.records == ("v=spf1 mx include:_spf.example.com ip4:192.0.2.0/24 -all",)
    assert result.record == result.records[0]
    assert [term.name for term in result.mechanisms] == ["mx", "include", "ip4", "all"]
    assert result.all_qualifier == "-"
    assert result.errors == ()
    # mx, include and the included record's own terms are counted.
    assert result.lookup_count == 2


def test_ip4_term_keeps_address_and_prefix() -> None:
    client = _client()
    client.resolve_txt.return_value = ("v=spf1 ip4:192.0.2.10/32 ip6:2001:db8::/32 -all",)

    result = check_spf(client, "example.com")

    ip4, ip6 = result.mechanisms[0], result.mechanisms[1]
    assert (ip4.argument, ip4.cidr, ip4.qualifier) == ("192.0.2.10", "/32", "+")
    assert (ip6.argument, ip6.cidr) == ("2001:db8::", "/32")


def test_mechanisms_without_qualifier_default_to_pass() -> None:
    client = _client()
    client.resolve_txt.return_value = ("v=spf1 a mx -all",)

    result = check_spf(client, "example.com")

    assert [term.qualifier for term in result.mechanisms] == ["+", "+", "-"]
    assert result.mechanisms[0].argument is None


def test_multiple_spf_records_are_a_permerror() -> None:
    client = _client()
    client.resolve_txt.return_value = ("v=spf1 -all", "v=spf1 +all")

    result = check_spf(client, "example.com")

    assert result.status is LookupStatus.OK
    assert len(result.records) == 2
    assert result.record is None
    assert result.is_valid is False
    assert "requires exactly one" in result.errors[0]
    assert result.mechanisms == ()


def test_domain_without_spf_record_is_no_answer() -> None:
    client = _client()
    client.resolve_txt.return_value = ("google-site-verification=abc",)

    result = check_spf(client, "example.com")

    assert result.status is LookupStatus.NO_ANSWER
    assert result.records == ()
    assert result.is_valid is False


def test_domain_without_txt_records_is_no_answer() -> None:
    client = _client()
    client.resolve_txt.side_effect = NoAnswerError("No TXT record is published.")

    result = check_spf(client, "example.com")

    assert result.status is LookupStatus.NO_ANSWER
    assert result.error is None


def test_nonexistent_domain_is_not_found() -> None:
    client = _client()
    client.resolve_txt.side_effect = NXDomainError("gone.example does not exist in DNS (NXDOMAIN).")

    result = check_spf(client, "gone.example")

    assert result.status is LookupStatus.NOT_FOUND
    assert "does not exist" in (result.error or "")


def test_txt_timeout_is_reported() -> None:
    client = _client()
    client.resolve_txt.side_effect = DNSTimeoutError("TXT lookup timed out after 2s.")

    result = check_spf(client, "example.com")

    assert result.status is LookupStatus.TIMEOUT
    assert "timed out" in (result.error or "")


def test_prefetched_txt_set_avoids_a_second_query() -> None:
    client = _client()
    txt_set = DNSRecordSet(
        record_type="TXT",
        name="example.com",
        status=LookupStatus.OK,
        records=("v=spf1 -all",),
    )

    result = check_spf(client, "example.com", txt_set=txt_set)

    assert result.status is LookupStatus.OK
    assert result.record == "v=spf1 -all"
    client.resolve_txt.assert_not_called()


def test_failed_txt_set_is_propagated_instead_of_looking_up_again() -> None:
    client = _client()
    txt_set = DNSRecordSet(
        record_type="TXT",
        name="example.com",
        status=LookupStatus.TIMEOUT,
        error="DNS query for TXT example.com timed out after 2s.",
    )

    result = check_spf(client, "example.com", txt_set=txt_set)

    assert result.status is LookupStatus.TIMEOUT
    assert "timed out" in (result.error or "")
    client.resolve_txt.assert_not_called()


@pytest.mark.parametrize(
    ("qualifier", "fragment"),
    [
        ("+", "+all"),
        ("?", "?all"),
        ("~", "~all"),
    ],
)
def test_non_failing_all_qualifiers_are_warned_about(qualifier: str, fragment: str) -> None:
    client = _client()
    client.resolve_txt.return_value = (f"v=spf1 {qualifier}all",)

    result = check_spf(client, "example.com")

    assert result.all_qualifier == qualifier
    assert any(fragment in warning for warning in result.warnings)


def test_strict_fail_all_produces_no_policy_warning() -> None:
    client = _client()
    client.resolve_txt.return_value = ("v=spf1 -all",)

    result = check_spf(client, "example.com")

    assert result.all_qualifier == "-"
    assert result.warnings == ()


def test_redirect_with_permissive_all_is_warned_about() -> None:
    def txt(name: str) -> tuple[str, ...]:
        return {
            "example.com": ("v=spf1 redirect=_spf.example.com",),
            "_spf.example.com": ("v=spf1 mx ~all",),
        }[name]

    client = _client()
    client.resolve_txt.side_effect = txt

    result = check_spf(client, "example.com")

    assert result.all_qualifier == "~"
    assert any("~all" in warning for warning in result.warnings)
    assert not any("No all mechanism" in warning for warning in result.warnings)


def test_missing_all_mechanism_is_warned_about() -> None:
    client = _client()
    client.resolve_txt.return_value = ("v=spf1 mx ip4:192.0.2.10",)

    result = check_spf(client, "example.com")

    assert result.all_qualifier is None
    assert any("No all mechanism" in warning for warning in result.warnings)


def test_terms_after_all_and_multiple_all_are_warned_about() -> None:
    client = _client()
    client.resolve_txt.return_value = ("v=spf1 -all +all ip4:192.0.2.1",)

    result = check_spf(client, "example.com")

    assert result.is_valid is True
    assert any("never evaluated" in warning for warning in result.warnings)
    assert any("More than one all" in warning for warning in result.warnings)


def test_macro_in_exists_mechanism_is_valid_syntax() -> None:
    client = _client()
    client.resolve_txt.return_value = ("v=spf1 exists:%{i}._spf.example.com -all",)

    result = check_spf(client, "example.com")

    assert result.is_valid is True
    assert result.mechanisms[0].name == "exists"
    assert result.mechanisms[0].argument == "%{i}._spf.example.com"
    assert result.lookup_count == 1


def test_ptr_mechanism_is_reported_as_deprecated() -> None:
    client = _client()
    client.resolve_txt.return_value = ("v=spf1 ptr -all",)

    result = check_spf(client, "example.com")

    assert any("ptr mechanism is deprecated" in warning for warning in result.warnings)


@pytest.mark.parametrize(
    ("record", "fragment"),
    [
        ("v=spf1 unknown:example.com -all", "unknown mechanism"),
        ("v=spf1 +redirect=example.com", "must not carry a qualifier"),
        ("v=spf1 foo=bar -all", "unknown modifier"),
        ("v=spf1 all:example.com", "takes no argument"),
        ("v=spf1 ip4:999.1.1.1 -all", "valid ip4 address"),
        ("v=spf1 ip4:192.0.2.1/33 -all", "prefix length"),
        ("v=spf1 include -all", "requires a domain"),
        ("v=spf1 a:bad..name -all", "invalid domain"),
    ],
)
def test_malformed_records_are_reported(record: str, fragment: str) -> None:
    client = _client()
    client.resolve_txt.return_value = (record,)

    result = check_spf(client, "example.com")

    assert result.is_valid is False
    assert any(fragment in error for error in result.errors)


def test_too_many_terms_is_rejected() -> None:
    client = _client()
    terms = " ".join(f"ip4:192.0.2.{index}" for index in range(MAX_TERMS))
    client.resolve_txt.return_value = (f"v=spf1 {terms} -all",)

    result = check_spf(client, "example.com")

    assert any("more than" in error for error in result.errors)


def test_lookup_limit_is_exceeded_by_free_mechanisms() -> None:
    client = _client()
    client.resolve_txt.return_value = (
        "v=spf1 " + " ".join(f"a:a{index}.example.com" for index in range(11)) + " -all",
    )

    result = check_spf(client, "example.com")

    assert result.lookup_count == 11
    assert result.is_valid is False
    assert any("lookup limit exceeded" in error for error in result.errors)


def test_exactly_ten_lookups_is_still_valid() -> None:
    client = _client()
    client.resolve_txt.return_value = (
        "v=spf1 " + " ".join(f"a:a{index}.example.com" for index in range(10)) + " -all",
    )

    result = check_spf(client, "example.com")

    assert result.lookup_count == 10
    assert result.is_valid is True


def test_includes_are_counted_and_expanded() -> None:
    def txt(name: str) -> tuple[str, ...]:
        return {
            "example.com": ("v=spf1 include:_spf.example.com -all",),
            "_spf.example.com": ("v=spf1 include:_more.example.com a -all",),
            "_more.example.com": ("v=spf1 ip4:192.0.2.0/24 -all",),
        }[name]

    client = _client()
    client.resolve_txt.side_effect = txt

    result = check_spf(client, "example.com")

    assert result.is_valid is True
    # include + include + a = 3 lookups across the chain.
    assert result.lookup_count == 3
    assert [term.name for term in result.mechanisms] == ["include", "all"]


def test_redirect_modifier_counts_as_a_lookup() -> None:
    def txt(name: str) -> tuple[str, ...]:
        return {
            "example.com": ("v=spf1 redirect=_spf.example.com",),
            "_spf.example.com": ("v=spf1 mx -all",),
        }[name]

    client = _client()
    client.resolve_txt.side_effect = txt

    result = check_spf(client, "example.com")

    assert result.mechanisms[0].is_modifier is True
    assert result.mechanisms[0].name == "redirect"
    assert result.lookup_count == 2
    # redirect replaces the rest of the evaluation, so its all ending applies.
    assert result.all_qualifier == "-"
    assert result.warnings == ()


def test_include_without_spf_record_is_a_permerror() -> None:
    def txt(name: str) -> tuple[str, ...]:
        return {
            "example.com": ("v=spf1 include:_spf.example.com -all",),
            "_spf.example.com": ("some-other-txt=1",),
        }[name]

    client = _client()
    client.resolve_txt.side_effect = txt

    result = check_spf(client, "example.com")

    assert result.is_valid is False
    assert any("publishes no SPF record" in error for error in result.errors)


def test_include_dns_failure_is_inconclusive_not_a_permerror() -> None:
    def txt(name: str) -> tuple[str, ...]:
        if name == "example.com":
            return ("v=spf1 include:_spf.example.com -all",)
        raise DNSTimeoutError("TXT lookup timed out after 2s.")

    client = _client()
    client.resolve_txt.side_effect = txt

    result = check_spf(client, "example.com")

    assert result.is_valid is True
    assert any("Could not expand" in warning for warning in result.warnings)


def test_include_loop_is_detected_and_stopped() -> None:
    client = _client()
    client.resolve_txt.return_value = ("v=spf1 include:example.com -all",)

    result = check_spf(client, "example.com")

    assert any("loop detected" in warning for warning in result.warnings)
    assert client.resolve_txt.call_count == 1


def test_lookup_budget_bounds_total_queries() -> None:
    """A chain longer than the limit must stop querying, not walk forever."""
    chain = {
        f"d{index}.example.com": (f"v=spf1 include:d{index + 1}.example.com -all",)
        for index in range(50)
    }
    chain["d50.example.com"] = ("v=spf1 -all",)
    chain["example.com"] = ("v=spf1 include:d0.example.com -all",)

    client = _client()
    client.resolve_txt.side_effect = lambda name: chain[name]

    result = check_spf(client, "example.com")

    assert result.is_valid is False
    assert any("lookup limit exceeded" in error for error in result.errors)
    assert client.resolve_txt.call_count <= result.lookup_limit + 1
