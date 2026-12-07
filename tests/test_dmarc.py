"""Tests for DMARC policy analysis, with DNS mocked (no network access).

Every test supplies the TXT values itself, so no resolver or network is needed.
The cases map to RFC 7489: the record must start with ``v=DMARC1``, ``p=`` is
mandatory, ``sp=`` falls back to ``p=``, and malformed tags are findings rather
than exceptions.
"""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from core.exceptions import DNSLookupError, DNSTimeoutError, NoAnswerError, NXDomainError
from core.models import AppSettings, LookupStatus
from modules.dmarc_checker import check_dmarc
from modules.dns_lookup import DNSResolver


def _client() -> DNSResolver:
    """Build a resolver whose TXT lookup is a mock."""
    client = DNSResolver(AppSettings(timeout=2.0), resolver=MagicMock())
    client.resolve_txt = MagicMock()
    return client


def _record(**tags: str) -> str:
    """Build a DMARC tag list in the given order."""
    return "; ".join(f"{name}={value}" for name, value in tags.items())


def _single(record: str):
    """Check one record and return the parsed result."""
    client = _client()
    client.resolve_txt.return_value = (record,)
    return client, check_dmarc(client, "example.com")


def test_valid_reject_policy_parses_every_tag() -> None:
    record = _record(
        v="DMARC1",
        p="reject",
        sp="quarantine",
        pct="100",
        rua="mailto:reports@example.com",
        ruf="mailto:forensic@example.com",
        adkim="s",
        aspf="s",
        fo="1",
        rf="afrf",
        ri="3600",
    )
    client, result = _single(record)

    assert client.resolve_txt.call_args.args == ("_dmarc.example.com",)
    assert result.status is LookupStatus.OK
    assert result.is_valid is True
    assert result.record == record
    assert result.policy == "reject"
    assert result.subdomain_policy == "quarantine"
    assert result.effective_subdomain_policy == "quarantine"
    assert result.pct == 100
    assert result.effective_pct == 100
    assert result.rua == ("mailto:reports@example.com",)
    assert result.ruf == ("mailto:forensic@example.com",)
    assert result.adkim == "s"
    assert result.aspf == "s"
    assert result.fo == "1"
    assert result.rf == "afrf"
    assert result.ri == 3600
    assert result.errors == ()
    assert result.warnings == ()
    assert result.tag("p") == "reject"


def test_missing_record_is_no_answer_not_an_error() -> None:
    client = _client()
    client.resolve_txt.side_effect = NoAnswerError("No TXT record is published.")

    result = check_dmarc(client, "example.com")

    assert result.status is LookupStatus.NO_ANSWER
    assert result.record is None
    assert result.errors == ()
    assert result.error is None


def test_nonexistent_name_is_not_found() -> None:
    client = _client()
    client.resolve_txt.side_effect = NXDomainError("No such name (NXDOMAIN).")

    result = check_dmarc(client, "example.com")

    assert result.status is LookupStatus.NOT_FOUND
    assert result.record is None


def test_txt_timeout_is_reported() -> None:
    client = _client()
    client.resolve_txt.side_effect = DNSTimeoutError("TXT lookup timed out after 2s.")

    result = check_dmarc(client, "example.com")

    assert result.status is LookupStatus.TIMEOUT
    assert "timed out" in (result.error or "")


def test_resolver_error_is_reported() -> None:
    client = _client()
    client.resolve_txt.side_effect = DNSLookupError("No nameserver answered.")

    result = check_dmarc(client, "example.com")

    assert result.status is LookupStatus.ERROR
    assert "nameserver" in (result.error or "")


def test_txt_without_a_dmarc_record_is_no_answer() -> None:
    client = _client()
    client.resolve_txt.return_value = ("google-site-verification=abc",)

    result = check_dmarc(client, "example.com")

    assert result.status is LookupStatus.NO_ANSWER


def test_empty_txt_value_is_ignored() -> None:
    client = _client()
    client.resolve_txt.return_value = ("",)

    result = check_dmarc(client, "example.com")

    assert result.status is LookupStatus.NO_ANSWER


def test_p_none_is_flagged_but_kept() -> None:
    client, result = _single("v=DMARC1; p=none; rua=mailto:reports@example.com")

    assert result.policy == "none"
    assert result.effective_subdomain_policy == "none"
    assert result.is_valid is True
    assert any("only monitors" in warning for warning in result.warnings)
    assert any("deliberate first step" in warning for warning in result.warnings)


def test_quarantine_policy_is_valid() -> None:
    _client_, result = _single("v=DMARC1; p=quarantine; rua=mailto:reports@example.com")

    assert result.policy == "quarantine"
    assert result.is_valid is True
    assert result.warnings == ()


def test_subdomain_policy_falls_back_to_parent() -> None:
    _client_, result = _single("v=DMARC1; p=reject; rua=mailto:reports@example.com")

    assert result.subdomain_policy is None
    assert result.effective_subdomain_policy == "reject"


def test_explicit_subdomain_policy_is_reported() -> None:
    _client_, result = _single("v=DMARC1; p=reject; sp=quarantine; rua=mailto:reports@example.com")

    assert result.subdomain_policy == "quarantine"
    assert result.effective_subdomain_policy == "quarantine"


def test_weak_subdomain_policy_is_warned_about() -> None:
    _client_, result = _single("v=DMARC1; p=reject; sp=none; rua=mailto:reports@example.com")

    assert result.is_valid is True
    assert any("subdomains bypass" in warning for warning in result.warnings)


def test_invalid_subdomain_policy_is_an_error_and_falls_back() -> None:
    _client_, result = _single("v=DMARC1; p=reject; sp=block; rua=mailto:reports@example.com")

    assert result.is_valid is False
    assert any("Invalid sp=" in error for error in result.errors)
    assert result.subdomain_policy is None
    assert result.effective_subdomain_policy == "reject"


def test_missing_policy_is_an_error() -> None:
    _client_, result = _single("v=DMARC1; rua=mailto:reports@example.com")

    assert result.is_valid is False
    assert any("no p= policy" in error for error in result.errors)


def test_invalid_policy_value_is_an_error() -> None:
    _client_, result = _single("v=DMARC1; p=block; rua=mailto:reports@example.com")

    assert result.is_valid is False
    assert result.policy is None
    assert any("Invalid p=" in error for error in result.errors)


@pytest.mark.parametrize("value", ["0", "50", "100"])
def test_pct_within_bounds_is_accepted(value: str) -> None:
    _client_, result = _single(f"v=DMARC1; p=reject; pct={value}; rua=mailto:reports@example.com")

    assert result.pct == int(value)
    assert not any("pct" in error for error in result.errors)


@pytest.mark.parametrize("value", ["101", "-1", "abc", "10.5", ""])
def test_pct_outside_bounds_is_an_error(value: str) -> None:
    _client_, result = _single(f"v=DMARC1; p=reject; pct={value}; rua=mailto:reports@example.com")

    assert result.is_valid is False
    assert any("pct" in error for error in result.errors)


def test_pct_absent_defaults_to_100() -> None:
    _client_, result = _single("v=DMARC1; p=reject; rua=mailto:reports@example.com")

    assert result.pct is None
    assert result.effective_pct == 100


def test_pct_below_100_is_warned_about() -> None:
    _client_, result = _single("v=DMARC1; p=reject; pct=25; rua=mailto:reports@example.com")

    assert result.pct == 25
    assert any("only 25%" in warning for warning in result.warnings)


def test_multiple_report_uris_are_parsed() -> None:
    _client_, result = _single(
        "v=DMARC1; p=reject; "
        "rua=mailto:one@example.com,mailto:two@example.net; "
        "ruf=mailto:forensic@example.com"
    )

    assert result.rua == ("mailto:one@example.com", "mailto:two@example.net")
    assert result.ruf == ("mailto:forensic@example.com",)
    assert result.errors == ()


def test_non_mailto_report_uri_is_an_error() -> None:
    _client_, result = _single("v=DMARC1; p=reject; rua=https://example.com/report")

    assert result.is_valid is False
    assert any("not a mailto: URI" in error for error in result.errors)


def test_empty_rua_is_an_error() -> None:
    _client_, result = _single("v=DMARC1; p=reject; rua=")

    assert result.is_valid is False
    assert any("present but empty" in error for error in result.errors)


def test_alignment_values_are_stored() -> None:
    _client_, result = _single(
        "v=DMARC1; p=reject; adkim=s; aspf=r; rua=mailto:reports@example.com"
    )

    assert result.adkim == "s"
    assert result.aspf == "r"
    assert result.errors == ()


@pytest.mark.parametrize("tag", ["adkim", "aspf"])
def test_invalid_alignment_is_an_error(tag: str) -> None:
    _client_, result = _single(f"v=DMARC1; p=reject; {tag}=strict; rua=mailto:reports@example.com")

    assert result.is_valid is False
    assert any(f"Invalid {tag}=" in error for error in result.errors)


def test_failure_options_accept_a_list() -> None:
    _client_, result = _single("v=DMARC1; p=reject; fo=d:s; rua=mailto:reports@example.com")

    assert result.fo == "d:s"
    assert result.errors == ()


def test_invalid_failure_option_is_an_error() -> None:
    _client_, result = _single("v=DMARC1; p=reject; fo=z; rua=mailto:reports@example.com")

    assert result.is_valid is False
    assert any("Invalid fo=" in error for error in result.errors)


def test_report_format_is_stored() -> None:
    _client_, result = _single("v=DMARC1; p=reject; rf=afrf; rua=mailto:reports@example.com")

    assert result.rf == "afrf"
    assert result.errors == ()


def test_invalid_report_format_is_an_error() -> None:
    _client_, result = _single("v=DMARC1; p=reject; rf=xml; rua=mailto:reports@example.com")

    assert result.is_valid is False
    assert any("Invalid rf=" in error for error in result.errors)


@pytest.mark.parametrize("value", ["0", "abc", "-5", ""])
def test_invalid_report_interval_is_an_error(value: str) -> None:
    _client_, result = _single(f"v=DMARC1; p=reject; ri={value}; rua=mailto:reports@example.com")

    assert result.is_valid is False
    assert any("Invalid ri=" in error for error in result.errors)


def test_unknown_tag_is_warned_about() -> None:
    _client_, result = _single("v=DMARC1; p=reject; x=1; rua=mailto:reports@example.com")

    assert result.is_valid is True
    assert any("Unknown tags" in warning for warning in result.warnings)


def test_missing_rua_is_warned_about() -> None:
    _client_, result = _single("v=DMARC1; p=reject")

    assert any("No rua=" in warning for warning in result.warnings)


def test_multiple_records_are_an_error() -> None:
    client = _client()
    first = "v=DMARC1; p=reject; rua=mailto:reports@example.com"
    second = "v=DMARC1; p=none; rua=mailto:reports@example.com"
    client.resolve_txt.return_value = (first, second)

    result = check_dmarc(client, "example.com")

    assert result.status is LookupStatus.OK
    assert len(result.records) == 2
    assert result.record is None
    assert result.is_valid is False
    assert any("2 DMARC records are published" in error for error in result.errors)


def test_version_must_come_first() -> None:
    _client_, result = _single("p=reject; v=DMARC1; rua=mailto:reports@example.com")

    assert result.is_valid is False
    assert any("must be the first tag" in error for error in result.errors)
    assert result.policy == "reject"


def test_unsupported_version_is_an_error() -> None:
    _client_, result = _single("v=DMARC2; p=reject")

    assert result.is_valid is False
    assert any("Unsupported DMARC version" in error for error in result.errors)


def test_version_and_policy_are_case_insensitive() -> None:
    _client_, result = _single("V=dmarc1; P=REJECT; RUA=mailto:reports@example.com")

    assert result.policy == "reject"
    assert result.is_valid is True


def test_whitespace_around_equals_is_tolerated() -> None:
    _client_, result = _single("v = DMARC1 ; p = reject ; rua = mailto:reports@example.com")

    assert result.record is not None
    assert result.policy == "reject"
    assert result.is_valid is True


def test_malformed_tag_without_equals_is_an_error() -> None:
    _client_, result = _single("v=DMARC1; p=reject; rua=mailto:reports@example.com; broken")

    assert result.is_valid is False
    assert any("Malformed tag" in error for error in result.errors)


def test_duplicate_tag_is_an_error() -> None:
    _client_, result = _single("v=DMARC1; p=reject; p=none; rua=mailto:reports@example.com")

    assert result.is_valid is False
    assert any("more than once" in error for error in result.errors)


def test_record_without_v_tag_is_not_treated_as_dmarc() -> None:
    client = _client()
    client.resolve_txt.return_value = ("p=reject; rua=mailto:reports@example.com",)

    result = check_dmarc(client, "example.com")

    assert result.status is LookupStatus.NO_ANSWER
