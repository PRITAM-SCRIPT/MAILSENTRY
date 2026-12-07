"""Tests for DKIM selector checks, with DNS mocked (no network access).

The RSA fixtures are real DER-encoded public keys, so the key-size reporting is
exercised against real SubjectPublicKeyInfo structures rather than a fake that
only looks like one.
"""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from core.exceptions import DNSLookupError, DNSTimeoutError, NoAnswerError, NXDomainError
from core.models import AppSettings, LookupStatus
from modules.dkim_checker import MAX_SELECTORS, check_dkim
from modules.dns_lookup import DNSResolver

RSA_2048 = (
    "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAzimpjaiABmlDQdnRMkz2FEQ1yokAelF2Gl31x4kR"
    "vWJr+R1/ZKqfYafqyRA4C0M0nhnts7Yk0KQhPoHcGeqOAiYkSuQuEiAV2KSlhH3JuQ6i6QO3qaJX/COEeKIHT2P"
    "ff2+WNA/X/20PF5cq+zZfcasPAsEv4H33TLFIxl2fRhnBc2ToUWhO3I56FCelazWOy5zoc2GDXa1vzlCuKhdW8v"
    "ZCo0CMXyUna0EuX19FrEiX2s/MvdiCxvDHMyKfzSJdwtTv3qXoYclnx5HhmVOXs3NUmRMC2kLzXIzgqAI7rjFDA"
    "ueRh6U8IOQRrfDzWeQp6UfRwBdANvvz59xTU8FacwIDAQAB"
)
RSA_1024 = (
    "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC2WqSUStTu4wZZt+p70B6NrQ0ASUPmwKR0XJsiqDGke+CU"
    "azgeaI47HAiRioRCtMIk7giqOFeDF6NeEypiA7HVr75kbwkqODPib7zi0y8jTw7f6jC0CHK3mH3ZQVNoyxIpV"
    "VbPLb7CIfIwJbzX0VExhEsntxAj/cNMRJvL8wzqVQIDAQAB"
)
RSA_512 = (
    "MFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBALXtp5C9q5IUbQueieZKCniFNtsIwFkoCqsD0h820pfvrY10eSGI9S"
    "Pn8Iuw2M5hojHZAPWHlMB7fZ0T3Hxh9+8CAwEAAQ=="
)
ED25519 = "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="


def _client() -> DNSResolver:
    """Build a resolver whose TXT lookup is a mock."""
    client = DNSResolver(AppSettings(timeout=2.0), resolver=MagicMock())
    client.resolve_txt = MagicMock()
    return client


def _record(**tags: str) -> str:
    """Build a DKIM tag list in the given order."""
    return "; ".join(f"{name}={value}" for name, value in tags.items())


def test_valid_rsa_record_confirms_selector_and_key_size() -> None:
    client = _client()
    client.resolve_txt.return_value = (_record(v="DKIM1", k="rsa", p=RSA_2048),)

    result = check_dkim(client, "example.com", ("google",))

    assert result.selectors == ("google",)
    selector = result.results[0]
    assert selector.query_name == "google._domainkey.example.com"
    assert selector.status is LookupStatus.OK
    assert selector.is_usable is True
    assert selector.key_type == "rsa"
    assert selector.key_bits == 2048
    assert selector.errors == ()
    assert selector.revoked is False
    assert result.confirmed == (selector,)
    assert result.not_confirmed == ()
    assert selector.tag("p") == RSA_2048
    client.resolve_txt.assert_called_once_with("google._domainkey.example.com")


def test_missing_selector_is_not_confirmed_not_disabled() -> None:
    client = _client()
    client.resolve_txt.side_effect = NoAnswerError("No TXT record is published.")

    result = check_dkim(client, "example.com", ("selector1",))

    selector = result.results[0]
    assert selector.status is LookupStatus.NO_ANSWER
    assert selector.record is None
    assert selector.is_usable is False
    assert selector.error is None
    assert result.not_confirmed == (selector,)


def test_nonexistent_selector_name_is_not_found() -> None:
    client = _client()
    client.resolve_txt.side_effect = NXDomainError("No such name (NXDOMAIN).")

    result = check_dkim(client, "example.com", ("nope",))

    assert result.results[0].status is LookupStatus.NOT_FOUND
    assert result.results[0].is_usable is False


def test_txt_without_a_key_record_is_not_confirmed() -> None:
    client = _client()
    client.resolve_txt.return_value = ("google-site-verification=abc",)

    result = check_dkim(client, "example.com", ("google",))

    assert result.results[0].status is LookupStatus.NO_ANSWER
    assert result.results[0].record is None


def test_revoked_key_is_flagged_separately() -> None:
    client = _client()
    client.resolve_txt.return_value = ("v=DKIM1; k=rsa; p=",)

    result = check_dkim(client, "example.com", ("old",))

    selector = result.results[0]
    assert selector.status is LookupStatus.OK
    assert selector.revoked is True
    assert selector.is_usable is False
    assert selector.errors == ()
    assert any("revoked" in warning for warning in selector.warnings)


def test_txt_timeout_is_reported() -> None:
    client = _client()
    client.resolve_txt.side_effect = DNSTimeoutError("TXT lookup timed out after 2s.")

    result = check_dkim(client, "example.com", ("google",))

    assert result.results[0].status is LookupStatus.TIMEOUT
    assert "timed out" in (result.results[0].error or "")


def test_resolver_error_is_reported() -> None:
    client = _client()
    client.resolve_txt.side_effect = DNSLookupError("No nameserver answered.")

    result = check_dkim(client, "example.com", ("google",))

    assert result.results[0].status is LookupStatus.ERROR
    assert "nameserver" in (result.results[0].error or "")


def test_invalid_selector_is_rejected_without_a_query() -> None:
    client = _client()

    result = check_dkim(client, "example.com", ("bad selector",))

    selector = result.results[0]
    assert selector.status is LookupStatus.SKIPPED
    assert "not a valid DKIM selector" in (selector.error or "")
    client.resolve_txt.assert_not_called()


def test_duplicate_selectors_are_queried_once() -> None:
    client = _client()
    client.resolve_txt.return_value = ("v=DKIM1; k=rsa; p=" + RSA_2048,)

    result = check_dkim(client, "example.com", ("google", "google", " ", "google"))

    assert result.selectors == ("google",)
    assert client.resolve_txt.call_count == 1


def test_selector_count_is_capped() -> None:
    client = _client()
    client.resolve_txt.return_value = ("v=DKIM1; k=rsa; p=" + RSA_2048,)
    selectors = tuple(f"s{index}" for index in range(MAX_SELECTORS + 1))

    result = check_dkim(client, "example.com", selectors)

    assert len(result.selectors) == MAX_SELECTORS
    assert len(result.results) == MAX_SELECTORS
    assert client.resolve_txt.call_count == MAX_SELECTORS
    assert result.error is not None
    assert "1 more were not queried" in result.error


def test_no_selectors_means_dkim_was_not_tested() -> None:
    client = _client()

    result = check_dkim(client, "example.com")

    assert result.selectors == ()
    assert result.results == ()
    assert result.confirmed == ()
    client.resolve_txt.assert_not_called()


def test_multiple_key_records_are_an_error() -> None:
    client = _client()
    client.resolve_txt.return_value = (
        "v=DKIM1; k=rsa; p=" + RSA_2048,
        "v=DKIM1; k=rsa; p=" + RSA_2048,
    )

    result = check_dkim(client, "example.com", ("google",))

    selector = result.results[0]
    assert selector.status is LookupStatus.OK
    assert selector.is_usable is False
    assert any("key records are published" in error for error in selector.errors)


def test_ed25519_key_size_is_reported() -> None:
    client = _client()
    client.resolve_txt.return_value = (_record(v="DKIM1", k="ed25519", p=ED25519),)

    selector = check_dkim(client, "example.com", ("ed",)).results[0]

    assert selector.is_usable is True
    assert selector.key_type == "ed25519"
    assert selector.key_bits == 256


def test_ed25519_key_of_wrong_length_is_rejected() -> None:
    client = _client()
    client.resolve_txt.return_value = ("v=DKIM1; k=ed25519; p=aGVsbG8=",)

    selector = check_dkim(client, "example.com", ("ed",)).results[0]

    assert selector.is_usable is False
    assert any("32 bytes" in error for error in selector.errors)


@pytest.mark.parametrize(
    ("record", "fragment"),
    [
        ("v=DKIM1; k=rsa", "no p= tag"),
        ("v=DKIM1; k=rsa; p=not-base64!!", "not valid base64"),
        ("v=DKIM1; k=rsa; p=aGVsbG8=", "parseable RSA public key"),
        ("v=DKIM1; k=dsa; p=" + RSA_2048, "Unsupported key type"),
        ("v=DKIM2; k=rsa; p=" + RSA_2048, "Unsupported DKIM version"),
        ("v=DKIM1; k=rsa; p=" + RSA_2048 + "; broken", "Malformed tag"),
        ("v=DKIM1; k=rsa; k=ed25519; p=" + RSA_2048, "more than once"),
    ],
)
def test_malformed_records_are_reported(record: str, fragment: str) -> None:
    client = _client()
    client.resolve_txt.return_value = (record,)

    selector = check_dkim(client, "example.com", ("google",)).results[0]

    assert selector.is_usable is False
    assert any(fragment in error for error in selector.errors)


def test_missing_version_tag_is_a_warning_not_an_error() -> None:
    client = _client()
    client.resolve_txt.return_value = ("k=rsa; p=" + RSA_2048,)

    selector = check_dkim(client, "example.com", ("legacy",)).results[0]

    assert selector.is_usable is True
    assert selector.errors == ()
    assert any("does not declare v=DKIM1" in warning for warning in selector.warnings)


def test_version_tag_must_come_first() -> None:
    client = _client()
    client.resolve_txt.return_value = ("k=rsa; p=" + RSA_2048 + "; v=DKIM1",)

    selector = check_dkim(client, "example.com", ("google",)).results[0]

    assert selector.is_usable is True
    assert any("not the first tag" in warning for warning in selector.warnings)


def test_sha1_hash_is_warned_about() -> None:
    client = _client()
    client.resolve_txt.return_value = (_record(v="DKIM1", k="rsa", h="sha1:sha256", p=RSA_2048),)

    selector = check_dkim(client, "example.com", ("google",)).results[0]

    assert any("sha1" in warning for warning in selector.warnings)


def test_short_rsa_keys_are_warned_or_rejected() -> None:
    client = _client()
    client.resolve_txt.return_value = ("v=DKIM1; k=rsa; p=" + RSA_1024,)
    warned = check_dkim(client, "example.com", ("weak",)).results[0]

    client.resolve_txt.return_value = ("v=DKIM1; k=rsa; p=" + RSA_512,)
    rejected = check_dkim(client, "example.com", ("weaker",)).results[0]

    assert warned.key_bits == 1024
    assert warned.is_usable is True
    assert any("2048 bits" in warning for warning in warned.warnings)
    assert rejected.key_bits == 512
    assert rejected.is_usable is False
    assert any("below 1024 bits" in error for error in rejected.errors)


def test_testing_flag_and_unknown_tags_are_warned_about() -> None:
    client = _client()
    client.resolve_txt.return_value = ("v=DKIM1; k=rsa; t=y; x=1; p=" + RSA_2048,)

    selector = check_dkim(client, "example.com", ("google",)).results[0]

    assert any("testing" in warning for warning in selector.warnings)
    assert any("x" in warning for warning in selector.warnings)
