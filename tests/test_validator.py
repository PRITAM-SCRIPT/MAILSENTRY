"""Tests for core.validator.

Every test here is offline: no DNS queries, no network access.
"""

from __future__ import annotations

import pytest

from core.exceptions import InputValidationError
from core.validator import normalize_domain, validate_domain, validate_email_address


@pytest.mark.parametrize(
    "address",
    [
        "security@acme-corp.org",
        "first.last+tag@mail.acme.co.uk",
        "SECURITY@ACME-CORP.ORG",
        "user@bücher.de",
    ],
)
def test_valid_email_addresses_are_accepted(address: str) -> None:
    result = validate_email_address(address)

    assert result.is_valid is True
    assert result.error is None
    assert result.domain is not None
    assert result.normalized is not None


def test_email_parts_and_domain_are_extracted() -> None:
    result = validate_email_address("first.last+tag@ACME-Corp.ORG")

    assert result.is_valid is True
    assert result.local_part == "first.last+tag"
    assert result.domain == "acme-corp.org"
    assert result.unicode_domain == "acme-corp.org"
    assert result.is_idn is False


def test_internationalized_email_domain_becomes_punycode() -> None:
    result = validate_email_address("user@bücher.de")

    assert result.is_valid is True
    assert result.domain == "xn--bcher-kva.de"
    assert result.unicode_domain == "bücher.de"
    assert result.is_idn is True


def test_email_domain_is_lowercased() -> None:
    result = validate_email_address("security@ACME-Corp.ORG")

    assert result.domain == "acme-corp.org"


@pytest.mark.parametrize(
    "address",
    [
        "",
        "   ",
        "plainaddress",
        "@acme-corp.org",
        "user@",
        "user@@acme-corp.org",
        "user name@acme-corp.org",
        "user@acme",
        "user@-acme-corp.org",
        "user@acme-corp..org",
        "user@192.168.1.1",
        ("a" * 250) + "@acme-corp.org",
    ],
)
def test_invalid_email_addresses_are_rejected(address: str) -> None:
    result = validate_email_address(address)

    assert result.is_valid is False
    assert result.error


def test_invalid_email_keeps_original_input() -> None:
    result = validate_email_address("not-an-email")

    assert result.raw == "not-an-email"
    assert result.is_valid is False


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("acme-corp.org", "acme-corp.org"),
        ("ACME-Corp.ORG", "acme-corp.org"),
        ("acme-corp.org.", "acme-corp.org"),
        ("  acme-corp.org  ", "acme-corp.org"),
        ("mail.sub.acme.co.uk", "mail.sub.acme.co.uk"),
        ("bücher.de", "xn--bcher-kva.de"),
        ("BÜCHER.de", "xn--bcher-kva.de"),
    ],
)
def test_normalize_domain_returns_ascii_form(raw: str, expected: str) -> None:
    ascii_domain, _unicode_domain = normalize_domain(raw)

    assert ascii_domain == expected


def test_normalize_domain_keeps_unicode_form_for_display() -> None:
    ascii_domain, unicode_domain = normalize_domain("BÜCHER.de")

    assert ascii_domain == "xn--bcher-kva.de"
    assert unicode_domain == "bücher.de"


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "localhost",
        "-acme-corp.org",
        "acme-corp-.org",
        "acme-corp..org",
        "under_score.org",
        "192.168.0.1",
        ("a" * 64) + ".org",
        ("a." * 130) + "org",
    ],
)
def test_normalize_domain_rejects_invalid_input(raw: str) -> None:
    with pytest.raises(InputValidationError):
        normalize_domain(raw)


def test_validate_domain_reports_labels_and_tld() -> None:
    result = validate_domain("mail.acme-corp.org")

    assert result.is_valid is True
    assert result.domain == "mail.acme-corp.org"
    assert result.label_count == 3
    assert result.tld == "org"
    assert result.is_idn is False


def test_validate_domain_flags_idn_domains() -> None:
    result = validate_domain("bücher.de")

    assert result.is_valid is True
    assert result.domain == "xn--bcher-kva.de"
    assert result.unicode_domain == "bücher.de"
    assert result.tld == "de"
    assert result.is_idn is True


def test_validate_domain_returns_error_instead_of_raising() -> None:
    result = validate_domain("not a domain")

    assert result.is_valid is False
    assert result.error
    assert result.domain is None
