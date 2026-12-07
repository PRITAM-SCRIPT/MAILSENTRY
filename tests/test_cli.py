"""CLI tests using Typer's test runner.

The CLI is exercised as a user would call it. DNS is stubbed at the
``cli.commands._collect_dns`` seam so these tests stay offline and deterministic;
the real resolver behaviour is covered by ``tests/test_dns.py``,
``tests/test_mx.py`` and ``tests/test_spf.py``.
"""

from __future__ import annotations

from unittest.mock import MagicMock, patch

from typer.testing import CliRunner

from cli.commands import DomainChecks, app
from core.models import (
    DKIMResult,
    DKIMSelectorResult,
    DMARCResult,
    DNSRecordSet,
    LookupStatus,
    MXRecord,
    MXRecordSet,
    SPFResult,
)

runner = CliRunner()


def _offline_dns() -> DomainChecks:
    """Fixed DNS data used instead of a live lookup."""
    record_sets = (
        DNSRecordSet(
            record_type="A",
            name="acme-corp.org",
            status=LookupStatus.OK,
            records=("192.0.2.10",),
        ),
        DNSRecordSet(record_type="AAAA", name="acme-corp.org", status=LookupStatus.NO_ANSWER),
        DNSRecordSet(
            record_type="TXT",
            name="acme-corp.org",
            status=LookupStatus.OK,
            records=("v=spf1 -all",),
        ),
    )
    mx_set = MXRecordSet(
        domain="acme-corp.org",
        status=LookupStatus.OK,
        records=(MXRecord(host="mx.acme-corp.org", priority=10, addresses=("192.0.2.25",)),),
    )
    spf = SPFResult(
        domain="acme-corp.org",
        status=LookupStatus.OK,
        records=("v=spf1 -all",),
        all_qualifier="-",
        lookup_count=0,
    )
    dkim = DKIMResult(
        domain="acme-corp.org",
        selectors=("google",),
        results=(
            DKIMSelectorResult(
                domain="acme-corp.org",
                selector="google",
                query_name="google._domainkey.acme-corp.org",
                status=LookupStatus.OK,
                record="v=DKIM1; k=rsa; p=abc",
                key_type="rsa",
                key_bits=2048,
            ),
        ),
    )
    dmarc = DMARCResult(
        domain="acme-corp.org",
        status=LookupStatus.OK,
        records=("v=DMARC1; p=reject; rua=mailto:dmarc@acme-corp.org",),
        tags=(
            ("v", "DMARC1"),
            ("p", "reject"),
            ("rua", "mailto:dmarc@acme-corp.org"),
        ),
        policy="reject",
        rua=("mailto:dmarc@acme-corp.org",),
    )
    return DomainChecks(
        record_sets=record_sets,
        mx_set=mx_set,
        spf=spf,
        dkim=dkim,
        dmarc=dmarc,
    )


def _run(args: list[str], input: str | None = None):
    """Invoke the CLI with DNS stubbed out."""
    with patch("cli.commands._collect_dns", return_value=_offline_dns()):
        return runner.invoke(app, args, input=input)


def test_help_lists_commands_and_global_options() -> None:
    result = runner.invoke(app, ["--help"])

    assert result.exit_code == 0
    assert "check" in result.output
    assert "domain" in result.output
    assert "--timeout" in result.output
    assert "--quiet" in result.output
    assert "--verbose" in result.output


def test_version_prints_project_version() -> None:
    result = runner.invoke(app, ["--version"])

    assert result.exit_code == 0
    assert "MailSentry 0.1.0" in result.output


def test_check_valid_email_shows_domain_dns_and_pass() -> None:
    result = _run(["check", "security@ACME-Corp.ORG"])

    assert result.exit_code == 0
    assert "acme-corp.org" in result.output
    assert "VALID" in result.output
    assert "Email Security Assessment Tool" in result.output
    assert "DNS Records" in result.output
    assert "192.0.2.10" in result.output


def test_check_invalid_email_exits_with_code_one_without_dns() -> None:
    with patch("cli.commands._collect_dns", MagicMock()) as collect:
        result = runner.invoke(app, ["check", "not-an-email"])

    assert result.exit_code == 1
    assert "INVALID" in result.output
    collect.assert_not_called()


def test_check_quiet_hides_banner() -> None:
    result = _run(["--quiet", "check", "security@acme-corp.org"])

    assert result.exit_code == 0
    assert "Email Security Assessment Tool" not in result.output
    assert "acme-corp.org" in result.output


def test_domain_normalizes_input() -> None:
    result = _run(["domain", "ACME-Corp.ORG"])

    assert result.exit_code == 0
    assert "acme-corp.org" in result.output
    assert "VALID" in result.output


def test_domain_renders_dns_mx_and_spf() -> None:
    result = _run(["--quiet", "domain", "acme-corp.org"])

    assert result.exit_code == 0
    assert "DNS Records" in result.output
    assert "Mail Exchangers (MX)" in result.output
    assert "mx.acme-corp.org" in result.output
    assert "192.0.2.25" in result.output
    assert "SPF Policy" in result.output
    assert "v=spf1 -all" in result.output
    assert "DNS lookups" in result.output


def test_domain_renders_dkim_selector_table() -> None:
    result = _run(["--quiet", "domain", "acme-corp.org", "--selectors", "google"])

    assert result.exit_code == 0
    assert "DKIM Selectors" in result.output
    assert "google._domainkey.acme-corp.org" in result.output
    assert "CONFIRMED" in result.output
    assert "2048-bit" in result.output
    assert "does not verify signatures" in result.output


def test_selectors_option_is_forwarded_to_the_collector() -> None:
    with patch("cli.commands._collect_dns", return_value=_offline_dns()) as collect:
        result = runner.invoke(
            app,
            ["--quiet", "domain", "acme-corp.org", "--selectors", "google, selector1,google"],
        )

    assert result.exit_code == 0
    assert collect.call_args.args[2] == ("google", "selector1")


def test_empty_selectors_value_is_a_usage_error() -> None:
    result = runner.invoke(app, ["domain", "acme-corp.org", "--selectors", " , "])

    assert result.exit_code == 2
    assert "at least one selector" in result.output


def test_domain_without_selectors_reports_dkim_as_not_tested() -> None:
    checks = _offline_dns()
    checks = DomainChecks(
        record_sets=checks.record_sets,
        mx_set=checks.mx_set,
        spf=checks.spf,
        dkim=DKIMResult(domain="acme-corp.org"),
    )

    with patch("cli.commands._collect_dns", return_value=checks):
        result = runner.invoke(app, ["--quiet", "domain", "acme-corp.org"])

    assert result.exit_code == 0
    assert "NOT TESTED" in result.output
    assert "cannot be discovered" in result.output


def test_domain_renders_dmarc_policy() -> None:
    result = _run(["--quiet", "domain", "acme-corp.org"])

    assert result.exit_code == 0
    assert "DMARC Policy" in result.output
    assert "v=DMARC1; p=reject" in result.output
    assert "mailto:dmarc@acme-corp.org" in result.output
    assert "not fetch aggregate or forensic reports" in result.output


def test_check_email_renders_dmarc_policy() -> None:
    result = _run(["--quiet", "check", "security@acme-corp.org"])

    assert result.exit_code == 0
    assert "DMARC Policy" in result.output


def test_domain_without_dmarc_record_reports_a_finding() -> None:
    checks = _offline_dns()
    checks = DomainChecks(
        record_sets=checks.record_sets,
        mx_set=checks.mx_set,
        spf=checks.spf,
        dkim=checks.dkim,
        dmarc=DMARCResult(domain="acme-corp.org", status=LookupStatus.NO_ANSWER),
    )

    with patch("cli.commands._collect_dns", return_value=checks):
        result = runner.invoke(app, ["--quiet", "domain", "acme-corp.org"])

    assert result.exit_code == 0
    assert "DMARC Policy" in result.output
    assert "No DMARC record" in result.output
    assert "NO_ANSWER" in result.output


def test_domain_shows_monitoring_only_dmarc_warning() -> None:
    checks = _offline_dns()
    checks = DomainChecks(
        record_sets=checks.record_sets,
        mx_set=checks.mx_set,
        spf=checks.spf,
        dkim=checks.dkim,
        dmarc=DMARCResult(
            domain="acme-corp.org",
            status=LookupStatus.OK,
            records=("v=DMARC1; p=none; rua=mailto:dmarc@acme-corp.org",),
            policy="none",
            rua=("mailto:dmarc@acme-corp.org",),
            warnings=("p=none only monitors: it does not block spoofing.",),
        ),
    )

    with patch("cli.commands._collect_dns", return_value=checks):
        result = runner.invoke(app, ["--quiet", "domain", "acme-corp.org"])

    assert result.exit_code == 0
    assert "p=none only monitors" in result.output


def test_interactive_menu_lists_dmarc() -> None:
    result = runner.invoke(app, [], input="5\n")

    assert result.exit_code == 0
    assert "DMARC" in result.output


def test_domain_that_does_not_exist_exits_with_code_one() -> None:
    missing = (
        DNSRecordSet(
            record_type="A",
            name="gone.example",
            status=LookupStatus.NOT_FOUND,
            error="gone.example does not exist in DNS (NXDOMAIN).",
        ),
    )
    mx_set = MXRecordSet(
        domain="gone.example",
        status=LookupStatus.NOT_FOUND,
        error="gone.example does not exist in DNS (NXDOMAIN).",
    )

    spf = SPFResult(
        domain="gone.example",
        status=LookupStatus.NOT_FOUND,
        error="gone.example does not exist in DNS (NXDOMAIN).",
    )

    checks = DomainChecks(record_sets=missing, mx_set=mx_set, spf=spf)
    with patch("cli.commands._collect_dns", return_value=checks):
        result = runner.invoke(app, ["--quiet", "domain", "gone.example"])

    assert result.exit_code == 1
    assert "does not exist in DNS" in result.output


def test_domain_timeout_is_reported_without_failing_input() -> None:
    timed_out = (
        DNSRecordSet(
            record_type="A",
            name="acme-corp.org",
            status=LookupStatus.TIMEOUT,
            error="DNS query for A acme-corp.org timed out after 2s.",
        ),
    )
    mx_set = MXRecordSet(
        domain="acme-corp.org",
        status=LookupStatus.TIMEOUT,
        error="DNS query for MX acme-corp.org timed out after 2s.",
    )

    spf = SPFResult(
        domain="acme-corp.org",
        status=LookupStatus.TIMEOUT,
        error="DNS query for TXT acme-corp.org timed out after 2s.",
    )

    checks = DomainChecks(record_sets=timed_out, mx_set=mx_set, spf=spf)
    with patch("cli.commands._collect_dns", return_value=checks):
        result = runner.invoke(app, ["--quiet", "domain", "acme-corp.org"])

    assert result.exit_code == 0
    assert "TIMEOUT" in result.output


def test_domain_invalid_input_exits_with_code_one() -> None:
    result = runner.invoke(app, ["domain", "not_a_domain"])

    assert result.exit_code == 1
    assert "INVALID" in result.output


def test_quiet_and_verbose_are_mutually_exclusive() -> None:
    result = runner.invoke(app, ["--quiet", "--verbose", "check", "security@acme-corp.org"])

    assert result.exit_code == 2


def test_timeout_is_bounded() -> None:
    result = runner.invoke(app, ["--timeout", "0", "domain", "acme-corp.org"])

    assert result.exit_code == 2


def test_interactive_menu_exits_on_choice_five() -> None:
    result = runner.invoke(app, [], input="5\n")

    assert result.exit_code == 0
    assert "Check Email Address" in result.output
    assert "Exiting MailSentry" in result.output


def test_interactive_menu_validates_email() -> None:
    result = _run([], input="1\nsecurity@acme-corp.org\n5\n")

    assert result.exit_code == 0
    assert "acme-corp.org" in result.output
    assert "VALID" in result.output


def test_interactive_menu_analyzes_domain() -> None:
    result = _run(["--quiet"], input="2\nacme-corp.org\n5\n")

    assert result.exit_code == 0
    assert "Mail Exchangers (MX)" in result.output
    assert "mx.acme-corp.org" in result.output


def test_interactive_menu_reports_unavailable_options() -> None:
    result = runner.invoke(app, [], input="3\n5\n")

    assert result.exit_code == 0
    assert "not available yet" in result.output


def test_interactive_menu_rejects_unknown_choice() -> None:
    result = runner.invoke(app, [], input="9\n5\n")

    assert result.exit_code == 0
    assert "Invalid choice" in result.output
