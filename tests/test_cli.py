"""CLI tests using Typer's test runner.

The CLI is exercised exactly as a user would call it, with no network access.
"""

from __future__ import annotations

from typer.testing import CliRunner

from cli.commands import app

runner = CliRunner()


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


def test_check_valid_email_shows_domain_and_pass() -> None:
    result = runner.invoke(app, ["check", "security@ACME-Corp.ORG"])

    assert result.exit_code == 0
    assert "acme-corp.org" in result.output
    assert "VALID" in result.output
    assert "Email Security Assessment Tool" in result.output


def test_check_invalid_email_exits_with_code_one() -> None:
    result = runner.invoke(app, ["check", "not-an-email"])

    assert result.exit_code == 1
    assert "INVALID" in result.output


def test_check_quiet_hides_banner() -> None:
    result = runner.invoke(app, ["--quiet", "check", "security@acme-corp.org"])

    assert result.exit_code == 0
    assert "Email Security Assessment Tool" not in result.output
    assert "acme-corp.org" in result.output


def test_domain_normalizes_input() -> None:
    result = runner.invoke(app, ["domain", "ACME-Corp.ORG"])

    assert result.exit_code == 0
    assert "acme-corp.org" in result.output
    assert "VALID" in result.output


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
    result = runner.invoke(app, [], input="1\nsecurity@acme-corp.org\n5\n")

    assert result.exit_code == 0
    assert "acme-corp.org" in result.output
    assert "VALID" in result.output


def test_interactive_menu_reports_unavailable_options() -> None:
    result = runner.invoke(app, [], input="2\n5\n")

    assert result.exit_code == 0
    assert "not available yet" in result.output


def test_interactive_menu_rejects_unknown_choice() -> None:
    result = runner.invoke(app, [], input="9\n5\n")

    assert result.exit_code == 0
    assert "Invalid choice" in result.output
