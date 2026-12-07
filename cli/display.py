"""Terminal presentation layer for MailSentry.

Everything user-facing lives here so commands stay thin: they validate input,
call the analysis layer and hand results to a renderer. This also keeps Rich
markup out of the analysis modules, which must stay usable by tests and future
report generators.
"""

from __future__ import annotations

import logging
from collections.abc import Iterator, Sequence
from contextlib import contextmanager

import typer
from rich.console import Console
from rich.table import Table

from core.exceptions import MailSentryError
from core.models import (
    CheckStatus,
    DKIMResult,
    DKIMSelectorResult,
    DMARCResult,
    DNSRecordSet,
    DomainValidationResult,
    EmailValidationResult,
    LookupStatus,
    MXRecord,
    MXRecordSet,
    SPFResult,
)

console = Console()

_log = logging.getLogger("mailsentry.cli")

LOOKUP_STYLES: dict[LookupStatus, str] = {
    LookupStatus.OK: "bold green",
    LookupStatus.NO_ANSWER: "yellow",
    LookupStatus.NOT_FOUND: "bold red",
    LookupStatus.TIMEOUT: "bold yellow",
    LookupStatus.ERROR: "bold red",
    LookupStatus.SKIPPED: "dim",
}

SPF_QUALIFIER_MEANING: dict[str, str] = {
    "+": "pass",
    "-": "fail",
    "~": "softfail",
    "?": "neutral",
}

STATUS_STYLES: dict[CheckStatus, str] = {
    CheckStatus.PASS: "bold green",
    CheckStatus.WARNING: "bold yellow",
    CheckStatus.FAIL: "bold red",
    CheckStatus.INFO: "bold cyan",
    CheckStatus.UNKNOWN: "dim",
}


def print_info(message: str) -> None:
    """Print an informational line."""
    console.print(f"[cyan]i[/cyan] {message}")


def print_success(message: str) -> None:
    """Print a success line."""
    console.print(f"[green]+[/green] {message}")


def print_warning(message: str) -> None:
    """Print a warning line."""
    console.print(f"[yellow]![/yellow] {message}")


def print_error(message: str) -> None:
    """Print an error line."""
    console.print(f"[red]x[/red] {message}", highlight=False)


def print_note(message: str) -> None:
    """Print a de-emphasised note."""
    console.print(f"[dim]{message}[/dim]", highlight=False)


@contextmanager
def error_boundary() -> Iterator[None]:
    """Translate expected failures into clean CLI messages and exit codes.

    This is the single exception-handling choke point for commands: modules raise
    :class:`MailSentryError` subclasses, and unexpected exceptions are logged
    with a traceback (visible with ``--verbose``) instead of dumping raw Python
    internals on the user by default.
    """
    try:
        yield
    except typer.Exit:
        raise
    except MailSentryError as exc:
        print_error(str(exc))
        raise typer.Exit(code=1) from exc
    except KeyboardInterrupt:
        console.print()
        print_note("Interrupted by user.")
        raise typer.Exit(code=130) from None
    except Exception as exc:  # noqa: BLE001 - deliberate safety net at the CLI edge
        _log.exception("Unhandled error in command")
        print_error(f"Unexpected error: {exc.__class__.__name__}: {exc}")
        print_note("Re-run with --verbose for a traceback.")
        raise typer.Exit(code=1) from exc


def _result_table(title: str, rows: list[tuple[str, str]]) -> Table:
    """Build a two-column key/value table used by the validation renderers."""
    table = Table(title=title, title_justify="left", box=None, pad_edge=False, show_edge=False)
    table.add_column("Field", style="bold", no_wrap=True)
    table.add_column("Value", overflow="fold")
    for field, value in rows:
        table.add_row(field, value)
    return table


def render_email_validation(result: EmailValidationResult) -> None:
    """Render an email syntax validation result.

    The closing note is deliberate: syntax validity is not mailbox existence.
    """
    if not result.is_valid:
        console.print(
            _result_table(
                "Email Syntax Validation",
                [
                    ("Input", f"[bold]{result.raw}[/bold]"),
                    ("Status", f"[{STATUS_STYLES[CheckStatus.FAIL]}]INVALID[/]"),
                    ("Reason", result.error or "Unknown validation error."),
                ],
            )
        )
        print_note("Hint: expected form is local-part@domain, e.g. security@example.com")
        return

    rows: list[tuple[str, str]] = [
        ("Input", f"[bold]{result.raw}[/bold]"),
        ("Normalized", result.normalized or "-"),
        ("Local part", result.local_part or "-"),
        ("Domain (ASCII)", result.domain or "-"),
    ]
    if result.is_idn and result.unicode_domain:
        rows.append(("Domain (Unicode)", result.unicode_domain))
    rows.append(("Status", f"[{STATUS_STYLES[CheckStatus.PASS]}]VALID[/]"))

    console.print(_result_table("Email Syntax Validation", rows))
    print_note("Syntax only: MailSentry does not confirm that this mailbox exists.")


def render_domain_validation(result: DomainValidationResult) -> None:
    """Render a domain validation/normalization result."""
    if not result.is_valid:
        console.print(
            _result_table(
                "Domain Validation",
                [
                    ("Input", f"[bold]{result.raw}[/bold]"),
                    ("Status", f"[{STATUS_STYLES[CheckStatus.FAIL]}]INVALID[/]"),
                    ("Reason", result.error or "Unknown validation error."),
                ],
            )
        )
        print_note("Hint: pass a fully qualified domain, e.g. example.com")
        return

    rows: list[tuple[str, str]] = [
        ("Input", f"[bold]{result.raw}[/bold]"),
        ("Normalized", result.domain or "-"),
    ]
    if result.is_idn and result.unicode_domain:
        rows.append(("Unicode form", result.unicode_domain))
    rows.extend(
        [
            ("Labels", str(result.label_count) if result.label_count else "-"),
            ("TLD", result.tld or "-"),
            ("Status", f"[{STATUS_STYLES[CheckStatus.PASS]}]VALID[/]"),
        ]
    )
    console.print(_result_table("Domain Validation", rows))


def render_dns_records(record_sets: Sequence[DNSRecordSet]) -> None:
    """Render the A/AAAA/TXT overview as a single table."""
    if not record_sets:
        return

    table = Table(
        title="DNS Records",
        title_justify="left",
        box=None,
        pad_edge=False,
        show_edge=False,
    )
    table.add_column("Type", style="bold", no_wrap=True)
    table.add_column("Status", no_wrap=True)
    table.add_column("Value", overflow="fold")
    for record_set in record_sets:
        table.add_row(
            record_set.record_type,
            f"[{LOOKUP_STYLES[record_set.status]}]{record_set.status.value}[/]",
            _lookup_value(record_set),
        )
    console.print(table)


def _lookup_value(record_set: DNSRecordSet) -> str:
    """Turn one record set into the table's value cell."""
    if record_set.status is LookupStatus.OK:
        return ", ".join(record_set.records) if record_set.records else "-"
    if record_set.status is LookupStatus.NO_ANSWER:
        return f"[dim]no {record_set.record_type} record published[/dim]"
    return f"[dim]{record_set.error or 'lookup failed'}[/dim]"


def render_mx_records(mx_set: MXRecordSet) -> None:
    """Render MX records, including null MX and unresolvable exchangers."""
    if mx_set.status is not LookupStatus.OK:
        rows = [
            ("Domain", f"[bold]{mx_set.domain}[/bold]"),
            ("Status", f"[{LOOKUP_STYLES[mx_set.status]}]{mx_set.status.value}[/]"),
        ]
        if mx_set.error:
            rows.append(("Reason", mx_set.error))
        if mx_set.status is LookupStatus.NO_ANSWER:
            rows.append(
                (
                    "Note",
                    "No MX records: mail would fall back to the A/AAAA record "
                    "(RFC 5321), which is not recommended.",
                )
            )
        console.print(_result_table("Mail Exchangers (MX)", rows))
        return

    table = Table(
        title="Mail Exchangers (MX)",
        title_justify="left",
        box=None,
        pad_edge=False,
        show_edge=False,
    )
    table.add_column("Priority", justify="right", style="bold", no_wrap=True)
    table.add_column("Host", overflow="fold")
    table.add_column("Addresses", overflow="fold")
    for record in mx_set.records:
        if record.host == ".":
            table.add_row(
                str(record.priority),
                "[dim]. (null MX)[/dim]",
                "[dim]domain does not accept mail (RFC 7505)[/dim]",
            )
        else:
            table.add_row(str(record.priority), record.host, _mx_addresses(record))
    console.print(table)

    if mx_set.null_mx and len(mx_set.records) > 1:
        print_warning(
            "A null MX must be the only MX record (RFC 7505); "
            "this domain also publishes other exchangers."
        )


def _mx_addresses(record: MXRecord) -> str:
    """Combine a mail host's addresses and any resolution problem."""
    parts: list[str] = []
    if record.addresses:
        parts.append(", ".join(record.addresses))
    if record.error:
        parts.append(f"[red]{record.error}[/red]")
    return " | ".join(parts) if parts else "[dim]no address[/dim]"


def render_spf(result: SPFResult) -> None:
    """Render the SPF policy of a domain.

    The verdict shown is about the record itself (published and RFC 7208
    compliant), not a security score: ``+all`` is reported as a warning because
    it is valid syntax with no protective value.
    """
    if result.status is not LookupStatus.OK:
        rows = [
            ("Domain", f"[bold]{result.domain}[/bold]"),
            ("Status", f"[{LOOKUP_STYLES[result.status]}]{result.status.value}[/]"),
        ]
        if result.error:
            rows.append(("Reason", result.error))
        if result.status is LookupStatus.NO_ANSWER:
            rows.append(
                (
                    "Note",
                    "No SPF record: receivers have no list of authorized senders, "
                    "so this domain can be spoofed more easily.",
                )
            )
        console.print(_result_table("SPF Policy", rows))
        return

    verdict = "VALID" if result.is_valid else "INVALID"
    verdict_status = CheckStatus.PASS if result.is_valid else CheckStatus.FAIL
    rows = [
        ("Domain", f"[bold]{result.domain}[/bold]"),
        ("Status", f"[{STATUS_STYLES[verdict_status]}]{verdict}[/]"),
    ]
    if result.record:
        rows.append(("Record", result.record))
    if len(result.records) > 1:
        rows.append(("Duplicate records", " | ".join(result.records)))
    if result.mechanisms:
        rows.append(("Mechanisms", ", ".join(term.raw for term in result.mechanisms)))
    if result.all_qualifier:
        meaning = SPF_QUALIFIER_MEANING.get(result.all_qualifier, "unknown")
        rows.append(("all qualifier", f"{result.all_qualifier}all ({meaning})"))
    rows.append(("DNS lookups", f"{result.lookup_count} / {result.lookup_limit}"))

    console.print(_result_table("SPF Policy", rows))

    for error in result.errors:
        print_error(error)
    for warning in result.warnings:
        print_warning(warning)


def render_dkim(result: DKIMResult) -> None:
    """Render the DKIM selector checks of a domain.

    A selector that was not found is shown as ``NOT_CONFIRMED``, not as a
    failure: DNS has no selector index, so silence about one selector says
    nothing about whether the domain signs mail with another one.
    """
    if not result.selectors:
        console.print(
            _result_table(
                "DKIM Selectors",
                [
                    ("Domain", f"[bold]{result.domain}[/bold]"),
                    ("Status", "[dim]NOT TESTED[/dim]"),
                    (
                        "Note",
                        "DKIM selectors cannot be discovered from DNS; supply one or "
                        "more with --selectors (e.g. --selectors google,selector1).",
                    ),
                ],
            )
        )
        return

    table = Table(
        title="DKIM Selectors",
        title_justify="left",
        box=None,
        pad_edge=False,
        show_edge=False,
    )
    table.add_column("Selector", style="bold", no_wrap=True)
    table.add_column("Verdict", no_wrap=True)
    table.add_column("Key", no_wrap=True)
    table.add_column("Query name", overflow="fold")
    for selector_result in result.results:
        table.add_row(
            selector_result.selector,
            _dkim_verdict_cell(selector_result),
            _dkim_key_cell(selector_result),
            selector_result.query_name,
        )
    console.print(table)

    if result.error:
        print_warning(result.error)

    for selector_result in result.results:
        prefix = f"[{selector_result.selector}] "
        for error in selector_result.errors:
            print_error(prefix + error)
        for warning in selector_result.warnings:
            print_warning(prefix + warning)
        if selector_result.error:
            print_error(prefix + selector_result.error)

    print_note(
        "NOT_CONFIRMED means this selector was not found - not that DKIM is disabled. "
        "MailSentry inspects published keys only; it does not verify signatures."
    )


def _dkim_verdict_cell(result: DKIMSelectorResult) -> str:
    """Map one selector result to a verdict and its colour."""
    if result.is_usable:
        return f"[{STATUS_STYLES[CheckStatus.PASS]}]CONFIRMED[/]"
    if result.revoked:
        return f"[{STATUS_STYLES[CheckStatus.WARNING]}]REVOKED[/]"
    if result.status is LookupStatus.OK:
        return f"[{STATUS_STYLES[CheckStatus.FAIL]}]INVALID[/]"
    if result.status in {LookupStatus.NO_ANSWER, LookupStatus.NOT_FOUND}:
        return f"[{STATUS_STYLES[CheckStatus.UNKNOWN]}]NOT_CONFIRMED[/]"
    if result.status is LookupStatus.TIMEOUT:
        return f"[{LOOKUP_STYLES[LookupStatus.TIMEOUT]}]TIMEOUT[/]"
    if result.status is LookupStatus.SKIPPED:
        return f"[{LOOKUP_STYLES[LookupStatus.SKIPPED]}]SKIPPED[/]"
    return f"[{LOOKUP_STYLES[LookupStatus.ERROR]}]ERROR[/]"


def _dkim_key_cell(result: DKIMSelectorResult) -> str:
    """Describe the key type and size, only when a key was actually decoded."""
    if not result.key_type or not result.key_bits:
        return "[dim]-[/dim]"
    return f"{result.key_type} ({result.key_bits}-bit)"


def render_dmarc(result: DMARCResult) -> None:
    """Render the DMARC policy of a domain.

    The verdict is about the record (published and RFC 7489 compliant), not a
    security score. Policy strength is shown as facts plus warnings, because
    ``p=none`` can be a deliberate monitoring phase and Phase 6 owns scoring.
    """
    if result.status is not LookupStatus.OK:
        rows = [
            ("Domain", f"[bold]{result.domain}[/bold]"),
            ("Status", f"[{LOOKUP_STYLES[result.status]}]{result.status.value}[/]"),
        ]
        if result.error:
            rows.append(("Reason", result.error))
        if result.status is LookupStatus.NO_ANSWER:
            rows.append(
                (
                    "Note",
                    "No DMARC record: receivers have no instructions for mail that "
                    "fails SPF/DKIM alignment, so this domain is easier to spoof.",
                )
            )
        console.print(_result_table("DMARC Policy", rows))
        return

    verdict = "VALID" if result.is_valid else "INVALID"
    verdict_status = CheckStatus.PASS if result.is_valid else CheckStatus.FAIL
    rows = [
        ("Domain", f"[bold]{result.domain}[/bold]"),
        ("Status", f"[{STATUS_STYLES[verdict_status]}]{verdict}[/]"),
    ]
    if result.record:
        rows.append(("Record", result.record))
    if len(result.records) > 1:
        rows.append(("Duplicate records", " | ".join(result.records)))
    if result.policy:
        rows.append(("Policy (p)", result.policy))

    effective = result.effective_subdomain_policy
    if effective:
        source = "sp" if result.subdomain_policy else "inherited from p"
        rows.append(("Subdomain policy", f"{effective} ({source})"))

    if result.pct is not None:
        rows.append(("pct", f"{result.pct}%"))
    else:
        rows.append(("pct", "100% (default)"))

    rows.append(
        ("Aggregate reports (rua)", ", ".join(result.rua) if result.rua else "none requested")
    )
    if result.ruf:
        rows.append(("Forensic reports (ruf)", ", ".join(result.ruf)))

    alignment: list[str] = []
    for name, value in (("DKIM", result.adkim), ("SPF", result.aspf)):
        if value is None:
            alignment.append(f"{name} relaxed (default)")
        else:
            alignment.append(f"{name} {'strict' if value == 's' else 'relaxed'}")
    rows.append(("Alignment", ", ".join(alignment)))

    if result.fo:
        rows.append(("Failure options (fo)", result.fo))
    if result.rf:
        rows.append(("Report format (rf)", result.rf))
    if result.ri is not None:
        rows.append(("Report interval (ri)", f"{result.ri} s"))

    console.print(_result_table("DMARC Policy", rows))

    for error in result.errors:
        print_error(error)
    for warning in result.warnings:
        print_warning(warning)

    print_note(
        "MailSentry reads the published DMARC policy only: it does not send mail "
        "and does not fetch aggregate or forensic reports."
    )
