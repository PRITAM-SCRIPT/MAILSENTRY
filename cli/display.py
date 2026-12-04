"""Terminal presentation layer for MailSentry.

Everything user-facing lives here so commands stay thin: they validate input,
call the analysis layer and hand results to a renderer. This also keeps Rich
markup out of the analysis modules, which must stay usable by tests and future
report generators.
"""

from __future__ import annotations

import logging
from collections.abc import Iterator
from contextlib import contextmanager

import typer
from rich.console import Console
from rich.table import Table

from core.exceptions import MailSentryError
from core.models import CheckStatus, DomainValidationResult, EmailValidationResult

console = Console()

_log = logging.getLogger("mailsentry.cli")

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
