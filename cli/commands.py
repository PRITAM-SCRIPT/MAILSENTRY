"""Typer commands and the interactive menu for MailSentry.

Commands are intentionally thin: they validate input, call the core layer and
render results. Any analysis logic belongs in ``core`` or ``modules`` so it stays
testable without a terminal.
"""

from __future__ import annotations

from dataclasses import dataclass

import typer
from rich import box
from rich.table import Table

from cli.banner import print_banner
from cli.display import (
    console,
    error_boundary,
    print_error,
    print_info,
    print_note,
    print_warning,
    render_dkim,
    render_dmarc,
    render_dns_records,
    render_domain_validation,
    render_email_validation,
    render_mx_records,
    render_spf,
)
from core import PROJECT_NAME, __version__
from core.models import (
    AppSettings,
    DKIMResult,
    DMARCResult,
    DNSRecordSet,
    LookupStatus,
    MXRecordSet,
    SPFResult,
)
from core.validator import validate_domain, validate_email_address
from modules.dkim_checker import check_dkim
from modules.dmarc_checker import check_dmarc
from modules.dns_lookup import DNSResolver, collect_dns_records
from modules.mx_checker import check_mx
from modules.spf_checker import check_spf
from utils.logger import configure_logging

DEFAULT_TIMEOUT = 5.0
EXIT_OK = 0
EXIT_INVALID_INPUT = 1
EXIT_USAGE = 2

app = typer.Typer(
    name="mailsentry",
    help=(
        "MailSentry - email security assessment tool. "
        "Validates email addresses and assesses domain-level email security "
        "(DNS, MX, SPF, DKIM, DMARC)."
    ),
    no_args_is_help=False,
    invoke_without_command=True,
    add_completion=False,
    rich_markup_mode="rich",
)


@dataclass(frozen=True)
class MenuEntry:
    """One row of the interactive menu."""

    key: str
    label: str
    available: bool
    target_phase: str = ""


MENU_ENTRIES: tuple[MenuEntry, ...] = (
    MenuEntry(key="1", label="Check Email Address", available=True),
    MenuEntry(
        key="2",
        label="Analyze Domain Security (DNS + MX + SPF + DKIM + DMARC)",
        available=True,
    ),
    MenuEntry(key="3", label="Bulk Analysis", available=False, target_phase="Phase 8"),
    MenuEntry(key="4", label="View Scan History", available=False, target_phase="Phase 8"),
    MenuEntry(key="5", label="Exit", available=True),
)


def _version_callback(value: bool | None) -> None:
    """Print the version and exit, without running any other work."""
    if value:
        console.print(f"{PROJECT_NAME} {__version__}")
        raise typer.Exit(code=EXIT_OK)


@app.callback()
def main(  # noqa: PLR0913 - every CLI flag is a separate option by design
    ctx: typer.Context,
    version: bool | None = typer.Option(
        None,
        "--version",
        "-V",
        callback=_version_callback,
        is_eager=True,
        help="Show the version and exit.",
    ),
    timeout: float = typer.Option(
        DEFAULT_TIMEOUT,
        "--timeout",
        "-t",
        min=1.0,
        max=60.0,
        help="DNS query timeout in seconds.",
    ),
    quiet: bool = typer.Option(
        False,
        "--quiet",
        "-q",
        help="Hide the banner and notes; print results only.",
    ),
    verbose: bool = typer.Option(
        False,
        "--verbose",
        "-v",
        help="Enable debug logging and tracebacks.",
    ),
) -> None:
    """Configure logging, print the banner and start the menu when no command is given."""
    if quiet and verbose:
        raise typer.BadParameter("--quiet and --verbose cannot be used together.")

    settings = AppSettings(timeout=timeout, quiet=quiet, verbose=verbose)
    ctx.obj = settings
    configure_logging(verbose=verbose, quiet=quiet)

    if not quiet:
        print_banner(console)
    if verbose:
        print_info(
            f"timeout={settings.timeout:g}s quiet={settings.quiet} verbose={settings.verbose}"
        )

    if ctx.invoked_subcommand is None:
        run_interactive_menu(settings)


@app.command()
def check(
    ctx: typer.Context,
    email: str = typer.Argument(..., help="Email address to validate, e.g. security@example.com"),
    selectors: str | None = typer.Option(
        None,
        "--selectors",
        help="Comma-separated DKIM selectors to check, e.g. google,selector1.",
    ),
) -> None:
    """Validate an email address, then inspect its domain's DNS, MX, SPF, DKIM and DMARC."""
    settings = _settings(ctx)
    selected = _parse_selectors(selectors)
    with error_boundary():
        valid = _analyze_email(settings, email, selected)

    if not valid:
        raise typer.Exit(code=EXIT_INVALID_INPUT)


@app.command()
def domain(
    ctx: typer.Context,
    target: str = typer.Argument(
        ..., metavar="DOMAIN", help="Domain to validate, e.g. example.com"
    ),
    selectors: str | None = typer.Option(
        None,
        "--selectors",
        help="Comma-separated DKIM selectors to check, e.g. google,selector1.",
    ),
) -> None:
    """Validate a domain and inspect its DNS, MX, SPF, DKIM and DMARC configuration."""
    settings = _settings(ctx)
    selected = _parse_selectors(selectors)
    with error_boundary():
        usable = _analyze_domain(settings, target, selected)

    if not usable:
        raise typer.Exit(code=EXIT_INVALID_INPUT)


def _parse_selectors(raw: str | None) -> tuple[str, ...]:
    """Split a ``--selectors`` value into unique selector labels.

    Syntax errors inside a single selector are reported per selector by the
    DKIM checker, which is why only an empty list is rejected here.
    """
    if raw is None:
        return ()
    unique: list[str] = []
    for part in raw.split(","):
        selector = part.strip()
        if selector and selector not in unique:
            unique.append(selector)
    if not unique:
        raise typer.BadParameter(
            "--selectors needs at least one selector name, e.g. --selectors google,selector1"
        )
    return tuple(unique)


def _analyze_email(
    settings: AppSettings,
    raw: str,
    selectors: tuple[str, ...] = (),
) -> bool:
    """Validate one address, render it and query its domain.

    Returns:
        ``True`` when the address is syntactically valid. DNS failures do not
        change this result: an unreachable resolver does not make an address
        malformed, and the DNS tables already say what could not be checked.
    """
    result = validate_email_address(raw)
    render_email_validation(result)
    if not result.is_valid or not result.domain:
        return False

    _render_dns_overview(settings, result.domain, selectors)
    return True


def _analyze_domain(
    settings: AppSettings,
    target: str,
    selectors: tuple[str, ...] = (),
) -> bool:
    """Validate one domain, render it and query DNS/MX.

    Returns:
        ``False`` when the domain is malformed or does not exist in DNS, so the
        command can exit non-zero. A timeout is reported as incomplete results,
        not as a nonexistent domain.
    """
    result = validate_domain(target)
    render_domain_validation(result)
    if not result.is_valid or not result.domain:
        return False

    missing = _render_dns_overview(settings, result.domain, selectors)
    return not missing


def _render_dns_overview(
    settings: AppSettings,
    domain: str,
    selectors: tuple[str, ...] = (),
) -> bool:
    """Query and render DNS, MX and SPF for a domain.

    Returns:
        ``True`` when DNS definitively reports that the domain does not exist.
    """
    checks = _collect_dns(settings, domain, selectors)
    render_dns_records(checks.record_sets)
    render_mx_records(checks.mx_set)
    render_spf(checks.spf)
    if checks.dkim is not None:
        render_dkim(checks.dkim)
    if checks.dmarc is not None:
        render_dmarc(checks.dmarc)

    missing = any(record_set.status is LookupStatus.NOT_FOUND for record_set in checks.record_sets)
    if missing:
        print_warning(f"{domain} does not exist in DNS, so it cannot receive mail.")
    return missing


@dataclass(frozen=True)
class DomainChecks:
    """Everything one domain analysis collects, gathered in a single DNS pass."""

    record_sets: tuple[DNSRecordSet, ...]
    mx_set: MXRecordSet
    spf: SPFResult
    dkim: DKIMResult | None = None
    dmarc: DMARCResult | None = None


def _collect_dns(
    settings: AppSettings,
    domain: str,
    selectors: tuple[str, ...] = (),
) -> DomainChecks:
    """One resolver, one pass: A/AAAA/TXT, MX, SPF, DKIM selectors and DMARC.

    The TXT set collected for the DNS table is handed to the SPF checker so the
    same records are never queried twice. DKIM needs a per-selector name and
    DMARC needs ``_dmarc.<domain>``, so both perform their own queries: DKIM
    only for selectors the user supplied, DMARC always exactly once.
    """
    resolver = DNSResolver(settings)
    record_sets = collect_dns_records(resolver, domain)
    txt_set = next(
        (record_set for record_set in record_sets if record_set.record_type == "TXT"),
        None,
    )
    return DomainChecks(
        record_sets=record_sets,
        mx_set=check_mx(resolver, domain),
        spf=check_spf(resolver, domain, txt_set=txt_set),
        dkim=check_dkim(resolver, domain, selectors),
        dmarc=check_dmarc(resolver, domain),
    )


def _settings(ctx: typer.Context) -> AppSettings:
    """Return the settings built by the callback, falling back to defaults."""
    return ctx.obj if isinstance(ctx.obj, AppSettings) else AppSettings()


def run_interactive_menu(settings: AppSettings) -> None:
    """Run the interactive menu loop.

    Used when ``mailsentry.py`` is started without a subcommand. Options that
    depend on modules from later phases are shown as not yet available rather
    than silently doing nothing.
    """
    while True:
        _render_menu()
        try:
            choice = (
                console.input("\n[bold cyan]mailsentry[/bold cyan] [dim]>[/dim] ").strip().lower()
            )
        except (EOFError, KeyboardInterrupt):
            console.print()
            print_note("Input closed - exiting MailSentry.")
            return

        if choice in {"5", "q", "quit", "exit"}:
            print_note("Exiting MailSentry. Stay secure.")
            return
        if choice == "1":
            _menu_check_email(settings)
            continue
        if choice == "2":
            _menu_analyze_domain(settings)
            continue

        entry = _find_entry(choice)
        if entry is None:
            print_error(f"Invalid choice {choice!r}. Enter a number from 1 to 5.")
        elif not entry.available:
            print_warning(
                f"{entry.label} is not available yet - scheduled for {entry.target_phase}."
            )


def _render_menu() -> None:
    """Print the interactive menu table."""
    table = Table(box=box.SIMPLE, header_style="bold cyan", pad_edge=False)
    table.add_column("#", justify="center", style="bold", width=3)
    table.add_column("Action")
    table.add_column("Status", justify="right")
    for entry in MENU_ENTRIES:
        if entry.available:
            table.add_row(entry.key, entry.label, "[green]ready[/green]")
        else:
            table.add_row(
                entry.key,
                f"[dim]{entry.label}[/dim]",
                f"[dim]{entry.target_phase}[/dim]",
            )
    console.print(table)


def _find_entry(key: str) -> MenuEntry | None:
    """Look up a menu entry by its key."""
    return next((entry for entry in MENU_ENTRIES if entry.key == key), None)


def _menu_check_email(settings: AppSettings) -> None:
    """Prompt for an email address and validate it inside the menu loop."""
    try:
        raw = console.input("Email address: ").strip()
    except (EOFError, KeyboardInterrupt):
        console.print()
        return

    if not raw:
        print_error("No email address provided.")
        return

    with error_boundary():
        _analyze_email(settings, raw)


def _menu_analyze_domain(settings: AppSettings) -> None:
    """Prompt for a domain and analyze it inside the menu loop."""
    try:
        raw = console.input("Domain: ").strip()
    except (EOFError, KeyboardInterrupt):
        console.print()
        return

    if not raw:
        print_error("No domain provided.")
        return

    with error_boundary():
        _analyze_domain(settings, raw)
