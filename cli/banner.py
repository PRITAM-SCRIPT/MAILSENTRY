"""Application banner for the MailSentry CLI."""

from __future__ import annotations

from rich.console import Console, Group
from rich.panel import Panel
from rich.text import Text

from core import AUTHOR, PROJECT_NAME, PROJECT_TAGLINE, __version__

_BANNER_ART = r"""
 __  __       _ _ ____            _
|  \/  | __ _(_) / ___|  ___ _ __ | |_ _ __ _   _
| |\/| |/ _` | | \___ \ / _ \ '_ \| __| '__| | | |
| |  | | (_| | | |___) |  __/ | | | |_| |  | |_| |
|_|  |_|\__,_|_|_|____/ \___|_| |_|\__|_|   \__, |
                                           |___/
""".strip("\n")


def build_banner() -> Panel:
    """Build the bootstrap banner as a Rich renderable.

    Kept separate from printing so tests can inspect it and the interactive menu
    can reuse it without side effects.
    """
    art = Text(_BANNER_ART, style="bold cyan", no_wrap=True)
    details = Text()
    details.append(PROJECT_TAGLINE, style="bold white")
    details.append(f"  v{__version__}\n", style="dim")
    details.append(f"Developed by {AUTHOR}", style="dim")
    return Panel(
        Group(art, details),
        title=f"[bold cyan]{PROJECT_NAME}[/bold cyan]",
        border_style="cyan",
        padding=(0, 2),
        expand=False,
    )


def print_banner(console: Console) -> None:
    """Print the banner using the given Rich console."""
    console.print(build_banner())
