#!/usr/bin/env python3
"""MailSentry - email security assessment CLI entry point.

Run ``python mailsentry.py`` for the interactive menu, or
``python mailsentry.py --help`` for the command reference.
"""

from __future__ import annotations

from cli.commands import app


def main() -> None:
    """Start the MailSentry command-line application."""
    app()


if __name__ == "__main__":
    main()
