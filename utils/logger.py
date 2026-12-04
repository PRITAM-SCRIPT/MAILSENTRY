"""Logging setup for MailSentry.

Logging goes to stderr through Rich so that report paths and terminal output on
stdout stay clean. Debug mode adds timestamps, which are useful when diagnosing
DNS failures in later phases.

Security note: only operational metadata is ever logged (domain names, record
types, error messages). Secrets, credentials and full message content are never
logged.
"""

from __future__ import annotations

import logging

from rich.console import Console
from rich.logging import RichHandler

_ROOT_LOGGER_NAME = "mailsentry"

_console = Console(stderr=True)


def configure_logging(*, verbose: bool = False, quiet: bool = False) -> logging.Logger:
    """Configure the root ``mailsentry`` logger exactly once.

    Args:
        verbose: Show DEBUG messages (and timestamps).
        quiet: Show only ERROR messages; otherwise WARNING and above.

    Returns:
        The configured ``mailsentry`` logger.
    """
    logger = logging.getLogger(_ROOT_LOGGER_NAME)
    logger.setLevel(_level_for(verbose=verbose, quiet=quiet))

    # Repeated calls (common in tests and the interactive menu) must not stack
    # duplicate handlers, otherwise every line is printed multiple times.
    for handler in list(logger.handlers):
        logger.removeHandler(handler)

    handler = RichHandler(
        console=_console,
        show_path=False,
        show_time=verbose,
        markup=False,
        rich_tracebacks=verbose,
        log_time_format="%H:%M:%S",
    )
    handler.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(handler)
    logger.propagate = False
    return logger


def get_logger(name: str) -> logging.Logger:
    """Return a namespaced child logger, e.g. ``mailsentry.spf``.

    Args:
        name: Short module name used as the logger suffix.
    """
    return logging.getLogger(f"{_ROOT_LOGGER_NAME}.{name}")


def _level_for(*, verbose: bool, quiet: bool) -> int:
    """Map CLI verbosity flags to a logging level."""
    if verbose:
        return logging.DEBUG
    if quiet:
        return logging.ERROR
    return logging.WARNING
