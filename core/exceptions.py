"""Central exception hierarchy for MailSentry.

All expected (non-programming) failures raised by MailSentry derive from
:class:`MailSentryError`. This gives the CLI a single place to translate errors
into friendly messages and correct exit codes, instead of scattering
``try/except`` blocks across commands.

Phase 2 and later add more specific subclasses (``DNSLookupError``,
``DNSTimeoutError``, ``RecordNotFoundError``, ``ReportError``, ``StorageError``).
They are deliberately not declared yet: unused exception classes are dead code.
"""

from __future__ import annotations


class MailSentryError(Exception):
    """Base class for every expected MailSentry failure."""


class InputValidationError(MailSentryError):
    """Raised when user-supplied input cannot be parsed or normalized."""


class ConfigurationError(MailSentryError):
    """Raised when an invalid or unsafe configuration is requested."""
