"""Central exception hierarchy for MailSentry.

All expected (non-programming) failures raised by MailSentry derive from
:class:`MailSentryError`. This gives the CLI a single place to translate errors
into friendly messages and correct exit codes, instead of scattering
``try/except`` blocks across commands.

DNS failures get their own subclasses so the DNS layer can distinguish "this
name does not exist" (a definitive answer) from "the resolver did not answer in
time" (an inconclusive one). ``ReportError`` and ``StorageError`` arrive with the
report and history phases; unused exception classes are dead code, so they are
not declared yet.
"""

from __future__ import annotations


class MailSentryError(Exception):
    """Base class for every expected MailSentry failure."""


class InputValidationError(MailSentryError):
    """Raised when user-supplied input cannot be parsed or normalized."""


class ConfigurationError(MailSentryError):
    """Raised when an invalid or unsafe configuration is requested."""


class DNSLookupError(MailSentryError):
    """Raised when a DNS query fails for a reason other than a timeout."""


class DNSTimeoutError(DNSLookupError):
    """Raised when a DNS query exceeds the configured timeout.

    Subclasses :class:`DNSLookupError` so callers can either handle timeouts
    specifically or treat every DNS failure the same way.
    """


class NXDomainError(DNSLookupError):
    """Raised when the queried name does not exist (NXDOMAIN).

    This is a definitive answer, not a failure of the resolver: the domain is
    not published in DNS at all.
    """


class NoAnswerError(DNSLookupError):
    """Raised when the name exists but has no record of the requested type."""
