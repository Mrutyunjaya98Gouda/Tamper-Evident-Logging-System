"""A log in which any change, removal or reordering of entries can be detected."""

from .log import (
    IntegrityError,
    KeyChangedError,
    TamperEvidentLog,
    verify_consistency,
    verify_inclusion,
)
from .records import Entry, FormatError, Head
from .verify import VerificationResult, verify_log

__all__ = [
    "Entry",
    "FormatError",
    "Head",
    "IntegrityError",
    "KeyChangedError",
    "TamperEvidentLog",
    "VerificationResult",
    "verify_consistency",
    "verify_inclusion",
    "verify_log",
]
__version__ = "2.0.0"
