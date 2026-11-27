"""
.. include:: ../README.md
"""

from .pykeepass import PyKeePass, create_database
from .entry import Entry
from .group import Group
from .attachment import Attachment
from .merge import MergeConflict, merge_databases
from .references import (
    BoundedReferenceContext,
    BoundedReferenceResolver,
    DerefContext,
    DereferencedField,
    DereferenceContext,
    ReferenceContext,
    ReferenceLimits,
    ReferenceResolver,
    ResolvedField,
    ResolvedValue,
)
from .exceptions import (
    AmbiguousReferenceError,
    FieldReferenceError,
    InvalidReferenceError,
    MergeError,
    ReferenceBudgetExceeded,
    ReferenceByteLimitError,
    ReferenceCycleError,
    ReferenceFieldLimitError,
    ReferenceNotFoundError,
)
from .icons import icons
from .version import __version__

__all__ = [
    "__version__",
    "PyKeePass",
    "Entry",
    "Group",
    "Attachment",
    "MergeConflict",
    "MergeError",
    "merge_databases",
    "icons",
    "create_database",
    "ReferenceLimits",
    "ReferenceResolver",
    "ReferenceContext",
    "BoundedReferenceResolver",
    "DereferenceContext",
    "DerefContext",
    "BoundedReferenceContext",
    "ResolvedValue",
    "DereferencedField",
    "ResolvedField",
    "FieldReferenceError",
    "InvalidReferenceError",
    "ReferenceNotFoundError",
    "AmbiguousReferenceError",
    "ReferenceCycleError",
    "ReferenceBudgetExceeded",
    "ReferenceFieldLimitError",
    "ReferenceByteLimitError",
]
