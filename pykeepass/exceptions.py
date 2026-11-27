# ----- binary parsing exceptions -----

class CredentialsError(Exception):
    pass

class PayloadChecksumError(Exception):
    pass

class HeaderChecksumError(Exception):
    pass

# ----- pykeepass exceptions -----

class BinaryError(Exception):
    pass

class MergeError(Exception):
    pass


# ----- Field reference exceptions -----

class FieldReferenceError(Exception):
    """Base class for bounded field-reference resolution failures.

    The message deliberately contains entry UUIDs, field names, and numeric
    limits only.  It must never contain field values because those values may
    be secrets.
    """

    field_codes = {
        'title': 'T',
        'username': 'U',
        'password': 'P',
        'url': 'A',
        'notes': 'N',
        'uuid': 'I',
    }

    def __init__(self, message, entry_uuid=None, field=None):
        self.entry_uuid = entry_uuid
        self.field = field
        location = []
        if entry_uuid is not None:
            location.append("entry UUID {}".format(entry_uuid))
        if field is not None:
            field_code = self.field_codes.get(field)
            field_label = "{} ({})".format(field, field_code) if field_code else field
            location.append("field {}".format(field_label))
        if location:
            message = "{} ({})".format(message, ", ".join(location))
        super().__init__(message)


class InvalidReferenceError(FieldReferenceError, ValueError):
    """A reference does not use the supported syntax or selector value."""


class ReferenceNotFoundError(FieldReferenceError):
    """A reference selector matched no raw entry field."""


class AmbiguousReferenceError(FieldReferenceError):
    """A reference selector matched more than one entry."""

    def __init__(self, message="Field reference is ambiguous", entry_uuid=None,
                 field=None, matching_uuids=None):
        self.matching_uuids = list(matching_uuids or [])
        if self.matching_uuids:
            message = "{}; {} matches".format(message, len(self.matching_uuids))
        super().__init__(message, entry_uuid=entry_uuid, field=field)


class ReferenceCycleError(FieldReferenceError):
    """A field references itself through a dependency cycle."""

    def __init__(self, message="Field reference cycle detected", entry_uuid=None,
                 field=None, cycle=None):
        self.cycle = list(cycle or [])
        if self.cycle:
            message = "{}; cycle: {}".format(
                message, " -> ".join(str(item) for item in self.cycle)
            )
        super().__init__(message, entry_uuid=entry_uuid, field=field)


class ReferenceBudgetExceeded(FieldReferenceError):
    """Base class for bounded-reference budget failures."""


class ReferenceFieldLimitError(ReferenceBudgetExceeded):
    """Resolving an operation would read more distinct fields than allowed."""

    def __init__(self, message="Field reference field budget exceeded",
                 entry_uuid=None, field=None, limit=None, read=None):
        self.limit = limit
        self.read = read
        if limit is not None:
            message = "{}; max_fields={}".format(message, limit)
        super().__init__(message, entry_uuid=entry_uuid, field=field)


class ReferenceByteLimitError(ReferenceBudgetExceeded):
    """Resolving an operation would emit more UTF-8 bytes than allowed."""

    def __init__(self, message="Field reference byte budget exceeded",
                 entry_uuid=None, field=None, limit=None, used=None,
                 required=None):
        self.limit = limit
        self.used = used
        self.required = required
        if limit is not None:
            message = "{}; max_bytes={}".format(message, limit)
        super().__init__(message, entry_uuid=entry_uuid, field=field)


# Compatibility aliases for likely public naming choices.
ReferenceError = FieldReferenceError
DereferenceError = FieldReferenceError
ReferenceLimitExceeded = ReferenceBudgetExceeded
MaxFieldsExceeded = ReferenceFieldLimitError
MaxBytesExceeded = ReferenceByteLimitError


# ----- Entry exceptions -----

# ----- Group exceptions -----

# ----- RecycleBin exceptions -----

class UnableToSendToRecycleBin(Exception):
    pass
