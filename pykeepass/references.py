"""Bounded, memoized KeePass field-reference resolution.

This module is intentionally independent from :mod:`pykeepass.entry` to avoid
an import cycle.  A :class:`ReferenceResolver` is the context for exactly one
high-level operation (one direct resolution or one ``find_entries`` call).
Caches never live on :class:`~pykeepass.pykeepass.PyKeePass`, so values are
never reused across operations.

Representation and cost
-----------------------
Each distinct XML entry/field pair is a :class:`FieldKey`.  Its raw text is
parsed once into literals/reference edges; target selectors and dependency
nodes are memoized for the operation.  ``max_fields`` bounds these distinct
resolved entry-field nodes, including the requested root and each expanded
target or query filter field.  Raw selector matching remains an unexpanded
database query and does not propagate protection.  An iterative DFS builds the
reachable DAG and detects active-key cycles without Python recursion.

For every node we store its exact expanded UTF-8 byte length as a Python
integer.  An edge contributes the target length once per occurrence, so
repeated replacements are counted repeatedly.  This makes billion-laughs
length growth visible in O(number of graph edges) arithmetic before any
exponential string is materialized.

Building the reachable graph ahead of rendering costs O(V + E) memory/time for
the fields one operation can reach.  It does not inspect or index the whole
database.  A fully on-demand evaluator would use less memory for a single
simple path, but would either revisit shared/repeated targets or need the same
memoization and could discover a byte-budget failure only after constructing
partial output.  Rendering is iterative; multi-parent targets are rendered to
a cached string while single-parent chains are streamed into one output list.
"""

import re
import uuid
from collections import Counter
from typing import NamedTuple

from lxml import etree

from .exceptions import (
    AmbiguousReferenceError,
    InvalidReferenceError,
    ReferenceByteLimitError,
    ReferenceCycleError,
    ReferenceFieldLimitError,
    ReferenceNotFoundError,
)

# Keep this expression identical to the legacy unbounded dereferencer.
REFERENCE_RE = re.compile(r'({REF:([TUPANI])@([TUPANI]):([^}]+)})')

FIELD_CODE_TO_ATTRIBUTE = {
    'T': 'title',
    'U': 'username',
    'P': 'password',
    'A': 'url',
    'N': 'notes',
    'I': 'uuid',
}
ATTRIBUTE_TO_FIELD_CODE = {v: k for k, v in FIELD_CODE_TO_ATTRIBUTE.items()}

ATTRIBUTE_TO_XML_KEY = {
    'title': 'Title',
    'username': 'UserName',
    'password': 'Password',
    'url': 'URL',
    'notes': 'Notes',
}

DEFAULT_MAX_FIELDS = 10_000
DEFAULT_MAX_BYTES = 10 * 1024 * 1024


class ResolvedField(NamedTuple):
    """A resolved field value and its propagated protection flag."""

    value: str
    protected: bool

    @property
    def text(self):
        """Alias for :attr:`value`."""
        return self.value

    @property
    def resolved(self):
        """Alias for :attr:`value`."""
        return self.value

    @property
    def is_protected(self):
        """Alias for :attr:`protected`."""
        return self.protected

    def __getitem__(self, key):
        if isinstance(key, str):
            if key in ('value', 'text', 'resolved'):
                return self.value
            if key in ('protected', 'is_protected'):
                return self.protected
            raise KeyError(key)
        return tuple.__getitem__(self, key)

    def get(self, key, default=None):
        """Dictionary-like access for callers expecting a mapping result."""
        try:
            return self[key]
        except KeyError:
            return default


class ReferenceLimits(NamedTuple):
    """Positive bounds for a bounded reference operation."""

    max_fields: int = DEFAULT_MAX_FIELDS
    max_bytes: int = DEFAULT_MAX_BYTES


class FieldKey(NamedTuple):
    """Identity of one XML entry field within one resolver operation.

    ``location`` is the stable XML element path.  It distinguishes a current
    entry from history items that share the same UUID, while ``str(key)`` and
    error metadata still expose only the entry UUID and field name.
    """

    entry_uuid: object = None
    field: str = ''
    location: object = None

    def __str__(self):
        code = ATTRIBUTE_TO_FIELD_CODE.get(self.field)
        field_label = '{}({})'.format(self.field, code) if code else self.field
        return '{}:{}'.format(self.entry_uuid, field_label)


class _Literal:
    __slots__ = ('text', 'size')

    def __init__(self, text):
        self.text = text
        self.size = len(text.encode('utf-8'))


class _Ref:
    __slots__ = ('wanted', 'search', 'selector', 'raw', 'target_key')

    def __init__(self, match):
        self.raw, wanted_code, search_code, self.selector = match.groups()
        self.wanted = FIELD_CODE_TO_ATTRIBUTE[wanted_code]
        self.search = FIELD_CODE_TO_ATTRIBUTE[search_code]
        self.target_key = None


class _Node:
    __slots__ = ('key', 'segments', 'raw_protected', 'length', 'protected')

    def __init__(self, key, segments, raw_protected):
        self.key = key
        self.segments = segments
        self.raw_protected = bool(raw_protected)
        self.length = 0
        self.protected = bool(raw_protected)


class _RenderFrame:
    __slots__ = ('node', 'index', 'start')

    def __init__(self, node, start):
        self.node = node
        self.index = 0
        self.start = start


def positive_int(name, value):
    """Validate a positive integer bound."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError('{} must be a positive integer'.format(name))
    if value <= 0:
        raise ValueError('{} must be a positive integer'.format(name))
    return value


def coerce_limits(max_fields=None, max_bytes=None, limits=None):
    """Return validated limits from discrete arguments or a limits object."""
    if limits is not None:
        if max_fields is None:
            max_fields = getattr(limits, 'max_fields', None)
        if max_bytes is None:
            max_bytes = getattr(limits, 'max_bytes', None)

    if max_fields is None:
        max_fields = DEFAULT_MAX_FIELDS
    if max_bytes is None:
        max_bytes = DEFAULT_MAX_BYTES

    return (
        positive_int('max_fields', max_fields),
        positive_int('max_bytes', max_bytes),
    )


def parse_segments(value):
    """Split a raw field into literal text and reference segments."""
    if value is None:
        return []
    if not isinstance(value, str):
        raise TypeError('Field value must be a string, not {}'.format(type(value)))

    segments = []
    position = 0
    for match in REFERENCE_RE.finditer(value):
        if match.start() > position:
            segments.append(_Literal(value[position:match.start()]))
        segments.append(_Ref(match))
        position = match.end()
    if position < len(value):
        segments.append(_Literal(value[position:]))
    return segments


def entry_field_key(entry, attribute):
    """Return the operation key for an entry and canonical field name."""
    if attribute not in ATTRIBUTE_TO_FIELD_CODE:
        raise ValueError('Unsupported reference field {!r}'.format(attribute))
    return FieldKey(entry.uuid, attribute, entry._path)


class ReferenceResolver:
    """Per-operation dependency graph, budget, and memoization caches."""

    def __init__(self, kp, max_fields=None, max_bytes=None, limits=None):
        self.kp = kp
        self.max_fields, self.max_bytes = coerce_limits(
            max_fields, max_bytes, limits
        )
        self.nodes = {}
        self.states = {}
        self.target_cache = {}
        self.render_cache = {}
        self._bytes_used = 0
        self._field_count = 0

    @property
    def field_count(self):
        """Number of distinct entry fields read for dependency nodes."""
        return self._field_count

    @property
    def bytes_used(self):
        """Cumulative bytes reserved for top-level values in this operation."""
        return self._bytes_used

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def resolve(self, entry, attribute):
        """Alias for :meth:`resolve_entry_field`."""
        return self.resolve_entry_field(entry, attribute)

    def resolve_entry_field(self, entry, attribute):
        """Resolve one named field supplied through the ``Entry`` API."""
        key = entry_field_key(entry, attribute)
        if key not in self.nodes:
            self._create_entry_node(key, entry)
        self._build(key)
        return self._reserve_and_render(key)

    def resolve_value(self, value, protected=False, field_name='value',
                      entry_uuid=None):
        """Resolve an ad hoc string not necessarily taken from an Entry."""
        key = FieldKey(entry_uuid, field_name, 'anonymous:{}'.format(id(self)))
        node = _Node(key, parse_segments(value), protected)
        self.nodes[key] = node
        self.states[key] = 1
        self._build(key)
        return self._reserve_and_render(key)

    # ---------- graph construction ----------

    def _create_entry_node(self, key, entry):
        if key in self.nodes:
            return self.nodes[key]

        if self._field_count >= self.max_fields:
            raise ReferenceFieldLimitError(
                entry_uuid=key.entry_uuid,
                field=key.field,
                limit=self.max_fields,
                read=self._field_count,
            )

        raw_value, raw_protected = self._read_raw_field(entry, key.field)
        node = _Node(key, parse_segments(raw_value), raw_protected)
        self.nodes[key] = node
        self.states[key] = 1
        self._field_count += 1
        return node

    @staticmethod
    def _read_raw_field(entry, attribute):
        if attribute == 'uuid':
            # KeePass field references expand I to 32 lowercase hex digits.
            return entry.uuid.hex, False

        xml_key = ATTRIBUTE_TO_XML_KEY[attribute]
        value = entry._get_string_field(xml_key)
        protected = entry._is_property_protected(xml_key)
        return (value if value is not None else ''), protected

    def _build(self, root_key):
        """Discover dependencies with an explicit DFS stack.

        This avoids Python recursion for long acyclic chains.  A key in state
        ``1`` is on the current stack; encountering it again is a cycle.
        """
        if self.states.get(root_key) == 2:
            return self.nodes[root_key]

        stack = [[root_key, 0]]
        while stack:
            frame = stack[-1]
            key = frame[0]
            node = self.nodes[key]

            if frame[1] >= len(node.segments):
                self._compute_node(node)
                self.states[key] = 2
                stack.pop()
                continue

            segment = node.segments[frame[1]]
            frame[1] += 1

            if not isinstance(segment, _Ref):
                continue

            target_entry, target_key = self._find_target(segment, key)
            segment.target_key = target_key
            state = self.states.get(target_key)

            if state == 1:
                cycle_start = next(
                    index for index, active_frame in enumerate(stack)
                    if active_frame[0] == target_key
                )
                cycle = [active_frame[0] for active_frame in stack[cycle_start:]]
                cycle.append(target_key)
                raise ReferenceCycleError(
                    entry_uuid=target_key.entry_uuid,
                    field=target_key.field,
                    cycle=cycle,
                )

            if state is None:
                self._create_entry_node(target_key, target_entry)
                stack.append([target_key, 0])

        return self.nodes[root_key]

    def _compute_node(self, node):
        length = 0
        protected = node.raw_protected
        for segment in node.segments:
            if isinstance(segment, _Literal):
                length += segment.size
            else:
                dependency = self.nodes[segment.target_key]
                # One addition per segment occurrence: repeated replacements
                # deliberately count repeatedly.
                length += dependency.length
                protected = protected or dependency.protected
        node.length = length
        node.protected = protected

    # ---------- raw target matching ----------

    def _find_target(self, ref, source_key):
        cache_key, selector_value = self._selector_cache_key(ref, source_key)
        if cache_key in self.target_cache:
            matches = self.target_cache[cache_key]
        else:
            attribute = ref.search
            try:
                # Targets are always matched against raw, unexpanded fields.
                matches = self.kp.find_entries(
                    first=False, **{attribute: selector_value}
                )
            except etree.XPathError:
                # Untrusted selector text may contain XPath metacharacters
                # such as quotes.  Fall back to exact raw Python comparison.
                matches = self._raw_selector_scan(attribute, selector_value)
            self.target_cache[cache_key] = matches

        if not matches:
            raise ReferenceNotFoundError(
                'Field reference target was not found',
                entry_uuid=source_key.entry_uuid,
                field=source_key.field,
            )
        if len(matches) > 1:
            raise AmbiguousReferenceError(
                entry_uuid=source_key.entry_uuid,
                field=source_key.field,
                matching_uuids=[entry.uuid for entry in matches],
            )

        target_entry = matches[0]
        target_key = FieldKey(
            target_entry.uuid, ref.wanted, target_entry._path
        )
        return target_entry, target_key

    def _raw_selector_scan(self, attribute, selector_value):
        matches = []
        for candidate in self.kp.entries:
            if attribute == 'uuid':
                if candidate.uuid == selector_value:
                    matches.append(candidate)
            else:
                raw_value, _ = self._read_raw_field(candidate, attribute)
                if raw_value == selector_value:
                    matches.append(candidate)
        return matches

    def _selector_cache_key(self, ref, source_key):
        """Normalize and validate a selector without exposing its value."""
        attribute = ref.search
        if attribute == 'uuid':
            try:
                selector_uuid = uuid.UUID(ref.selector)
            except (ValueError, AttributeError, TypeError):
                raise InvalidReferenceError(
                    'Field reference has an invalid UUID selector',
                    entry_uuid=source_key.entry_uuid,
                    field=source_key.field,
                ) from None
            return ('uuid', str(selector_uuid)), selector_uuid

        return (attribute, ref.selector), ref.selector

    # ---------- byte budget and rendering ----------

    def _reserve_and_render(self, key):
        node = self.nodes[key]
        required = node.length
        if self._bytes_used + required > self.max_bytes:
            raise ReferenceByteLimitError(
                entry_uuid=key.entry_uuid,
                field=key.field,
                limit=self.max_bytes,
                used=self._bytes_used,
                required=required,
            )

        # Reserve before materializing.  The precomputed length is exact, so a
        # successful render cannot create an unbounded expanded string.
        self._bytes_used += required
        value = self._render(key)
        return ResolvedField(value, node.protected)

    def _reference_counts(self):
        counts = Counter()
        for node in self.nodes.values():
            for segment in node.segments:
                if isinstance(segment, _Ref) and segment.target_key is not None:
                    counts[segment.target_key] += 1
        return counts

    def _render(self, root_key):
        """Render a graph with an iterative stack and structural sharing."""
        counts = self._reference_counts()
        parts = []
        stack = [_RenderFrame(self.nodes[root_key], 0)]

        while stack:
            frame = stack[-1]
            node = frame.node
            key = node.key

            if frame.index >= len(node.segments):
                # A key referenced more than once is rendered once and its
                # string is reused for later replacements.  Single-parent
                # chains append directly to the root output, avoiding O(n^2)
                # intermediate string joins.
                if counts.get(key, 0) > 1 and key not in self.render_cache:
                    text = ''.join(parts[frame.start:])
                    parts[frame.start:] = [text]
                    self.render_cache[key] = text
                stack.pop()
                continue

            segment = node.segments[frame.index]
            frame.index += 1

            if isinstance(segment, _Literal):
                parts.append(segment.text)
                continue

            target_key = segment.target_key
            if target_key in self.render_cache:
                parts.append(self.render_cache[target_key])
                continue

            target_node = self.nodes[target_key]
            if target_node.length == 0:
                # Skip potentially expensive traversal of empty expansions.
                parts.append('')
                continue

            stack.append(_RenderFrame(target_node, len(parts)))

        return ''.join(parts)


# Descriptive aliases for callers that think of the object as an operation
# context rather than an implementation-specific resolver.
ReferenceContext = ReferenceResolver
BoundedReferenceResolver = ReferenceResolver
BoundedDereferencer = ReferenceResolver
BoundedReferenceContext = ReferenceResolver
DereferenceContext = ReferenceResolver
DerefContext = ReferenceResolver
ResolvedValue = ResolvedField
DereferencedField = ResolvedField
