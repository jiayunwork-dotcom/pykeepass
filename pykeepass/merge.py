"""Three-way merging of KeePass databases.

This module implements a three-way merge between a *base* database and two
diverged copies (*local* and *remote*).  The three input databases are never
modified: every merged structure is built from deep copies.

Only KDBX4 databases are supported and the merge assumes that:

* the group trees of the three databases are identical,
* the set of entry UUIDs is identical in all three databases,
* attachment names are unique within each entry.

Conflicts are never resolved silently.  Whenever both sides changed the same
thing relative to the base to different values, a `MergeConflict` is recorded
and the local value is kept in the merged database.

Attachment binaries are compared by their actual bytes.  Equal binary *IDs* in
different databases do not imply equal content, so the merged database builds
a fresh binary pool and remaps every attachment reference (current entries and
history entries alike) to a pool entry holding the original bytes.

Indexing, version expansion and memory trade-off
------------------------------------------------

History versions are *not* deep-copied up front.  For each version a small
content signature (modification time, string fields, attachment filename plus
the referenced bytes) is computed first; only a signature not seen before is
expanded into a deep copy and added to the merged history.  Identical versions
shared by base/local/remote therefore pay the copy cost once.

Binary bytes are never duplicated per history version.  A `_BinaryLookup`
materialises each source database's binary pool lazily and caches it, while
the merged `_BinaryPool` keys distinct byte strings by SHA-256 hash.  Hashing
reads each distinct binary once; a binary shared by thousands of history
entries occupies a single pool slot and the entries keep only integer
references.  The extra memory is thus bounded by the number of *distinct* byte
strings across the three databases, not by the total number of attachments or
history entries.  Hash collisions are resolved by comparing the actual bytes.
"""

import base64
import hashlib
import uuid
from copy import deepcopy

from construct import Container
from lxml.builder import E
from lxml.etree import Element

from .exceptions import MergeError

# source identifiers used when interning binaries into the merged pool
_SOURCE_BASE = 0
_SOURCE_LOCAL = 1
_SOURCE_REMOTE = 2


class MergeConflict:
    """A single merge conflict.

    Attributes:
        entry_uuid (`uuid.UUID`): UUID of the conflicting entry
        kind (`str`): one of ``'string'``, ``'attachment'`` or ``'group'``
        name (`str` or `None`): string field name, attachment filename, or
            `None` for a group conflict
        base: value found in the base database.  A string value, a tuple of
            ``(value, protected)``, binary bytes or a group UUID.
        local: value found in the local database
        remote: value found in the remote database
    """

    def __init__(self, entry_uuid, kind, name, base, local, remote):
        self.entry_uuid = entry_uuid
        self.kind = kind
        self.name = name
        self.base = base
        self.local = local
        self.remote = remote

    def __repr__(self):
        return (
            'MergeConflict(entry_uuid={}, kind={!r}, name={!r})'.format(
                self.entry_uuid, self.kind, self.name
            )
        )

    def __eq__(self, other):
        if not isinstance(other, MergeConflict):
            return NotImplemented
        return (
            self.entry_uuid == other.entry_uuid
            and self.kind == other.kind
            and self.name == other.name
            and self.base == other.base
            and self.local == other.local
            and self.remote == other.remote
        )

    def __hash__(self):
        return hash((self.entry_uuid, self.kind, self.name))


# ---------- deep copying of parsed containers ----------

def _clean_deepcopy(obj):
    """Deep copy a construct Container, dropping parse-time context.

    Parsed containers keep back-references such as ``_io`` (the underlying
    file/stream) which are neither picklable nor needed when the structure is
    rebuilt.  Plain lxml elements and ordinary Python values are copied with
    the normal `copy.deepcopy`.
    """
    if isinstance(obj, dict):
        new = obj.__class__()
        for key, value in obj.items():
            # construct stores parse context under underscore keys; none of it
            # is required for building
            if str(key).startswith('_'):
                continue
            new[key] = _clean_deepcopy(value)
        return new
    if isinstance(obj, list):
        return obj.__class__(_clean_deepcopy(value) for value in obj)
    return deepcopy(obj)


# ---------- XML helpers ----------

def _all_group_elements(tree):
    return tree.xpath('/KeePassFile/Root//Group')


def _current_entry_elements(tree):
    """Entry elements outside of History containers."""
    return tree.xpath('/KeePassFile/Root//Entry[not(ancestor::History)]')


def _group_uuid(element):
    return uuid.UUID(bytes=base64.b64decode(element.find('UUID').text))


def _string_state(entry_element):
    """Snapshot of every String field.

    Returns a mapping ``key -> (value, protected)``.  A missing field is
    represented by its absence, which lets field deletion be treated as a
    change.  ``value`` is `None` when the Value element carries no text.
    """
    state = {}
    for string in entry_element.findall('String'):
        key = string.find('Key').text
        value_elem = string.find('Value')
        protected = value_elem.attrib.get('Protected', 'False') == 'True'
        state[key] = (value_elem.text, protected)
    return state


def _attachment_state(entry_element):
    """Snapshot of every attachment: ``filename -> binary reference id``."""
    state = {}
    for binary in entry_element.findall('Binary'):
        filename = binary.find('Key').text
        ref = int(binary.find('Value').attrib['Ref'])
        state[filename] = ref
    return state


def _version_signature(version_element, binary_lookup):
    """Content signature of one entry version (current or history).

    Two versions are considered the same version only when their modification
    time, every string field (value *and* protection flag) and every
    attachment (filename *and* actual bytes) match.  Equal modification times
    with different contents produce distinct signatures, so versions can never
    overwrite each other merely because they share a timestamp.

    ``binary_lookup`` is a `_BinaryLookup` giving cached, lazy access to the
    owning database's bytes so that scanning many history versions does not
    rebuild the binary pool or re-read the same binary repeatedly.
    """
    time_elem = version_element.find('Times/LastModificationTime')
    mtime = time_elem.text if time_elem is not None else None
    strings = tuple(sorted(_string_state(version_element).items()))
    attachments = []
    for binary in version_element.findall('Binary'):
        filename = binary.find('Key').text
        ref = int(binary.find('Value').attrib['Ref'])
        attachments.append((filename, binary_lookup.get(ref)))
    attachments = tuple(sorted(attachments))
    return mtime, strings, attachments


class _BinaryLookup:
    """Lazy, cached read-only view of one database's binary bytes.

    The underlying `PyKeePass.binaries` property rebuilds the whole pool on
    every access, which would make history comparison quadratic.  This helper
    materialises the pool once and then serves bytes by reference id from a
    list, so a binary shared by dozens of history versions is decoded a single
    time and never copied into the versions themselves.
    """

    def __init__(self, kp):
        self._kp = kp
        self._binaries = None
        self._raw = None

    def _pool(self):
        if self._binaries is None:
            self._binaries = self._kp.binaries
            # KDBX4 stores a one-byte protection flag ahead of each binary
            self._raw = self._kp.payload.inner_header.binary
        return self._binaries

    def get(self, ref):
        return self._pool()[ref]

    def protected(self, ref):
        """Original KDBX4 protection flag (first byte) of a source binary."""
        self._pool()
        return bool(self._raw[ref].data[0])


# ---------- validation ----------

def _validate(base_kp, local_kp, remote_kp):
    for label, kp in (
        ('base', base_kp), ('local', local_kp), ('remote', remote_kp)
    ):
        if kp.version < (4, 0):
            raise MergeError(
                '{} database is KDBX{}, only KDBX4 databases can be merged'.format(
                    label, kp.version[0]
                )
            )

    def group_structure(kp):
        # identity is the group UUID; path is compared only as a sanity check
        # of tree shape, never for matching entries during the merge
        return sorted((g.uuid, tuple(g.path)) for g in kp.groups)

    base_groups = group_structure(base_kp)
    if group_structure(local_kp) != base_groups:
        raise MergeError('Local group tree differs from the base group tree')
    if group_structure(remote_kp) != base_groups:
        raise MergeError('Remote group tree differs from the base group tree')

    def entry_map(kp):
        return {e.uuid: e for e in kp.entries}

    base_entries = entry_map(base_kp)
    local_entries = entry_map(local_kp)
    remote_entries = entry_map(remote_kp)
    if set(local_entries) != set(base_entries):
        raise MergeError(
            'Local entry UUID set differs from the base entry UUID set'
        )
    if set(remote_entries) != set(base_entries):
        raise MergeError(
            'Remote entry UUID set differs from the base entry UUID set'
        )

    for label, entries in (
        ('base', base_entries),
        ('local', local_entries),
        ('remote', remote_entries),
    ):
        for entry_uuid, entry in entries.items():
            for scope, versions in (
                ('entry', [entry]),
                ('history', entry.history),
            ):
                for version in versions:
                    names = [a.filename for a in version.attachments]
                    if len(names) != len(set(names)):
                        raise MergeError(
                            'Duplicate attachment names in {} {} of '
                            'entry {}'.format(label, scope, entry_uuid)
                        )

    return base_entries, local_entries, remote_entries


# ---------- binary pool ----------

class _BinaryPool:
    """Fresh binary pool for the merged database.

    Bytes are indexed by content hash, so binaries shared by many attachments
    are stored once and compared by hashing rather than by repeatedly scanning
    the full pool.  Hash collisions are defended against by keeping the actual
    bytes of the first entry for each hash; a second distinct byte string with
    the same hash gets its own pool slot.

    Trade-off: hashing reads each distinct binary exactly once.  We never
    duplicate binaries per history version - versions only carry integer
    references - so the extra memory is bounded by the number of *distinct*
    byte strings across both sides, not by the number of history entries.
    """

    def __init__(self):
        # hash -> pool index of the bytes stored under that hash
        self._hash_index = {}
        # hash -> bytes, for collision verification only
        self._hash_bytes = {}
        # pool entries as stored in the KDBX4 inner header (flag byte + data)
        self.pool = []
        # source id -> {source ref: new pool index}
        self.ref_maps = {
            _SOURCE_BASE: {},
            _SOURCE_LOCAL: {},
            _SOURCE_REMOTE: {},
        }

    def intern(self, source_id, source_ref, data, protected=True):
        ref_map = self.ref_maps[source_id]
        if source_ref in ref_map:
            return ref_map[source_ref]

        digest = hashlib.sha256(data).digest()
        existing_index = self._hash_index.get(digest)
        if existing_index is not None and self._hash_bytes[digest] == data:
            ref_map[source_ref] = existing_index
            return existing_index

        # retain the original protection flag of the source binary
        new_index = len(self.pool)
        flag = b'\x01' if protected else b'\x00'
        self.pool.append(Container(type='binary', data=flag + data))
        self._hash_index[digest] = new_index
        self._hash_bytes[digest] = data
        ref_map[source_ref] = new_index
        return new_index


# ---------- XML editing helpers ----------

def _replace_string_field(entry_element, key, value_protected):
    """Create or overwrite a String field on a copied entry element."""
    existing = entry_element.xpath(
        'String/Key[text()="{}"]/..'.format(key)
    )
    existing = existing[0] if existing else None
    if existing is not None:
        entry_element.remove(existing)
    value, protected = value_protected
    if protected:
        field = E.String(E.Key(key), E.Value(value, Protected='True'))
    else:
        field = E.String(E.Key(key), E.Value(value))
    entry_element.append(field)


def _delete_string_field(entry_element, key):
    existing = entry_element.xpath(
        'String/Key[text()="{}"]/..'.format(key)
    )
    if existing:
        entry_element.remove(existing[0])


def _delete_attachment(entry_element, filename):
    existing = entry_element.xpath(
        'Binary/Key[text()="{}"]/..'.format(filename)
    )
    if existing:
        entry_element.remove(existing[0])


def _remap_attachment_refs(element, ref_map):
    """Rewrite every Binary/Value@Ref inside an element, including history."""
    for value_elem in element.xpath('.//Binary/Value[@Ref]'):
        old_ref = int(value_elem.attrib['Ref'])
        value_elem.attrib['Ref'] = str(ref_map[old_ref])


# ---------- per-entry merge ----------

def _merge_current(entry_uuid, base_entry, local_entry, remote_entry,
                   pool, lookups, conflicts):
    """Merge string fields, attachments and group placement of one entry.

    Returns the new (deep-copied) entry element, the UUID of its target group
    and whether any content conflict was recorded.
    """
    base_lookup, local_lookup, remote_lookup = lookups
    merged_element = deepcopy(local_entry._element)
    content_conflicted = False

    # ----- string fields (value plus protection flag) -----
    base_strings = _string_state(base_entry._element)
    local_strings = _string_state(local_entry._element)
    remote_strings = _string_state(remote_entry._element)

    for key in sorted(set(base_strings) | set(local_strings) | set(remote_strings)):
        b = base_strings.get(key)
        l = local_strings.get(key)
        r = remote_strings.get(key)

        if l == r:
            # unchanged on both sides, or both made the identical edit:
            # the local copy already carries the right value (once only)
            continue
        if l == b:
            # only the remote side changed (including a remote deletion)
            if r is None:
                _delete_string_field(merged_element, key)
            else:
                _replace_string_field(merged_element, key, r)
        elif r == b:
            # only the local side changed; the local copy already has it
            continue
        else:
            # both sides changed differently (deletions included)
            conflicts.append(
                MergeConflict(entry_uuid, 'string', key, b, l, r)
            )
            content_conflicted = True

    # ----- attachments, matched by filename, compared by bytes -----
    base_atts = _attachment_state(base_entry._element)
    local_atts = _attachment_state(local_entry._element)
    remote_atts = _attachment_state(remote_entry._element)

    # intern every local current-entry reference up front so unchanged local
    # attachments keep a stable mapping
    for ref in local_atts.values():
        pool.intern(
            _SOURCE_LOCAL, ref, local_lookup.get(ref),
            protected=local_lookup.protected(ref)
        )

    # filename -> final pool reference for every attachment that must remain
    # on the current merged entry.  Keying by filename (not by raw pool id)
    # makes the mapping immune to dislocated source IDs across databases.
    final_refs = {}
    for name, ref in local_atts.items():
        final_refs[name] = pool.ref_maps[_SOURCE_LOCAL][ref]

    for name in sorted(set(base_atts) | set(local_atts) | set(remote_atts)):
        b_ref = base_atts.get(name)
        l_ref = local_atts.get(name)
        r_ref = remote_atts.get(name)
        b_bytes = base_lookup.get(b_ref) if b_ref is not None else None
        l_bytes = local_lookup.get(l_ref) if l_ref is not None else None
        r_bytes = remote_lookup.get(r_ref) if r_ref is not None else None

        if l_bytes == r_bytes:
            # identical on both sides (or absent on both); the local
            # reference mapping is already recorded in final_refs, or the
            # attachment is absent everywhere
            if l_ref is not None:
                final_refs[name] = pool.ref_maps[_SOURCE_LOCAL][l_ref]
        elif l_bytes == b_bytes:
            # only the remote side changed (including a remote-only addition,
            # where the attachment exists on neither base nor local)
            if r_bytes is None:
                final_refs.pop(name, None)
                _delete_attachment(merged_element, name)
            else:
                final_refs[name] = pool.intern(
                    _SOURCE_REMOTE, r_ref, r_bytes,
                    protected=remote_lookup.protected(r_ref)
                )
                if l_ref is None:
                    # brand new attachment contributed by the remote side
                    merged_element.append(
                        E.Binary(
                            E.Key(name),
                            E.Value(Ref=str(final_refs[name]))
                        )
                    )
        elif r_bytes == b_bytes:
            # only the local side changed; its mapping already recorded
            final_refs[name] = pool.ref_maps[_SOURCE_LOCAL][l_ref]
        else:
            conflicts.append(
                MergeConflict(
                    entry_uuid, 'attachment', name,
                    b_bytes, l_bytes, r_bytes
                )
            )
            content_conflicted = True
            # keep the local bytes; mapping already recorded

    # ----- group membership, compared against the base by group UUID -----
    base_group = base_entry.group.uuid
    local_group = local_entry.group.uuid
    remote_group = remote_entry.group.uuid

    if local_group == remote_group:
        target_group_uuid = local_group
    elif local_group == base_group:
        # only the remote side moved the entry
        target_group_uuid = remote_group
    elif remote_group == base_group:
        # only the local side moved the entry; local placement already correct
        target_group_uuid = local_group
    else:
        # moved to different groups on both sides: conflict, stay local
        target_group_uuid = local_group
        conflicts.append(
            MergeConflict(
                entry_uuid, 'group', None,
                base_group, local_group, remote_group
            )
        )

    # rewrite every surviving current-entry attachment to its final pool
    # reference, looked up by attachment filename
    for binary in merged_element.xpath('./Binary'):
        name = binary.find('Key').text
        if name in final_refs:
            binary.find('Value').attrib['Ref'] = str(final_refs[name])

    return merged_element, target_group_uuid, content_conflicted


def _collect_history(source_id, entry, binary_lookup, pool, seen,
                     merged_versions):
    """Append deduplicated history versions from one side."""
    for version in entry.history:
        signature = _version_signature(version._element, binary_lookup)
        if signature in seen:
            continue
        seen.add(signature)
        element_copy = deepcopy(version._element)
        ref_map = {}
        for binary in element_copy.xpath('.//Binary'):
            old_ref = int(binary.find('Value').attrib['Ref'])
            ref_map[old_ref] = pool.intern(
                source_id, old_ref, binary_lookup.get(old_ref),
                protected=binary_lookup.protected(old_ref)
            )
        _remap_attachment_refs(element_copy, ref_map)
        merged_versions.append((signature[0], element_copy))


def _merge_history(base_entry, local_entry, remote_entry,
                   merged_element, pool, lookups, content_conflicted):
    """Build the union of both sides' history inside `merged_element`.

    Versions are deduplicated by content signature (mtime, string fields and
    attachment bytes), never by mtime alone.  When the current entry had a
    content conflict, the remote current entry is archived as an additional
    history version.
    """
    base_lookup, local_lookup, remote_lookup = lookups
    seen = set()
    merged_versions = []

    _collect_history(
        _SOURCE_BASE, base_entry, base_lookup,
        pool, seen, merged_versions
    )
    _collect_history(
        _SOURCE_LOCAL, local_entry, local_lookup,
        pool, seen, merged_versions
    )
    _collect_history(
        _SOURCE_REMOTE, remote_entry, remote_lookup,
        pool, seen, merged_versions
    )

    if content_conflicted:
        # preserve the remote current state as history so neither side's
        # bytes nor field values are lost in a conflict
        remote_current = deepcopy(remote_entry._element)
        nested_history = remote_current.find('History')
        if nested_history is not None:
            remote_current.remove(nested_history)
        signature = _version_signature(remote_current, remote_lookup)
        if signature not in seen:
            seen.add(signature)
            ref_map = {}
            for binary in remote_current.xpath('.//Binary'):
                old_ref = int(binary.find('Value').attrib['Ref'])
                ref_map[old_ref] = pool.intern(
                    _SOURCE_REMOTE, old_ref, remote_lookup.get(old_ref),
                    protected=remote_lookup.protected(old_ref)
                )
            _remap_attachment_refs(remote_current, ref_map)
            merged_versions.append((signature[0], remote_current))

    # stable chronological ordering; versions sharing an mtime keep a
    # deterministic order and are never deduplicated with one another
    merged_versions.sort(key=lambda item: (item[0] is None, item[0] or ''))

    old_history = merged_element.find('History')
    if old_history is not None:
        merged_element.remove(old_history)
    if merged_versions:
        history = Element('History')
        for _, version_element in merged_versions:
            history.append(version_element)
        merged_element.append(history)


# ---------- public entry point ----------

def merge_databases(base, local, remote):
    """Three-way merge three KeePass databases into one new database.

    Args:
        base (`PyKeePass`): common ancestor database
        local (`PyKeePass`): locally modified database
        remote (`PyKeePass`): remotely modified database

    Returns:
        (`PyKeePass`, `list` of `MergeConflict`): a new, independent database
        containing the merge result and the list of conflicts found.  The
        three input databases are left completely untouched.

    Raises:
        `MergeError`: if a database is not KDBX4, if the group trees or entry
            UUID sets differ, or if an entry contains duplicate attachment
            names.
    """
    base_entries, local_entries, remote_entries = _validate(
        base, local, remote
    )

    # build the new database on a clean deep copy of the local database so
    # that header, inner header and XML are fully independent objects
    new_kdbx = Container(
        header=_clean_deepcopy(local.kdbx.header),
        body=Container(
            transformed_key=local.kdbx.body.transformed_key,
            master_key=local.kdbx.body.master_key,
            payload=Container(
                inner_header=_clean_deepcopy(
                    local.kdbx.body.payload.inner_header
                ),
                xml=deepcopy(local.kdbx.body.payload.xml),
            ),
        ),
    )

    # a brand new binary pool; references are remapped entry by entry
    pool = _BinaryPool()
    new_kdbx.body.payload.inner_header.binary = pool.pool

    # one cached binary view per input database, shared across every entry
    # and history version so each source pool is materialised at most once
    lookups = (
        _BinaryLookup(base),
        _BinaryLookup(local),
        _BinaryLookup(remote),
    )

    # construct a PyKeePass without parsing a file
    from .pykeepass import PyKeePass
    merged = PyKeePass.__new__(PyKeePass)
    merged.kdbx = new_kdbx
    merged._password = local._password
    merged._keyfile = local._keyfile
    merged.filename = local.filename

    conflicts = []
    merged_tree = new_kdbx.body.payload.xml

    # index groups in the merged (== local) tree by UUID so merged entries are
    # placed according to group UUID, never by group name/path
    target_groups = {
        _group_uuid(element): element
        for element in _all_group_elements(merged_tree)
    }

    # remove every current entry from the copied tree first; they are re-added
    # as merged elements in their target groups
    for entry_element in _current_entry_elements(merged_tree):
        entry_element.getparent().remove(entry_element)

    for entry_uuid in sorted(base_entries, key=lambda value: value.bytes):
        base_entry = base_entries[entry_uuid]
        local_entry = local_entries[entry_uuid]
        remote_entry = remote_entries[entry_uuid]

        merged_element, target_group_uuid, content_conflicted = _merge_current(
            entry_uuid, base_entry, local_entry, remote_entry,
            pool, lookups, conflicts
        )
        _merge_history(
            base_entry, local_entry, remote_entry,
            merged_element, pool, lookups, content_conflicted
        )
        target_groups[target_group_uuid].append(merged_element)

    return merged, conflicts
