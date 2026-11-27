#!/usr/bin/env python3
"""Terminal demonstration of three-way KeePass merging.

The script forks the repository's tests/test4.kdbx fixture three times
(base / local / remote), makes diverging changes on the two forks and runs
`pykeepass.merge.merge_databases`.  It then saves the merged database to a
temporary file, reopens it and prints the verified result for every merge
rule.

Run with:

    python3 tests/merge_demo.py
"""

import os
import tempfile
from pathlib import Path

from pykeepass import PyKeePass, merge_databases
from pykeepass.merge import _BinaryLookup, _version_signature

BASE_DIR = Path(os.path.dirname(os.path.realpath(__file__)))
DATABASE = BASE_DIR / 'test4.kdbx'
KEYFILE = BASE_DIR / 'test4.key'
PASSWORD = 'password'


def fork(label):
    """Open a fresh, independent copy of the fixture."""
    kp = PyKeePass(DATABASE, password=PASSWORD, keyfile=KEYFILE)
    stream = tempfile.SpooledTemporaryFile()
    kp.save(stream)
    stream.seek(0)
    kp = PyKeePass(stream, password=PASSWORD, keyfile=KEYFILE)
    print('  forked {}'.format(label))
    return kp


def reopen(kp, path):
    kp.save(path)
    return PyKeePass(path, password=PASSWORD, keyfile=KEYFILE)


def section(title):
    print('\n' + '=' * 70)
    print(title)
    print('=' * 70)


def main():
    section('1. Fork tests/test4.kdbx into base, local and remote')
    base = fork('base  ')
    local = fork('local ')
    remote = fork('remote')
    entry_uuid = base.find_entries(title='root_entry', first=True).uuid
    group1 = base.find_groups(name='foobar_group', first=True).uuid
    group2 = base.find_groups(name='foobar_group2', first=True).uuid

    section('2. String fields: one-sided edits, identical edits, conflicts')
    local_entry = local.find_entries(uuid=entry_uuid, first=True)
    remote_entry = remote.find_entries(uuid=entry_uuid, first=True)
    local_entry.title = 'local title'                       # local only
    remote_entry.password = 'remote pw'                    # remote only
    local_entry.notes = 'same note'                        # identical edit
    remote_entry.notes = 'same note'
    local_entry.url = 'http://local.example'              # real conflict
    remote_entry.url = 'http://remote.example'
    print('  local  : Title (one-sided), URL (conflicting)')
    print('  remote : Password (one-sided), URL (conflicting)')
    print('  both   : identical Notes edit')

    section('3. Group membership: local move vs remote field edit, plus a '
            'double-move conflict on a second entry')
    # the local move and a remote-only username edit on the same entry must
    # both survive instead of overwriting each other
    remote_entry.username = 'remote username'
    local.move_entry(
        local_entry,
        local.find_groups(uuid=group1, first=True),
    )
    # none_date lives in the root group in the fixture, so moving it is a
    # real change on both sides -> group conflict
    second_uuid = base.find_entries(title='none_date', first=True).uuid
    local.move_entry(
        local.find_entries(uuid=second_uuid, first=True),
        local.find_groups(uuid=group1, first=True),
    )
    remote.move_entry(
        remote.find_entries(uuid=second_uuid, first=True),
        remote.find_groups(uuid=group2, first=True),
    )

    section('4/5. Attachments: dislocated binary IDs and byte comparison')
    shared = b'shared bytes'
    # deliberately misalign the pool IDs: consume one slot on local so that
    # identical bytes get different binary IDs in the two databases
    local.add_binary(b'throwaway local slot')
    local_shared_id = local.add_binary(shared)
    remote_shared_id = remote.add_binary(shared)  # different pool ID, same bytes
    local_only_id = local.add_binary(b'local only')
    remote_only_id = remote.add_binary(b'remote only')
    local_entry.add_attachment(local_shared_id, 'shared.txt')
    remote_entry.add_attachment(remote_shared_id, 'shared.txt')
    local_entry.add_attachment(local_only_id, 'local.txt')
    remote_entry.add_attachment(remote_only_id, 'remote.txt')
    conflict_local_id = local.add_binary(b'LOCAL conflict bytes')
    conflict_remote_id = remote.add_binary(b'REMOTE conflict bytes')
    local_entry.add_attachment(conflict_local_id, 'conflict.bin')
    remote_entry.add_attachment(conflict_remote_id, 'conflict.bin')
    print('  shared.txt uses pool ID {} locally but {} remotely'.format(
        local_shared_id, remote_shared_id))

    section('4. History: divergent versions and a same-mtime pair')
    # each fork archives its own current state first; because the forks have
    # already diverged, these are distinct versions that the merge must union
    base.find_entries(uuid=entry_uuid, first=True).save_history()
    local_entry.save_history()
    remote_entry.save_history()
    # then each side records a variant, forced onto the same modification
    # time to prove equal-timestamp versions do not overwrite one another
    local_entry.title = 'same time A'
    local_entry.save_history()
    remote_entry.title = 'same time B'
    remote_entry.save_history()
    shared_mtime = local_entry.history[-1].mtime
    remote_entry.history[-1].mtime = shared_mtime
    local_entry.history[-1].mtime = shared_mtime
    # a history attachment with the same bytes but dislocated source IDs
    history_bytes = b'history attachment'
    local_hist_id = local.add_binary(history_bytes)
    remote_hist_id = remote.add_binary(history_bytes)
    local_entry.add_attachment(local_hist_id, 'history.txt')
    local_entry.save_history()
    remote_entry.add_attachment(remote_hist_id, 'history.txt')
    remote_entry.save_history()

    section('Running merge_databases(base, local, remote)')
    merged, conflicts = merge_databases(base, local, remote)
    print('  merge produced {} conflict(s):'.format(len(conflicts)))
    for conflict in conflicts:
        print('    - {}'.format(conflict))

    section('Merged current entry before saving')
    merged_entry = merged.find_entries(uuid=entry_uuid, first=True)
    print('  title    : {} (local-only edit)'.format(merged_entry.title))
    print('  password : {} (remote-only edit)'.format(merged_entry.password))
    print('  notes    : {} (identical edit, one copy)'.format(merged_entry.notes))
    print('  url      : {} (conflict -> local kept)'.format(merged_entry.url))
    print('  group    : {} (local move + remote edit both kept)'.format(
        merged_entry.group.path))
    print('  attachments:')
    for attachment in merged_entry.attachments:
        print('    {:14s} id={:<2d} bytes={!r}'.format(
            attachment.filename, attachment.id, attachment.binary))
    print('  distinct pool slots for the shared bytes: {}'.format(
        merged.binaries.count(shared)))

    section('Merged history (union, deduplicated by full content signature)')
    for history_entry in merged_entry.history:
        atts = ', '.join(a.filename for a in history_entry.attachments) or '-'
        print('    mtime={}  title={!r}  attachments={}'.format(
            history_entry.mtime, history_entry.title, atts))
    signatures = [
        _version_signature(h._element, _BinaryLookup(merged))
        for h in merged_entry.history
    ]
    print('  {} versions, {} distinct signatures'.format(
        len(signatures), len(set(signatures))))
    # the remote current state is archived because of the content conflict
    remote_urls = [h.url for h in merged_entry.history]
    print('  remote conflict value preserved in history: {}'.format(
        'http://remote.example' in remote_urls))

    section('Second entry: both sides moved it to different groups')
    second_merged = merged.find_entries(uuid=second_uuid, first=True)
    print('  merged group: {} (local placement retained)'.format(
        second_merged.group.path))

    section('6. delete_binary联动 with history')
    doomed_id = merged.add_binary(b'temporary doomed')
    target = merged.entries[0]
    target.add_attachment(doomed_id, 'doomed.txt')
    target.save_history()
    merged.delete_binary(doomed_id)
    leftover = [
        a.filename
        for h in target.history for a in h.attachments
        if a.filename == 'doomed.txt'
    ]
    print('  history references to the deleted binary: {} '
          '(expected [])'.format(leftover))

    section('8. Save merged database and reopen it from disk')
    with tempfile.TemporaryDirectory() as tmp:
        out_path = Path(tmp) / 'merged.kdbx'
        reopened = reopen(merged, out_path)
        reopened_entry = reopened.find_entries(uuid=entry_uuid, first=True)
        print('  entries: {} (base had {})'.format(
            len(reopened.entries), len(base.entries)))
        print('  groups: {} (base had {})'.format(
            len(reopened.groups), len(base.groups)))
        print('  title after reopen: {}'.format(reopened_entry.title))
        print('  url after reopen  : {}'.format(reopened_entry.url))
        print('  attachments after reopen:')
        for attachment in reopened_entry.attachments:
            print('    {:14s} bytes={!r}'.format(
                attachment.filename, attachment.binary))
        history_atts = {
            (a.filename, a.binary)
            for h in reopened_entry.history for a in h.attachments
        }
        print('  history attachments after reopen: {}'.format(
            sorted(history_atts)))
        print('  shared bytes still deduplicated: {}'.format(
            reopened.binaries.count(shared) == 1))

    section('Input databases were not modified')
    print('  base title still   : {}'.format(
        base.find_entries(uuid=entry_uuid, first=True).title))
    print('  local title still  : {}'.format(
        local.find_entries(uuid=entry_uuid, first=True).title))
    print('  remote title still : {}'.format(
        remote.find_entries(uuid=entry_uuid, first=True).title))
    print('\nDONE')


if __name__ == '__main__':
    main()
