#!/usr/bin/env python3
"""Terminal demonstration of bounded PyKeePass field references.

Run from the repository root:

    python3 demo_bounded_references.py

The script opens the repository's KDBX4 test fixture read-only, builds all
adversarial examples in memory, and uses a temporary database only for the
save/reopen check.
"""

import os
import sys
import tempfile
import uuid

from pykeepass import PyKeePass, create_database
from pykeepass.exceptions import (
    AmbiguousReferenceError,
    ReferenceByteLimitError,
    ReferenceCycleError,
    ReferenceFieldLimitError,
    ReferenceNotFoundError,
)

ROOT = os.path.dirname(os.path.abspath(__file__))
DATABASE = os.path.join(ROOT, "tests", "test4.kdbx")
KEYFILE = os.path.join(ROOT, "tests", "test4.key")

passed = 0


def section(title):
    print("\n" + "=" * 78)
    print(title)
    print("=" * 78)


def check(condition, message):
    global passed
    if not condition:
        raise AssertionError(message)
    passed += 1
    print("  ok -", message)


def expect(exc_type, operation, fragment=None):
    try:
        operation()
    except exc_type as exc:
        if fragment is not None:
            check(fragment in str(exc), "{} reports {!r}".format(exc_type.__name__, fragment))
        print("  safe error -> {}: {}".format(type(exc).__name__, exc))
        return exc
    raise AssertionError("expected {}".format(exc_type.__name__))


def add_entry(kp, suffix, **kwargs):
    tag = uuid.uuid4().hex[:12]
    kwargs.setdefault("username", "user-" + tag)
    kwargs.setdefault("password", "pass-" + tag)
    title = kwargs.pop("title", "demo-{}-{}".format(suffix, tag))
    return kp.add_entry(kp.root_group, title, **kwargs), tag


def main():
    kp = PyKeePass(DATABASE, password="password", keyfile=KEYFILE)

    section("1. Existing fixture: consistent direct and search expansion")
    original = kp.find_entries(title="foobar_entry", first=True)
    clone = kp.find_entries(title="foobar_entry - Clone of clone", first=True)
    raw = clone.username
    result = clone.deref("username", max_fields=100, max_bytes=100_000)
    check(result.value == original.username, "Entry.deref expands fixture reference")
    check(result.protected is False, "fixture username result is not protected")
    check(clone.username == raw, "raw source field is unchanged")
    check(
        kp.deref(clone.username, max_fields=100, max_bytes=100_000).value
        == original.username,
        "PyKeePass.deref gives the same value",
    )
    protected = clone.deref("password", max_fields=100, max_bytes=100_000)
    check(protected.value == original.password and protected.protected,
          "referenced protected password marks the result protected")
    check(
        kp.find_entries(
            username=original.username, deref=True, first=True,
            max_fields=500, max_bytes=1_000_000
        ) is not None,
        "find_entries exact username matches an expanded reference",
    )

    section("2. T/U/P/A/N/I targets, lowercase UUID, missing and ambiguous")
    target, tag = add_entry(kp, "uuid-target", notes="note value")
    source, _ = add_entry(
        kp, "uuid-source",
        notes="ID={REF:I@I:" + target.uuid.hex.upper() + "}",
    )
    expanded_uuid = source.deref("notes", max_fields=10, max_bytes=1000).value
    check(expanded_uuid == "ID=" + target.uuid.hex, "I expands to 32 lowercase hex digits")

    missing, _ = add_entry(
        kp, "missing",
        notes="DEMO_SECRET_LITERAL {REF:T@I:" + "0" * 32 + "}",
    )
    err = expect(
        ReferenceNotFoundError,
        lambda: missing.deref("notes", max_fields=10, max_bytes=1000),
        fragment=str(missing.uuid),
    )
    check(err.field == "notes", "missing-reference error names the field")
    check("DEMO_SECRET_LITERAL" not in str(err), "error contains no field value")

    duplicate_title = "demo-duplicate-" + uuid.uuid4().hex
    kp.add_entry(kp.root_group, duplicate_title, "dup", "pw", force_creation=True)
    kp.add_entry(kp.root_group, duplicate_title, "dup", "pw", force_creation=True)
    ambiguous, _ = add_entry(
        kp, "ambiguous", notes="{REF:T@T:" + duplicate_title + "}"
    )
    err = expect(
        AmbiguousReferenceError,
        lambda: ambiguous.deref("notes", max_fields=20, max_bytes=1000),
    )
    check(len(err.matching_uuids) >= 2, "ambiguity reports all matching entries")

    section("3. Cycles fail; diamonds share; 1000-layer chain is iterative")
    a, _ = add_entry(kp, "cycle-a", notes="a")
    b, _ = add_entry(kp, "cycle-b", notes="b")
    a.notes = "CYCLE_DEMO_SECRET " + b.ref("notes")
    b.notes = a.ref("notes")
    cycle_err = expect(
        ReferenceCycleError,
        lambda: a.deref("notes", max_fields=10, max_bytes=1000),
        fragment=str(a.uuid),
    )
    check(cycle_err.field == "notes", "cycle error names the repeated field")
    check("CYCLE_DEMO_SECRET" not in str(cycle_err), "cycle error has no secret value")

    d, _ = add_entry(kp, "d", notes="D")
    left, _ = add_entry(kp, "left", notes="B" + d.ref("notes"))
    right, _ = add_entry(kp, "right", notes="C" + d.ref("notes"))
    diamond, _ = add_entry(
        kp, "diamond", notes="A" + left.ref("notes") + right.ref("notes")
    )
    ctx = kp.reference_context(max_fields=10, max_bytes=1000)
    check(ctx.resolve_entry_field(diamond, "notes").value == "ABDCD",
          "diamond dependency expands successfully")
    check(ctx.field_count == 4, "shared diamond target is read as one distinct field")

    chain_size = 1000
    group = kp.add_group(kp.root_group, "demo-chain-" + uuid.uuid4().hex[:12])
    chain = [
        kp.add_entry(group, "chain-{}".format(i), "u", "p", notes="x")
        for i in range(chain_size)
    ]
    for i in range(chain_size - 1):
        chain[i].notes = "c{}:".format(i) + chain[i + 1].ref("notes")
    chain[-1].notes = "end"
    old_limit = sys.getrecursionlimit()
    sys.setrecursionlimit(250)
    try:
        chain_result = chain[0].deref(
            "notes", max_fields=chain_size, max_bytes=100_000
        )
    finally:
        sys.setrecursionlimit(old_limit)
    check(chain_result.value.endswith("c998:end"), "1000-layer acyclic chain resolves")
    check(len(chain_result.value) < 100_000, "chain stays within byte budget")

    section("4. Field and byte budgets, including repeated replacement")
    budget_target, _ = add_entry(kp, "budget-target", notes="ab")
    budget_root, _ = add_entry(
        kp, "budget-root", notes=budget_target.ref("notes") * 3
    )
    check(
        budget_root.deref("notes", max_fields=10, max_bytes=6).value == "ababab",
        "six repeated bytes fit max_bytes=6",
    )
    expect(
        ReferenceByteLimitError,
        lambda: budget_root.deref("notes", max_fields=10, max_bytes=5),
        fragment="max_bytes=5",
    )
    expect(
        ReferenceFieldLimitError,
        lambda: budget_root.deref("notes", max_fields=1, max_bytes=1000),
        fragment="max_fields=1",
    )

    leaf, _ = add_entry(kp, "bomb-0", notes="A")
    previous = leaf
    for i in range(1, 21):
        previous, _ = add_entry(kp, "bomb-{}".format(i),
                                notes=previous.ref("notes") * 2)
    expect(
        ReferenceByteLimitError,
        lambda: previous.deref("notes", max_fields=100, max_bytes=1024),
    )
    print("  ok - exponential expansion rejected from computed length before rendering")

    section("5. find_entries: expanded exact match, first, one shared budget")
    search_group = kp.add_group(kp.root_group, "demo-search-" + uuid.uuid4().hex[:12])
    find_target, find_tag = add_entry(kp, "find-target")
    ref_entry = kp.add_entry(
        search_group,
        find_target.ref("title"),
        "prefix-" + find_target.ref("username") + "-suffix",
        "pw",
    )
    kp.add_entry(search_group, "raw nonmatching title", "plain", "pw")
    found = kp.find_entries(
        group=search_group, title=find_target.title, deref=True, first=True,
        max_fields=50, max_bytes=100_000,
    )
    check(found == ref_entry, "first expanded title match is returned after filtering")
    check(
        kp.find_entries(
            group=search_group,
            username="prefix-" + find_target.username + "-suffix",
            deref=True, first=True, max_fields=50, max_bytes=100_000,
        ) == ref_entry,
        "expanded username exact filter matches",
    )

    budget_group = kp.add_group(kp.root_group, "demo-query-budget-" + uuid.uuid4().hex[:12])
    one = kp.add_entry(budget_group, "aa", "u1", "p")
    two = kp.add_entry(budget_group, "bbb", "u2", "p")
    check(
        kp.find_entries(group=budget_group, title="bbb", deref=True, first=True,
                        max_fields=10, max_bytes=5) == two,
        "query budget counts 2 + 3 UTF-8 bytes across candidates",
    )
    expect(
        ReferenceByteLimitError,
        lambda: kp.find_entries(
            group=budget_group, title="bbb", deref=True, first=True,
            max_fields=10, max_bytes=4,
        ),
    )
    check(
        kp.find_entries(group=budget_group, title="aa", deref=True, first=True,
                        max_fields=10, max_bytes=2) == one,
        "first matching candidate stops later evaluation",
    )

    section("6. Protection propagation and non-propagating locator fields")
    secret, _ = add_entry(kp, "secret", password="DEMO_PROTECTED_VALUE")
    middle, _ = add_entry(kp, "middle", notes="m-" + secret.ref("password"))
    top, _ = add_entry(kp, "top", notes="t-" + middle.ref("notes"))
    protection = top.deref("notes", max_fields=10, max_bytes=1000)
    check(protection.protected and "DEMO_PROTECTED_VALUE" in protection.value,
          "protection propagates through indirect references and concatenation")

    locator_target, _ = add_entry(
        kp, "locator-target", title="public title", password="DEMO_LOCATOR_SECRET"
    )
    locator_source, _ = add_entry(
        kp, "locator-source", notes="{REF:T@P:DEMO_LOCATOR_SECRET}"
    )
    locator_result = locator_source.deref("notes", max_fields=20, max_bytes=1000)
    check(locator_result.value == locator_target.title,
          "protected selector still locates the raw target")
    check(locator_result.protected is False,
          "selector/locator protection does not propagate to wanted field")

    section("7. Expanded values are not written back; save and reopen")
    descriptor, temp_path = tempfile.mkstemp(suffix=".kdbx", prefix="bounded-refs-")
    os.close(descriptor)
    try:
        temp_kp = create_database(temp_path, password="demo-password")
        persisted_target = temp_kp.add_entry(
            temp_kp.root_group, "persisted-target", "persisted-user", "PERSISTED_PW"
        )
        persisted_ref = temp_kp.add_entry(
            temp_kp.root_group,
            "persisted-reference",
            "ref-user",
            persisted_target.ref("password"),
        )
        before = persisted_ref.password
        check(
            persisted_ref.deref("password", max_fields=10, max_bytes=100).protected,
            "temporary fixture root password field is protected",
        )
        check(persisted_ref.password == before, "resolution does not mutate in-memory XML")
        temp_kp.save()

        reopened = PyKeePass(temp_path, password="demo-password")
        reloaded = reopened.find_entries(title="persisted-reference", first=True)
        check("{REF:P@I:" in reloaded.password, "reference syntax survives save/reopen")
        check(reloaded._is_property_protected("Password"),
              "Protected=True flag survives save/reopen")
        check(
            reloaded.deref("password", max_fields=10, max_bytes=100)
            == ("PERSISTED_PW", True),
            "reopened database resolves the same protected value",
        )
    finally:
        if os.path.exists(temp_path):
            os.remove(temp_path)

    print("\nAll {} terminal-demo checks passed.".format(passed))


if __name__ == "__main__":
    main()
