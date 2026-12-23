"""Attackers with some of the keys, and what a verifier with all of the public ones notices.

A MAC key proves who can write. Only a signature separates writers from forgers, so
nothing that a signature does not cover may count in a signed log.
"""

import itertools
import json
import logging
from dataclasses import replace

import pytest
from conftest import KEY
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from tamperlog import IntegrityError, KeyChangedError, TamperEvidentLog, merkle, verify_log
from tamperlog.files import head_path, segment_path
from tamperlog.keys import public_key_hex
from tamperlog.records import Closing, Entry, Head, genesis_hash, mac_key_id

KEY2 = b"2" * 32
SIGN, SIGN2 = (Ed25519PrivateKey.from_private_bytes(bytes([n]) * 32) for n in (1, 2))
PUBLIC, PUBLIC2 = SIGN.public_key(), SIGN2.public_key()


def forge(entries, key, log_id, *contents):
    """``entries`` with their tags made again, followed by new ones."""
    lines = [replace(e, mac=e.compute_mac(key)) for e in entries]
    for event_type, actor, metadata in contents:
        entry = Entry(
            seq=len(lines),
            id="00000000-0000-4000-8000-000000000000",
            time_ns=1,
            event_type=event_type,
            actor=actor,
            description="",
            metadata=metadata,
            prev_hash=lines[-1].entry_hash if lines else genesis_hash(log_id),
        )
        entry = replace(entry, entry_hash=entry.compute_hash())
        lines.append(replace(entry, mac=entry.compute_mac(key)))
    return lines


def write(path, entries):
    path.write_bytes(b"".join(e.to_line() for e in entries))


def parse(path):
    return [Entry.from_line(line) for line in path.read_bytes().splitlines(keepends=True)]


def rebuild_second(path, first, old_id, new_id, named_key):
    """Make segment 2 again with its own keys, so that it follows these entries."""
    leaves = [merkle.leaf_hash(bytes.fromhex(e.entry_hash)) for e in first]
    link = {
        "log_id": old_id,
        "size": len(first),
        "root": merkle.root(leaves).hex(),
        "last_hash": first[-1].entry_hash if first else genesis_hash(old_id),
        "mac_key": mac_key_id(named_key),
        "public_key": public_key_hex(PUBLIC),
    }
    opening = {"segment": 2, "previous": link}
    entries = forge([], KEY2, new_id, ("tamperlog.open", "tamperlog", opening), ("E", "new", {}))
    second = segment_path(path, 2)
    write(second, entries)
    leaves = [merkle.leaf_hash(bytes.fromhex(e.entry_hash)) for e in entries]
    new = Head(new_id, len(entries), merkle.root(leaves).hex(), entries[-1].entry_hash, 1)
    signature = SIGN2.sign(new.signed_bytes()).hex()
    head_path(second).write_bytes(
        replace(new, mac=new.compute_mac(KEY2), signature=signature).to_bytes()
    )


@pytest.fixture
def signed(path):
    return TamperEvidentLog.create(path, KEY, SIGN)


@pytest.mark.parametrize("kept", [0, 2, 4])
@pytest.mark.parametrize("forged", [1, 3])
def test_the_mac_key_cannot_add_to_a_signed_log(signed, path, kept, forged):
    """The thief has the MAC key and any old signed head, for example from a receipt."""
    heads = [signed.head]
    for n in range(4):
        signed.append("E", f"genuine-{n}")
        heads.append(signed.head)
    new = [("E", f"forged-{n}", {}) for n in range(forged)]
    write(path, forge(parse(path)[:kept], KEY, signed.head.log_id, *new))
    head_path(path).write_bytes(heads[kept].to_bytes())
    # Knowing more keys must never make a verifier accept more.
    assert not verify_log(path, public_key=PUBLIC).valid
    assert not verify_log(path, public_key=PUBLIC, key=KEY).valid


def test_a_writer_does_not_sign_what_somebody_else_added(signed, path, caplog):
    signed.append("E", "genuine")
    lines = forge(parse(path), KEY, signed.head.log_id, ("E", "forged", {}))
    for writer in (lambda: signed, lambda: TamperEvidentLog.open(path, KEY, SIGN)):
        write(path, lines)
        caplog.clear()
        with caplog.at_level(logging.WARNING, "tamperlog"):
            writer().refresh()
        assert "not covered" in caplog.text
        assert [e.actor for e in parse(path)] == ["genuine"]
        assert verify_log(path, key=KEY, public_key=PUBLIC).valid


def test_a_writer_stops_if_more_was_added_than_a_crash_can_leave(signed, path):
    signed.append("E", "genuine")
    new = [("E", f"forged-{n}", {}) for n in range(2)]
    write(path, forge(parse(path), KEY, signed.head.log_id, *new))
    before = path.read_bytes()
    for use in (signed.refresh, lambda: TamperEvidentLog.open(path, KEY, SIGN)):
        with pytest.raises(IntegrityError):
            use()
    assert path.read_bytes() == before  # evidence


@pytest.mark.parametrize("kept", [0, 2])
@pytest.mark.parametrize("extra", [0, 3])
def test_the_newest_keys_cannot_shorten_a_segment_with_an_old_signed_head(path, kept, extra):
    """The tag of a head is not signed, so a thief can make it again with the new MAC key."""
    log = TamperEvidentLog.create(path, KEY, SIGN)
    old = [log.head]
    for n in range(4):
        log.append("E", f"old-{n}")
        old.append(log.head)
    log.rotate(KEY2, SIGN2)
    log.append("E", "new")

    # From here on, only KEY2 and SIGN2 are used.
    new_id = log.head.log_id
    closing = Closing(new_id, mac_key_id(KEY2), public_key_hex(PUBLIC2))
    first = forge(
        parse(path)[:kept],
        KEY2,
        old[0].log_id,
        *[("E", f"forged-{n}", {}) for n in range(extra)],
        ("tamperlog.close", "tamperlog", closing.metadata()),
    )
    write(path, first)
    head = old[kept]
    head_path(path).write_bytes(replace(head, mac=head.compute_mac(KEY2)).to_bytes())

    rebuild_second(path, first, head.log_id, new_id, KEY2)

    public = {"public_key": PUBLIC2, "old_public_keys": [PUBLIC]}
    assert not verify_log(path, **public).valid
    assert not verify_log(path, key=KEY2, **public).valid


def test_every_key_only_makes_a_verifier_stricter(signed, path):
    """Whatever is refused with some keys is refused with more of them."""
    signed.append("E", "a")
    old = signed.head
    signed.append("E", "b")
    head_path(path).write_bytes(old.to_bytes())
    keys = {"key": KEY, "public_key": PUBLIC}
    for few, many in itertools.combinations([["public_key"], ["key", "public_key"]], 2):
        if not verify_log(path, **{k: keys[k] for k in few}).valid:
            assert not verify_log(path, **{k: keys[k] for k in many}).valid


def test_a_signed_log_after_a_failed_head(signed, path, monkeypatch):
    """The caller saw an error, so the entry is not in the log. Everybody can go on."""
    other = TamperEvidentLog.open(path, KEY, SIGN)
    signed.append("E", "a")

    def full(*_args):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr("tamperlog.log.replace_file", full)
    with pytest.raises(OSError):
        signed.append("E", "lost")
    monkeypatch.undo()
    other.append("E", "b")
    signed.append("E", "c")
    assert signed.find(json.loads(path.read_bytes().splitlines()[1])["id"]).actor == "b"
    assert [e.actor for e in signed.entries()] == ["a", "b", "c"]
    assert [e.actor for e in other.entries()][:2] == ["a", "b"]
    assert signed.verify().valid
    assert verify_log(path, key=KEY, public_key=PUBLIC).notes == []


# ---- Any combination of what a thief can do ----


STEPS = st.lists(
    st.tuples(st.sampled_from(["head", "seal", "cut", "forge", "tag", "junk"]), st.integers(0, 9)),
    min_size=1,
    max_size=5,
)


def attack(file, steps, key, history, log_id):
    """Change one segment with a MAC key and with every state that it ever had."""
    entries, head, tail = parse(file), Head.from_bytes(head_path(file).read_bytes()), b""
    for kind, n in steps:
        if kind == "head":  # put back any earlier head
            head = history[n % len(history)]
        elif kind == "seal":  # a head for what is there, without a valid signature
            leaves = [merkle.leaf_hash(bytes.fromhex(e.entry_hash)) for e in entries]
            last = entries[-1].entry_hash if entries else genesis_hash(log_id)
            head = replace(head, size=len(entries), root=merkle.root(leaves).hex(), last_hash=last)
        elif kind == "cut":
            entries = entries[:n]
        elif kind == "forge":
            entries = forge(entries, key, log_id, *[("E", "forged", {})] * (n % 3 + 1))
        elif kind == "tag":
            entries = forge(entries, key, log_id)
            head = replace(head, mac=head.compute_mac(key))
        else:
            tail = b'{"actor":"' + b"x" * n + b"\n" * (n % 2)
    file.write_bytes(b"".join(e.to_line() for e in entries) + tail)
    head_path(file).write_bytes(head.to_bytes())
    return entries


def hashes(file):
    return [json.loads(x)["entry_hash"] for x in file.read_bytes().splitlines() if x[-1:] == b"}"]


SETTINGS = {"deadline": None, "suppress_health_check": [HealthCheck.function_scoped_fixture]}


@settings(max_examples=300, **SETTINGS)
@given(steps=STEPS)
def test_the_mac_key_only_leads_back_to_earlier_states(tmp_path_factory, steps):
    path = tmp_path_factory.mktemp("thief") / "audit.log"
    log = TamperEvidentLog.create(path, KEY, SIGN)
    history = [log.head]
    for n in range(4):
        log.append("E", f"genuine-{n}")
        history.append(log.head)
    genuine = hashes(path)
    attack(path, steps, KEY, history, log.head.log_id)
    public, both = {"public_key": PUBLIC}, {"public_key": PUBLIC, "key": KEY}
    for keys in (public, both):
        if verify_log(path, **keys).valid:
            found = hashes(path)
            assert found == genuine[: len(found)], steps
    # A program that starts now must not make anything else valid either.
    try:
        TamperEvidentLog.open(path, KEY, SIGN).append("E", "goes on")
    except (IntegrityError, KeyChangedError):
        return
    if verify_log(path, **both).valid:
        found = hashes(path)[:-1]
        assert found == genuine[: len(found)], steps


@settings(max_examples=300, **SETTINGS)
@given(steps=STEPS, data=st.data())
def test_the_newest_keys_never_change_an_older_segment(tmp_path_factory, steps, data):
    """The thief also makes everything after it again, so only the old keys can tell."""
    path = tmp_path_factory.mktemp("thief") / "audit.log"
    log = TamperEvidentLog.create(path, KEY, SIGN)
    history = [log.head]
    for n in range(3):
        log.append("E", f"genuine-{n}")
        history.append(log.head)
    log.rotate(KEY2, SIGN2)
    history.append(log.head_of(1))
    genuine, old_id, new_id = hashes(path), history[0].log_id, log.head.log_id
    entries = attack(path, steps, KEY2, history, old_id)
    if data.draw(st.booleans()):
        closing = Closing(new_id, mac_key_id(KEY2), public_key_hex(PUBLIC2)).metadata()
        entries = forge(entries, KEY2, old_id, ("tamperlog.close", "tamperlog", closing))
        write(path, entries)
    if data.draw(st.booleans()):
        rebuild_second(path, entries, old_id, new_id, data.draw(st.sampled_from([KEY, KEY2])))
    public = {"public_key": PUBLIC2, "old_public_keys": [PUBLIC]}
    for keys in (
        public,
        {**public, "key": KEY2},
        {**public, "key": KEY2, "old_keys": [KEY]},
        {"key": KEY2, "old_keys": [KEY]},
    ):
        if verify_log(path, **keys).valid:
            assert hashes(path) == genuine, (steps, list(keys))
