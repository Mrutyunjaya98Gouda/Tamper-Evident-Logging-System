"""Rotation: several files, several keys, and what a thief of one key can do."""

import json
import multiprocessing
import os
import shutil
import subprocess
from dataclasses import replace
from pathlib import Path

import pytest
from conftest import KEY
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from tamperlog import IntegrityError, KeyChangedError, TamperEvidentLog, merkle, verify_log
from tamperlog.files import head_path, segment_numbers, segment_path
from tamperlog.records import Closing, Entry, Head, genesis_hash, mac_key_id, read_heads

KEY2, KEY3 = b"2" * 32, b"3" * 32
SIGN, SIGN2, SIGN3 = (Ed25519PrivateKey.from_private_bytes(bytes([n]) * 32) for n in (1, 2, 3))


def fill(log, name, n=3):
    for i in range(n):
        log.append("E", f"{name}-{i}")


@pytest.fixture
def chain(path):
    """Three segments. Each one has its own MAC key and signing key."""
    log = TamperEvidentLog.create(path, KEY, SIGN)
    fill(log, "one")
    log.rotate(KEY2, SIGN2)
    fill(log, "two")
    log.rotate(KEY3, SIGN3)
    fill(log, "three")
    return log


ALL = {
    "key": KEY3,
    "old_keys": [KEY, KEY2],
    "public_key": SIGN3.public_key(),
    "old_public_keys": [SIGN.public_key(), SIGN2.public_key()],
}
OLD_PUBLIC = {k: ALL[k] for k in ("public_key", "old_public_keys")}
OLD_MAC = {k: ALL[k] for k in ("key", "old_keys")}


def files(path):
    return sorted(p for p in path.parent.iterdir() if not p.name.endswith(".lock"))


def everything(path):
    return {p: p.read_bytes() for p in files(path)}


def restore(path, content):
    for p in files(path):
        p.unlink()
    for p, data in content.items():
        p.write_bytes(data)


# ---- Ordinary use ----


def test_all_segments_are_one_log(chain, path):
    assert [p.name for p in files(path)] == [
        "audit.log", "audit.log.000002", "audit.log.000002.head",
        "audit.log.000003", "audit.log.000003.head", "audit.log.head",
    ]  # fmt: skip
    for keys in (
        ALL,
        OLD_PUBLIC,
        OLD_MAC,
        {"key": KEY3},
        {"public_key": SIGN3.public_key()},
        {},
    ):
        result = verify_log(path, **keys)
        assert result.valid, result.errors
        assert (result.segments, result.size) == (3, 4 + 5 + 4)
    names = [e.actor for e in chain.entries(event_type="E")]
    assert names == [f"{s}-{i}" for s in ("one", "two", "three") for i in range(3)]
    assert [e.actor for e in chain.entries(event_type="E", segment=2, limit=1)] == ["two-0"]
    assert [e.actor for e in chain.entries(event_type="E", offset=2, limit=2)] == ["one-2", "two-0"]
    old = chain.entry(0, segment=1)
    assert chain.locate(old.id) == (1, old) and chain.find("none") is None
    assert chain.segment == 3 and len(chain) == 4
    for number in (0, 4):
        with pytest.raises(IndexError):
            chain.entry(0, segment=number)


def test_a_log_continues_after_it_was_opened_again(chain, path):
    again = TamperEvidentLog.open(path, KEY3, SIGN3)
    again.append("E", "later")
    assert [e.actor for e in again.entries(event_type="E")][-2:] == ["three-2", "later"]
    assert again.verify(old_keys=[KEY, KEY2]).valid


@pytest.mark.parametrize("keys", [(KEY2, SIGN2), (KEY3, SIGN2), (KEY2, SIGN3), (KEY3, None)])
def test_the_keys_of_an_older_segment_cannot_write(chain, path, keys):
    before = everything(path)
    with pytest.raises((IntegrityError, KeyChangedError)):
        TamperEvidentLog.open(path, *keys)
    assert everything(path) == before


def test_a_running_writer_follows_a_rotation_unless_the_keys_changed(path):
    first, second = TamperEvidentLog.create(path, KEY), TamperEvidentLog.open(path, KEY)
    first.rotate()
    second.append("E", "after")
    assert second.segment == 2
    first.rotate(KEY2)
    with pytest.raises(KeyChangedError):
        second.append("E", "with the old key")
    assert verify_log(path, key=KEY2, old_keys=[KEY]).valid


def test_signing_can_start_with_a_rotation(path):
    log = TamperEvidentLog.create(path, KEY)
    fill(log, "unsigned")
    with pytest.raises(KeyChangedError, match="rotation"):
        TamperEvidentLog.open(path, KEY, SIGN)
    log.rotate(signing_key=SIGN)
    result = verify_log(path, key=KEY, public_key=SIGN.public_key())
    assert result.valid and "was not signed" in " ".join(result.notes)


def test_segments_by_size(path):
    log = TamperEvidentLog.create(path, KEY, segment_bytes=3_000)
    for i in range(40):
        entry, segment, head = log.append_with_receipt("E", str(i))
        assert entry.seq == head.size - 1 and segment == log.segment
    assert log.segment > 3
    assert all(p.stat().st_size < 4_000 for p in files(path))
    assert [int(e.actor) for e in log.entries(event_type="E")] == list(range(40))
    # An entry larger than a segment gets one of its own, without empty segments.
    before = log.segment
    log.append("E", "x" * 5_000)
    log.append("E", "x" * 5_000)
    assert log.segment == before + 2
    assert log.verify().valid
    with pytest.raises(ValueError):
        TamperEvidentLog.open(path, KEY, segment_bytes=0)


def test_reserved_event_types_are_refused(log, path):
    for kind in ("tamperlog.close", "tamperlog.open", "tamperlog.other"):
        with pytest.raises(ValueError, match="reserved"):
            log.append(kind, "a")
    assert len(log) == 5


def test_proofs_about_a_finished_segment(chain):
    from tamperlog import verify_consistency, verify_inclusion

    proof = chain.inclusion_proof(1, segment=1)
    head = Head(**proof["head"])
    assert verify_inclusion(chain.entry(1, segment=1), proof, head)
    old = Head(**chain.consistency_proof(4, segment=1)["head"])
    assert verify_consistency(old, old, chain.consistency_proof(4, segment=1))


def test_the_name_of_a_log_with_segments_cannot_be_used_again(chain, path):
    path.unlink()
    head_path(path).unlink()
    with pytest.raises(FileExistsError):
        TamperEvidentLog.create(path, KEY)


# ---- Archives ----


def test_old_segments_can_be_moved_away(chain, path):
    path.unlink()
    head_path(path).unlink()
    assert "Segment 1: This segment is missing." in verify_log(path, key=KEY3).errors
    assert verify_log(path, key=KEY3, old_keys=[KEY2], first_segment=2).valid
    # A key without a segment would hide an attack, so it is an error.
    assert not verify_log(path, first_segment=2, **OLD_MAC).valid
    again = TamperEvidentLog.open(path, KEY3, SIGN3)
    assert [e.actor for e in again.entries(event_type="E")][0] == "two-0"
    with pytest.raises(IndexError):
        again.entry(0, segment=1)
    again.append("E", "later")
    assert not verify_log(path, key=KEY3, first_segment=4).valid


# ---- Attacks without a key ----


def test_removing_segments(chain, path):
    genuine = everything(path)
    for gone in ((3,), (2, 3), (2,), (1,), (1, 2)):
        restore(path, genuine)
        for number in gone:
            segment_path(path, number).unlink()
            head_path(segment_path(path, number)).unlink()
        for keys in (ALL, OLD_PUBLIC, {}):
            assert not verify_log(path, **keys).valid
        # Not even with the key that was current at that time.
        assert not verify_log(path, key=KEY2, old_keys=[KEY]).valid
        assert not verify_log(path, key=KEY).valid
        assert not chain.verify().valid
    restore(path, genuine)
    assert verify_log(path, **ALL).valid


def test_a_writer_refuses_a_log_whose_newest_segment_was_removed(path):
    log = TamperEvidentLog.create(path, KEY)
    log.rotate()
    log.append("ALERT", "ids")
    segment_path(path, 2).unlink()
    head_path(segment_path(path, 2)).unlink()
    before = everything(path)
    for use in (lambda: TamperEvidentLog.open(path, KEY), lambda: log.append("E", "a")):
        with pytest.raises((IntegrityError, FileNotFoundError)):
            use()
    assert everything(path) == before


def test_exchanging_segments(chain, path, tmp_path):
    genuine = everything(path)
    a, b = segment_path(path, 2), segment_path(path, 3)
    for suffix in ("", ".head"):
        shutil.move(f"{a}{suffix}", tmp_path / "x")
        shutil.move(f"{b}{suffix}", f"{a}{suffix}")
        shutil.move(tmp_path / "x", f"{b}{suffix}")
    assert not verify_log(path, **ALL).valid and not verify_log(path).valid

    # A finished segment of another log with the same keys and the same content.
    restore(path, genuine)
    (tmp_path / "other").mkdir()
    other = tmp_path / "other" / "audit.log"
    log = TamperEvidentLog.create(other, KEY, SIGN)
    fill(log, "one")
    log.rotate(KEY2, SIGN2)
    for suffix in ("", ".head"):
        shutil.copy(f"{other}{suffix}", f"{path}{suffix}")
    for keys in (ALL, OLD_PUBLIC, {"key": KEY3}, {}):
        assert not verify_log(path, **keys).valid


def test_changed_old_segments_are_not_served(chain, path):
    first = chain.entry(0, segment=1)
    genuine = path.read_bytes()
    path.write_bytes(genuine.replace(b"one-1", b"one-9"))
    fresh = TamperEvidentLog.open(path, KEY3, SIGN3)
    for read in (
        lambda: list(fresh.entries()),
        lambda: fresh.entry(1, segment=1),
        lambda: fresh.inclusion_proof(1, segment=1),
        lambda: fresh.locate(first.id),
        lambda: chain.entry(1, segment=1),
    ):
        with pytest.raises(IntegrityError):
            read()
    path.write_bytes(genuine + genuine.splitlines(keepends=True)[-1])
    with pytest.raises(IntegrityError):
        fresh.entry(0, segment=1)
    path.unlink()
    with pytest.raises((IntegrityError, IndexError)):
        fresh.entry(0, segment=1)


def test_a_missing_middle_segment_is_an_error_when_reading(chain, path):
    segment_path(path, 2).unlink()
    head_path(segment_path(path, 2)).unlink()
    with pytest.raises(IntegrityError):
        list(TamperEvidentLog.open(path, KEY3, SIGN3).entries())


# ---- Attacks with a stolen key ----


def rewrite(path, number, key, signing_key, change=lambda e: e, keep=None):
    """Write a segment again with other keys, the way somebody who has them would."""
    file = segment_path(path, number)
    log_id = Head.from_bytes(head_path(file).read_bytes()).log_id
    tree, last_hash, lines = merkle.RootBuilder(), genesis_hash(log_id), []
    for line in file.read_bytes().splitlines()[:keep]:
        entry = replace(change(Entry.from_line(line)), seq=tree.size, prev_hash=last_hash)
        entry = replace(entry, entry_hash=entry.compute_hash(), mac=entry.compute_mac(key))
        lines.append(entry.to_line())
        last_hash = entry.entry_hash
        tree.add(merkle.leaf_hash(bytes.fromhex(last_hash)))
    head = Head(log_id, tree.size, tree.root().hex(), last_hash, 1)
    signature = signing_key.sign(head.signed_bytes()).hex()
    head = replace(head, mac=head.compute_mac(key), signature=signature)
    file.write_bytes(b"".join(lines))
    head_path(file).write_bytes(head.to_bytes())
    return head


def public(signing_key):
    return signing_key.public_key().public_bytes_raw().hex()


def link_to(head, key=KEY3, sign=SIGN3):
    def change(entry):
        if entry.event_type != "tamperlog.open":
            return entry
        previous = {**entry.metadata["previous"], "root": head.root, "last_hash": head.last_hash}
        previous |= {"size": head.size, "mac_key": mac_key_id(key), "public_key": public(sign)}
        return replace(entry, metadata={**entry.metadata, "previous": previous})

    return change


def name_newest_keys(entry):
    if entry.event_type != "tamperlog.close":
        return entry
    keys = {"next_mac_key": mac_key_id(KEY3), "next_public_key": public(SIGN3)}
    return replace(entry, metadata={**entry.metadata, **keys})


def lie(entry):
    return replace(entry, actor="nobody") if entry.actor.endswith("-1") else entry


def test_the_newest_keys_cannot_rewrite_older_segments(chain, path):
    """The attack on forward secure journals of eprint 2023/867: old entries, new key."""
    genuine = everything(path)
    # The thief has the keys of segment 3 only, and repairs every link after the change.
    second = rewrite(path, 2, KEY3, SIGN3, lie)
    rewrite(path, 3, KEY3, SIGN3, link_to(second))
    for keys in (ALL, OLD_PUBLIC, OLD_MAC):
        assert not verify_log(path, **keys).valid

    # The thief can also claim that these keys were used from the start.
    restore(path, genuine)
    first = rewrite(path, 1, KEY3, SIGN3, lambda e: name_newest_keys(lie(e)))
    second = rewrite(path, 2, KEY3, SIGN3, lambda e: name_newest_keys(link_to(first)(e)))
    rewrite(path, 3, KEY3, SIGN3, link_to(second))
    for keys in (ALL, OLD_PUBLIC, OLD_MAC):
        errors = verify_log(path, **keys).errors
        assert errors and all("made no segment here" in e for e in errors)
    # This is why old keys are worth keeping: the current key alone sees nothing.
    assert verify_log(path, key=KEY3).valid


def test_the_newest_keys_cannot_shorten_an_older_segment(path):
    log = TamperEvidentLog.create(path, KEY, SIGN)
    fill(log, "one", 2)
    early = path.read_bytes(), head_path(path).read_bytes()  # a genuine state that was copied
    fill(log, "more", 2)
    log.rotate(KEY3, SIGN3)
    path.write_bytes(early[0])
    head_path(path).write_bytes(early[1])
    keys = {
        "key": KEY3, "old_keys": [KEY],
        "public_key": SIGN3.public_key(), "old_public_keys": [SIGN.public_key()],
    }  # fmt: skip
    rewrite(path, 2, KEY3, SIGN3, link_to(Head.from_bytes(early[1]), KEY, SIGN))
    assert not verify_log(path, **keys).valid

    # The same with a closing entry that the thief made.
    log_id = Head.from_bytes(head_path(segment_path(path, 2)).read_bytes()).log_id
    entry = Entry.from_line(early[0].splitlines()[-1])
    closing = Closing(log_id, mac_key_id(KEY3), public(SIGN3))
    entry = replace(
        entry, seq=2, prev_hash=entry.entry_hash, event_type="tamperlog.close",
        metadata=closing.metadata(),
    )  # fmt: skip
    entry = replace(entry, entry_hash=entry.compute_hash(), mac=entry.compute_mac(KEY3))
    path.write_bytes(early[0] + entry.to_line())
    head = rewrite(path, 1, KEY3, SIGN3)
    path.write_bytes(early[0] + entry.to_line())
    head_path(path).write_bytes(early[1])
    rewrite(path, 2, KEY3, SIGN3, link_to(head, KEY, SIGN))
    for some in (keys, {k: v for k, v in keys.items() if "public" in k}):
        assert not verify_log(path, **some).valid


def test_a_retired_key_is_worthless(chain, path):
    """Whoever steals a key after its rotation can change nothing."""
    genuine = everything(path)
    for number, key, sign in ((1, KEY, SIGN), (2, KEY2, SIGN2), (3, KEY2, SIGN2)):
        restore(path, genuine)
        rewrite(path, number, key, sign, lie)
        for keys in (ALL, OLD_PUBLIC, OLD_MAC, {"key": KEY3}, {"public_key": SIGN3.public_key()}):
            assert not verify_log(path, **keys).valid
    # Nor end the log early: the newest segment must have the current key.
    restore(path, {p: d for p, d in genuine.items() if "000003" not in p.name})
    rewrite(path, 2, KEY2, SIGN2, keep=-1)
    for keys in (ALL, OLD_PUBLIC, OLD_MAC, {"key": KEY3}):
        assert not verify_log(path, **keys).valid


def test_old_keys_need_the_current_key(path):
    with pytest.raises(ValueError):
        verify_log(path, old_keys=[KEY])


# ---- Anchors ----


def test_anchors_from_every_segment(path):
    log = TamperEvidentLog.create(path, KEY)
    anchors = []
    for _ in range(3):
        fill(log, "x", 2)
        anchors.append(log.head)
        log.rotate()
    assert verify_log(path, key=KEY, anchors=anchors).valid
    forged = replace(anchors[0], root="0" * 64)
    forged = replace(forged, mac=forged.compute_mac(KEY))
    assert not verify_log(path, key=KEY, anchors=[forged]).valid
    # An anchor in the segment before the oldest one here is compared with the link.
    result = verify_log(path, key=KEY, anchors=anchors, first_segment=2)
    assert result.valid and "was not checked" in " ".join(result.notes)
    assert not verify_log(path, key=KEY, anchors=[anchors[0]], first_segment=3).valid
    final = Head.from_bytes(head_path(path).read_bytes())
    wrong = replace(final, root="0" * 64)
    assert verify_log(path, key=KEY, anchors=[final], first_segment=2).valid
    assert not verify_log(path, key=KEY, anchors=[wrong], first_segment=2).valid


# ---- Crashes ----


class PowerCut(BaseException):
    pass


@pytest.mark.parametrize("new_keys", [(None, None), (KEY2, SIGN2)])
def test_a_rotation_can_stop_anywhere(path, monkeypatch, new_keys):
    """Stop before every call that changes the disk, and take the files as they are."""
    names = ("open", "pwrite", "replace", "fsync", "unlink", "ftruncate")
    real = {name: getattr(os, name) for name in names}
    states = set()
    for stop in range(1, 60):
        shutil.rmtree(path.parent)
        path.parent.mkdir()
        log = TamperEvidentLog.create(path, KEY, SIGN)
        fill(log, "one")
        calls = 0

        def dying(name):
            def call(*args, **kwargs):
                nonlocal calls
                calls += 1
                if calls >= stop:  # noqa: B023
                    raise PowerCut
                return real[name](*args, **kwargs)

            return call

        for name in names:
            monkeypatch.setattr(os, name, dying(name))
        try:
            log.rotate(*new_keys)
        except PowerCut:
            pass
        finally:
            monkeypatch.undo()
        if calls < stop:
            break
        for left in path.parent.glob(".*"):
            left.unlink()  # a temporary head that a power cut leaves behind

        before = everything(path)
        old = {"key": KEY, "public_key": SIGN.public_key()}
        new = {"key": new_keys[0] or KEY, "public_key": (new_keys[1] or SIGN).public_key()}
        if new_keys[0]:
            new |= {"old_keys": [KEY], "old_public_keys": [SIGN.public_key()]}
        mac_only = [{k: v for k, v in keys.items() if "public" not in k} for keys in (old, new)]
        results = [verify_log(path, **keys) for keys in mac_only]
        assert any(r.valid for r in results), (stop, results)
        assert everything(path) == before

        # The old keys always finish or undo the rotation.
        try:
            log = TamperEvidentLog.open(path, KEY, SIGN)
        except (KeyChangedError, IntegrityError):
            assert new_keys[0]
            log = TamperEvidentLog.open(path, KEY2, SIGN2)
        states.add((len(before), log.segment))
        log.append("E", "after")
        assert verify_log(path, **(old if log.segment == 1 else new)).valid
        assert [e.actor for e in log.entries(event_type="E")][:3] == ["one-0", "one-1", "one-2"]
    else:
        raise AssertionError("the rotation never finished")
    assert {segment for _, segment in states} == {1, 2} and stop > 10


def test_a_full_disk_during_a_rotation(log, path, monkeypatch):
    before = everything(path)
    real, calls = os.pwrite, []

    def full(fd, data, at):
        calls.append(1)
        if len(calls) == 2:
            raise OSError(28, "No space left on device")
        return real(fd, data, at)

    monkeypatch.setattr(os, "pwrite", full)
    with pytest.raises(OSError):
        log.rotate(KEY2)
    monkeypatch.undo()
    assert everything(path) == before
    log.append("E", "goes on")
    assert log.verify().valid and log.segment == 1


def test_an_unfinished_segment_does_not_count_as_the_first_one(log, path):
    segment_path(path, 2).write_bytes(b"")
    assert verify_log(path, key=KEY).valid
    result = verify_log(path, key=KEY, first_segment=2)
    assert not result.valid and result.errors == ["Segment 2 is missing."]


def test_an_unfinished_rotation_hides_nothing(path):
    """Entries in a segment whose predecessor was never closed are not thrown away."""
    log = TamperEvidentLog.create(path, KEY)
    fill(log, "one")
    old = path.read_bytes(), head_path(path).read_bytes()
    log.rotate()
    fill(log, "two")
    path.write_bytes(old[0])
    head_path(path).write_bytes(old[1])
    before = everything(path)
    assert not verify_log(path, key=KEY).valid
    with pytest.raises(IntegrityError):
        TamperEvidentLog.open(path, KEY)
    assert everything(path) == before


def _write_and_rotate(path, name):
    log = TamperEvidentLog.open(path, KEY, segment_bytes=4_000)
    for i in range(40):
        log.append("P", name, "", {"i": i})
        if i % 9 == 0:
            log.rotate()


def test_processes_that_rotate(path):
    log = TamperEvidentLog.create(path, KEY)
    context = multiprocessing.get_context("spawn")
    workers = [context.Process(target=_write_and_rotate, args=(path, f"p{n}")) for n in range(4)]
    for w in workers:
        w.start()
    for w in workers:
        w.join(60)
        assert w.exitcode == 0
    log.refresh()
    assert log.verify().valid and log.segment >= 20
    for n in range(4):
        assert [e.metadata["i"] for e in log.entries(actor=f"p{n}")] == list(range(40))


# ---- Random histories ----


@settings(
    max_examples=150, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture]
)
@given(st.lists(st.sampled_from("aaarko"), max_size=12), st.data())
def test_any_history_verifies_and_any_changed_byte_is_noticed(tmp_path_factory, steps, data):
    path = tmp_path_factory.mktemp("log") / "a.log"
    keys = [bytes([n]) * 32 for n in range(1, 14)]
    used, written = 1, []
    log = TamperEvidentLog.create(path, keys[0])
    for n, step in enumerate(steps):
        if step == "a":
            written.append(log.append("E", str(n)).actor)
        elif step == "r":
            log.rotate()
        elif step == "k":
            log.rotate(keys[used])
            used += 1
        else:
            log = TamperEvidentLog.open(path, keys[used - 1])
    trusted = {"key": keys[used - 1], "old_keys": keys[: used - 1]}
    assert verify_log(path, **trusted).valid
    assert [e.actor for e in log.entries(event_type="E")] == written

    target = data.draw(st.sampled_from([p for p in files(path) if p.stat().st_size]))
    content = bytearray(target.read_bytes())
    position = data.draw(st.integers(0, len(content) - 1))
    content[position] = data.draw(st.integers(0, 255).filter(lambda b: b != content[position]))
    target.write_bytes(content)
    if not (target.name.endswith(".head") and position == len(content) - 1):
        assert not verify_log(path, **trusted).valid


# ---- Malformed links ----


def test_damaged_links_are_reported(chain, path):
    genuine = everything(path)
    opening = json.loads(segment_path(path, 3).read_bytes().splitlines()[0])
    link = opening["metadata"]["previous"]
    for metadata in (
        {},
        {"segment": 3},
        {"segment": True, "previous": link},
        {"segment": 3, "previous": []},
        {"segment": 3, "previous": {**link, "size": -1}},
        {"segment": 3, "previous": {**link, "root": "x" * 64}},
        {"segment": 3, "previous": {**link, "public_key": "00"}},
        {"segment": 4, "previous": link},
    ):
        restore(path, genuine)
        rewrite(path, 3, KEY3, SIGN3, lambda e, m=metadata: e if e.seq else replace(e, metadata=m))
        assert not verify_log(path, key=KEY3).valid
        with pytest.raises(IntegrityError):
            TamperEvidentLog.open(path, KEY3, SIGN3)


def test_other_spellings_of_a_segment_number_are_not_segments(log, path):
    for name in ("000001", "0000002", "2", "000002x", "00000٢"):
        (path.parent / f"{path.name}.{name}").write_bytes(b"")
    assert segment_numbers(path) == [1]


def test_a_segment_whose_last_head_was_not_written_can_be_read(path):
    """The state after a crash between the closing entry and its head."""
    log = TamperEvidentLog.create(path, KEY)
    fill(log, "one")
    stale = head_path(path).read_bytes()
    log.rotate()
    log.rotate()
    head_path(path).write_bytes(stale)
    log = TamperEvidentLog.open(path, KEY)
    assert [e.actor for e in log.entries(event_type="E")] == ["one-0", "one-1", "one-2"]
    assert log.verify().valid
    for use in (lambda: log.inclusion_proof(0, segment=1), lambda: log.head_of(1)):
        with pytest.raises(IntegrityError, match="not the last head"):
            use()
    head_path(path).unlink()
    with pytest.raises(IntegrityError, match="missing"):
        log.head_of(1)
    assert not log.verify().valid


# ---- A faked interruption of a rotation ----


def test_an_anchor_of_a_segment_that_looks_unfinished_still_counts(path):
    log = TamperEvidentLog.create(path, KEY)
    fill(log, "one")
    early = path.read_bytes(), head_path(path).read_bytes()
    log.rotate()
    second = segment_path(path, 2)
    empty = second.read_bytes(), head_path(second).read_bytes()
    fill(log, "two")
    anchor, newest = log.head, head_path(second).read_bytes()

    path.write_bytes(early[0])
    head_path(path).write_bytes(early[1])
    second.write_bytes(empty[0])
    # The newest head shows that entries were there.
    for head in (newest, b"{}"):
        head_path(second).write_bytes(head)
        assert not verify_log(path, key=KEY).valid
        with pytest.raises(IntegrityError):
            TamperEvidentLog.open(path, KEY)
    head_path(second).write_bytes(empty[1])
    # Without an anchor, this is a true earlier state of the files.
    assert verify_log(path, key=KEY).valid
    assert not verify_log(path, key=KEY, anchors=[anchor]).valid
    assert not log.verify().valid


def test_an_unfinished_segment_does_not_prove_that_an_old_key_was_used(chain, path):
    """A thief of the newest keys leaves a genuine old head there, as if it were in use."""
    old = path.read_bytes(), head_path(path).read_bytes()
    for file in files(path):
        file.unlink()
    forged = TamperEvidentLog.create(path, KEY3, SIGN3)
    fill(forged, "forged")
    second = segment_path(path, 2)
    # Heads with one entry, from the time when the old keys were in use.
    line = old[0].splitlines(keepends=True)[0]
    entry = Entry.from_line(line)
    tree = merkle.RootBuilder()
    tree.add(merkle.leaf_hash(bytes.fromhex(entry.entry_hash)))
    head = Head(Head.from_bytes(old[1]).log_id, 1, tree.root().hex(), entry.entry_hash, 1)
    head = replace(head, mac=head.compute_mac(KEY), signature=SIGN.sign(head.signed_bytes()).hex())
    second.write_bytes(line)
    head_path(second).write_bytes(head.to_bytes())
    for keys in (
        {"key": KEY3, "old_keys": [KEY]},
        {"public_key": SIGN3.public_key(), "old_public_keys": [SIGN.public_key()]},
    ):
        assert not verify_log(path, **keys).valid


def test_a_huge_segment_number_does_not_stop_the_verification(log, path):
    (path.parent / f"{path.name}.{10**15}").write_bytes(b"")
    result = verify_log(path, key=KEY)
    assert not result.valid and len(result.errors) < 10
    assert f"Segment {10**15 - 1}: Segments 2 to {10**15 - 1} are missing." in result.errors


@pytest.mark.parametrize("signing_key", [None, SIGN])
@pytest.mark.parametrize("call", range(1, 12))
def test_an_interrupted_command_does_not_break_a_rotation(path, monkeypatch, signing_key, call):
    """Ctrl-C is no power cut: the program goes on and cleans up after itself."""
    log = TamperEvidentLog.create(path, KEY, signing_key)
    fill(log, "one")
    real, calls = os.fsync, []

    def interrupted(fd):
        calls.append(1)
        if len(calls) == call:
            raise KeyboardInterrupt
        real(fd)

    monkeypatch.setattr(os, "fsync", interrupted)
    try:
        log.rotate()
    except KeyboardInterrupt:
        pass
    monkeypatch.undo()
    result = verify_log(path, key=KEY)
    assert result.valid, result.errors
    for again in (log, TamperEvidentLog.open(path, KEY, signing_key)):
        again.append("E", "after")
        assert again.verify().valid
    assert [e.actor for e in log.entries(event_type="E")][:3] == ["one-0", "one-1", "one-2"]


def test_anchors_after_archiving_as_documented(path):
    """OPERATIONS.md says how to leave out the anchors of archived segments, and only those."""
    text = (Path(__file__).parent.parent / "docs/OPERATIONS.md").read_text()
    commands = text.split("<!-- archive -->\n```bash\n")[1].split("```")[0]
    log = TamperEvidentLog.create(path, KEY)
    archive = path.parent / "archive"
    archive.mkdir()
    with open(path.parent / "audit.jsonl", "wb") as anchors:
        for name in ("one", "two", "three", "four"):
            fill(log, name)
            anchors.write(log.head.to_bytes())
            log.rotate()
        log.append("E", "five")
        removed = TamperEvidentLog.create(path.parent / "other.log", KEY).head
    for number in (1, 2, 3):
        file = segment_path(path, number)
        file.rename(archive / file.name)
        head_path(file).rename(archive / head_path(file).name)

    def valid():
        subprocess.run(["bash", "-ec", commands], cwd=path.parent, check=True)
        heads = list(read_heads((path.parent / "anchors.jsonl").read_bytes()))
        return verify_log(path, key=KEY, anchors=heads, first_segment=4).valid

    assert valid()
    # An anchor of a segment that is in neither place is still an alarm.
    with open(path.parent / "audit.jsonl", "ab") as anchors:
        anchors.write(removed.to_bytes())
    assert not valid()
