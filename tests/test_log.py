"""Ordinary use, crashes, and several writers."""

import json
import multiprocessing
import os
import threading
import time

import pytest
from conftest import KEY
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from tamperlog import TamperEvidentLog, verify_consistency, verify_inclusion, verify_log
from tamperlog.records import Head
from tamperlog.verify import head_path


def test_entries_can_be_read_back(log, path):
    again = TamperEvidentLog.open(path, KEY)
    assert len(again) == 5
    assert [e.actor for e in again.entries()] == [f"user-{i}" for i in range(5)]
    assert [e.seq for e in again.entries(offset=1, limit=2)] == [1, 2]
    assert [e.seq for e in again.entries(actor="user-3")] == [3]
    assert list(again.entries(event_type="OTHER")) == []
    entry = again.entry(2)
    assert again.find(entry.id) == entry and again.find("none") is None


def test_files_are_private(log, path):
    for file in (path, head_path(path)):
        assert file.stat().st_mode & 0o077 == 0


def test_create_never_overwrites(log, path):
    with pytest.raises(FileExistsError):
        TamperEvidentLog.create(path, KEY)
    path.unlink()
    with pytest.raises(FileExistsError):
        TamperEvidentLog.create(path, KEY)


def test_short_keys_are_refused(tmp_path):
    with pytest.raises(ValueError):
        TamperEvidentLog.create(tmp_path / "x.log", b"short")


json_values = st.recursive(
    st.none() | st.booleans() | st.integers()
    | st.floats(allow_nan=False, allow_infinity=False)
    | st.text(),
    lambda v: st.lists(v, max_size=3) | st.dictionaries(st.text(), v, max_size=3),
    max_leaves=8,
)  # fmt: skip


@settings(max_examples=60, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(
    st.lists(st.tuples(st.text(), st.text(), st.dictionaries(st.text(), json_values)), max_size=4)
)
def test_any_content_survives_and_verifies(tmp_path_factory, items):
    path = tmp_path_factory.mktemp("log") / "a.log"
    log = TamperEvidentLog.create(path, KEY)
    for actor, description, metadata in items:
        log.append("E", actor, description, metadata)
    assert verify_log(path, key=KEY).valid
    read = [
        (e.actor, e.description, e.metadata) for e in TamperEvidentLog.open(path, KEY).entries()
    ]
    assert read == items


def test_metadata_with_number_keys_and_bad_values(log):
    assert log.append("E", "a", "", {10: "x", 9: "y"}).metadata == {"10": "x", "9": "y"}
    assert log.verify().valid
    for bad in ({"x": float("nan")}, {"x": object()}):
        with pytest.raises((ValueError, TypeError)):
            log.append("E", "a", "", bad)
    with pytest.raises(ValueError):
        log.append("E", "a", "x" * 2_000_000)
    assert len(log) == 6 and log.verify().valid


# ---- Crashes ----


def test_an_interrupted_write_is_repaired(log, path):
    whole = path.read_bytes()
    for cut in (b'{"actor":"x', whole.splitlines()[0]):
        path.write_bytes(whole + cut)
        result = verify_log(path, key=KEY)
        assert result.valid and "interrupted" in result.notes[0]
        assert len(TamperEvidentLog.open(path, KEY)) == 5
        assert path.read_bytes() == whole


def test_a_crash_between_the_entry_and_the_head(log, path):
    old_head = head_path(path).read_bytes()
    log.append("LAST", "a")
    head_path(path).write_bytes(old_head)
    assert "newer than the head" in verify_log(path, key=KEY).notes[0]
    again = TamperEvidentLog.open(path, KEY)
    assert len(again) == 6
    assert verify_log(path, key=KEY).notes == []


def test_a_full_disk_leaves_the_log_unchanged(log, path, monkeypatch):
    before = path.read_bytes()
    real = os.pwrite
    monkeypatch.setattr(os, "pwrite", lambda fd, data, at: real(fd, data[:10], at))
    with pytest.raises(OSError):
        log.append("LOST", "a")
    monkeypatch.undo()
    assert path.read_bytes() == before and len(log) == 5
    log.append("KEPT", "a")
    assert log.verify().valid and [e.event_type for e in log.entries(offset=5)] == ["KEPT"]


# ---- Several writers ----


def test_threads(log):
    threads = [
        threading.Thread(target=lambda: [log.append("T", "t") for _ in range(20)]) for _ in range(8)
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(log) == 165 and log.verify().valid


def _write_from_a_process(path, name):
    log = TamperEvidentLog.open(path, KEY)
    for i in range(25):
        log.append("P", name, "", {"i": i})


def test_processes(log, path):
    context = multiprocessing.get_context("spawn")
    workers = [
        context.Process(target=_write_from_a_process, args=(path, f"p{n}")) for n in range(4)
    ]
    for w in workers:
        w.start()
    for w in workers:
        w.join(60)
        assert w.exitcode == 0
    result = verify_log(path, key=KEY)
    assert result.valid and result.size == 105
    log.refresh()
    for n in range(4):
        assert [e.metadata["i"] for e in log.entries(actor=f"p{n}")] == list(range(25))


def _write_until_killed(path, seed):
    log = TamperEvidentLog.open(path, KEY, _signing_key(seed))
    while True:
        log.append("K", "k", "x" * 500)


def _signing_key(seed):
    return Ed25519PrivateKey.from_private_bytes(seed) if seed else None


@pytest.mark.parametrize("seed", [None, b"s" * 32])
def test_killed_writers_never_break_the_log(path, seed):
    context = multiprocessing.get_context("spawn")
    log = TamperEvidentLog.create(path, KEY, _signing_key(seed))
    for _ in range(5):
        log.append("LOGIN", "a")
    confirmed = len(log)
    for delay in (0, 0.03, 0.07, 0.1):
        size = path.stat().st_size
        worker = context.Process(target=_write_until_killed, args=(path, seed))
        worker.start()
        # A slow machine needs seconds to start it. Only a kill during writes is a test.
        deadline = time.monotonic() + 60
        while path.stat().st_size <= size:
            assert worker.is_alive() and time.monotonic() < deadline
            time.sleep(0.001)
        worker.join(delay)
        worker.kill()
        worker.join()
        result = verify_log(path, key=KEY)
        assert result.valid, result.errors
        # Whatever a head covers can have been confirmed to a caller.
        confirmed = max(confirmed, Head.from_bytes(head_path(path).read_bytes()).size)
        again = TamperEvidentLog.open(path, KEY, _signing_key(seed))
        assert len(again) >= confirmed
        assert again.verify().valid
        confirmed = len(again)
    assert confirmed > 5


# ---- Proofs ----


def test_proofs_can_be_checked_by_someone_else(log):
    old = log.head
    receipt = log.append("PAYMENT", "bob", "Paid 10")
    for i in range(6):
        log.append("LOGIN", str(i))
    proof = json.loads(json.dumps(log.inclusion_proof(receipt.seq)))
    assert verify_inclusion(receipt, proof, log.head)
    assert not verify_inclusion(log.entry(0), proof, log.head)
    consistency = json.loads(json.dumps(log.consistency_proof(old.size)))
    assert verify_consistency(old, log.head, consistency)
    assert not verify_consistency(log.head, old, consistency)


def test_on_macos_the_cache_of_the_drive_is_flushed_too(path, monkeypatch):
    """Imitated on Linux: which calls are made, not what the drive does."""
    import fcntl

    calls, fsyncs, real = [], [], os.fsync
    supported = True

    def fake(_fd, command):
        calls.append(command)
        if not supported:
            raise OSError("not supported here")

    monkeypatch.setattr(fcntl, "F_FULLFSYNC", 51, raising=False)
    monkeypatch.setattr(fcntl, "fcntl", fake)
    monkeypatch.setattr(os, "fsync", lambda fd: fsyncs.append(fd) or real(fd))
    log = TamperEvidentLog.create(path, KEY)
    log.append("E", "a")
    assert set(calls) == {51} and not fsyncs
    supported = False
    log.append("E", "b")
    assert fsyncs and log.verify().valid
    # Linux does not have this command at all.
    monkeypatch.delattr(fcntl, "F_FULLFSYNC")
    calls.clear()
    log.append("E", "c")
    assert not calls and log.verify().valid
