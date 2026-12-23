"""Checks docs/FORMAT.md with a second implementation that shares no code with the package."""

import hashlib
import hmac
import json
import os
import subprocess
import sys
import uuid
from itertools import count
from pathlib import Path

import pytest
from conftest import KEY
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tamperlog import Head, IntegrityError, TamperEvidentLog, verify_log
from tamperlog.keys import create_signing_key
from tamperlog.records import Entry, FormatError, canonical
from tamperlog.verify import head_path


def sha(data):
    return hashlib.sha256(data).digest()


def merkle(leaves):
    """The recursive definition of RFC 9162, section 2.1.1."""
    if not leaves:
        return sha(b"")
    if len(leaves) == 1:
        return sha(b"\x00" + leaves[0])
    k = 1
    while k * 2 < len(leaves):
        k *= 2
    return sha(b"\x01" + merkle(leaves[:k]) + merkle(leaves[k:]))


def check_by_the_document(log_bytes, head_bytes, key, public_key=None):
    def content(record, *left_out):
        kept = {k: v for k, v in record.items() if k not in left_out}
        return json.dumps(kept, sort_keys=True, separators=(",", ":")).encode()

    def tag(purpose, data):
        return hmac.new(key, purpose + b"\x00" + data, hashlib.sha256).hexdigest()

    head = json.loads(head_bytes)
    previous = sha(b"tamperlog-genesis\x00" + head["log_id"].encode()).hex()
    hashes = []
    for seq, line in enumerate(log_bytes.splitlines()):
        entry = json.loads(line)
        data = content(entry, "entry_hash", "mac")
        assert (entry["seq"], entry["prev_hash"]) == (seq, previous)
        assert entry["entry_hash"] == sha(data).hex()
        assert entry["mac"] == tag(b"tamperlog-entry", data)
        previous = entry["entry_hash"]
        hashes.append(bytes.fromhex(previous))
    assert (head["size"], head["last_hash"]) == (len(hashes), previous)
    assert head["root"] == merkle(hashes).hex()
    data = content(head, "mac", "signature")
    assert head["mac"] == tag(b"tamperlog-head", data)
    if public_key:
        public_key.verify(bytes.fromhex(head["signature"]), b"tamperlog-head\x00" + data)


def test_the_files_are_what_the_document_says(path, tmp_path):
    private = create_signing_key(tmp_path / "s.pem", tmp_path / "s.pub")
    log = TamperEvidentLog.create(path, KEY, private)
    for i in range(7):
        log.append("É\x7f\n", "\U0001f600", '"\\/', {"b": [i, None, True], "a": {"é": "x"}})
    check_by_the_document(
        path.read_bytes(), head_path(path).read_bytes(), KEY, private.public_key()
    )


VECTORS = Path(__file__).parent.parent / "docs" / "vectors"


def test_the_published_vectors(tmp_path, monkeypatch):
    """The same input must give the same bytes for as long as this is version 2."""
    key, private = bytes(range(32)), Ed25519PrivateKey.from_private_bytes(bytes(range(32, 64)))
    clock, ids = count(1_700_000_000_000_000_000, 1_000), count(1)
    monkeypatch.setattr("time.time_ns", lambda: next(clock))
    monkeypatch.setattr("uuid.uuid4", lambda: uuid.UUID(int=next(ids)))
    monkeypatch.setattr("secrets.token_hex", lambda n: "0f" * n)
    path = tmp_path / "example.jsonl"
    log = TamperEvidentLog.create(path, key, private)
    log.append("LOGIN", "alice", "Signed in", {"ip": "10.0.0.1", "ok": True})
    log.append("TEXT", "Zoë \U0001f600", 'quote " slash / \\ tab \t line \n bell \x07 delete \x7f')
    log.append("ORDER", "a", "", {"\U00010000": 1, "\uffff": 2, "é": 3, "z": 4, "Z": 5, "": 6})
    log.append("NUMBERS", "a", "", {"i": [0, -1, 2**64], "f": [1.0, 0.1, 1e16, 1e-7, -0.0]})
    log.append("NESTED", "a", "", {"list": [[], {}, None, [{"deep": [False]}]]})
    for made, published in ((path, "example.jsonl"), (head_path(path), "example.jsonl.head")):
        assert made.read_bytes() == (VECTORS / published).read_bytes()
    check_by_the_document(
        path.read_bytes(), head_path(path).read_bytes(), key, private.public_key()
    )
    assert verify_log(VECTORS / "example.jsonl", key=key, public_key=private.public_key()).valid


def check_chain_by_the_document(folder, name, mac_keys, public_keys):
    """The section "Segments", from the first segment to the last."""

    def key_name(key):
        return hmac.new(key, b"tamperlog-key-id\x00", hashlib.sha256).hexdigest()

    names = [name] + [f"{name}.{n:06d}" for n in range(2, len(mac_keys) + 1)]
    previous = closing = None
    for number, (file, key, public) in enumerate(zip(names, mac_keys, public_keys, strict=True), 1):
        data, head_bytes = (folder / file).read_bytes(), (folder / f"{file}.head").read_bytes()
        check_by_the_document(data, head_bytes, key, public)
        head = json.loads(head_bytes)
        entries = [json.loads(line) for line in data.splitlines()]
        me = {"mac_key": key_name(key), "public_key": public.public_bytes_raw().hex()}
        if number > 1:
            assert entries[0]["event_type"] == "tamperlog.open"
            assert entries[0]["metadata"] == {"segment": number, "previous": previous}
            assert closing == {"next_log_id": head["log_id"], **{f"next_{k}": me[k] for k in me}}
        last = number == len(names)
        assert (entries[-1]["event_type"] == "tamperlog.close") is not last
        assert all(not e["event_type"].startswith("tamperlog.") for e in entries[1:-1])
        closing = entries[-1]["metadata"]
        previous = {k: head[k] for k in ("log_id", "size", "root", "last_hash")} | me


def test_the_published_vectors_with_segments(tmp_path, monkeypatch):
    clock, ids, logs = count(1_700_000_000_000_000_000, 1_000), count(1), count(1)
    monkeypatch.setattr("time.time_ns", lambda: next(clock))
    monkeypatch.setattr("uuid.uuid4", lambda: uuid.UUID(int=next(ids)))
    monkeypatch.setattr("secrets.token_hex", lambda n: f"{next(logs):0{2 * n}x}")
    keys = [bytes(range(32)), bytes(range(32)), bytes(range(64, 96))]
    private = [Ed25519PrivateKey.from_private_bytes(bytes(range(n, n + 32))) for n in (32, 32, 96)]
    path = tmp_path / "rotated.jsonl"
    log = TamperEvidentLog.create(path, keys[0], private[0])
    log.append("LOGIN", "alice", "Signed in", {"ip": "10.0.0.1"})
    log.rotate()  # the same keys
    log.append("LOGIN", "bob")
    log.rotate(keys[2], private[2])
    log.append("LOGIN", "carol")
    made = sorted(p.name for p in tmp_path.iterdir() if p.suffix != ".lock")
    assert made == sorted(p.name for p in VECTORS.glob("rotated.*")) and len(made) == 6
    for name in made:
        assert (tmp_path / name).read_bytes() == (VECTORS / name).read_bytes()
    public = [key.public_key() for key in private]
    check_chain_by_the_document(VECTORS, "rotated.jsonl", keys, public)
    result = verify_log(
        VECTORS / "rotated.jsonl",
        key=keys[2],
        old_keys=[keys[0]],
        public_key=public[2],
        old_public_keys=[public[0]],
    )
    assert result.valid and result.segments == 3


# ---- Content that one side accepts and another cannot read ----


def nested(depth):
    value = {}
    for _ in range(depth - 1):
        value = {"a": value}
    return value


def test_nesting_is_limited_when_writing_and_when_reading(log, path):
    log.append("E", "a", "", nested(64))
    for depth in (65, 400, 100_000):
        with pytest.raises(ValueError, match="nested"):
            log.append("E", "a", "", nested(depth))
    assert log.verify().valid and len(log) == 6

    # Somebody else wrote it. The verifier must answer, not crash.
    record = {**json.loads(path.read_bytes().splitlines()[2]), "metadata": nested(400)}
    content = path.read_bytes().splitlines(keepends=True)
    path.write_bytes(b"".join([*content[:2], canonical(record) + b"\n", *content[3:]]))
    result = verify_log(path, key=KEY)
    assert not result.valid and result.first_bad_seq == 2


@pytest.mark.parametrize("bad", [{"x": "\ud800"}, {"\udfff": 1}, {"x": [{"y": "a\udc80"}]}])
def test_text_that_is_not_unicode_is_refused(log, bad):
    with pytest.raises(ValueError, match="Unicode"):
        log.append("E", "a", "", bad)
    with pytest.raises(ValueError, match="Unicode"):
        log.append("E", "\ud800")
    line = canonical({**log.entry(0).to_dict(), "metadata": bad})
    with pytest.raises(FormatError):
        Entry.from_line(line)
    assert len(log) == 5


@pytest.mark.parametrize("bad", [-1, 2**63])
def test_counters_have_a_range(log, bad):
    for name in ("seq", "time_ns"):
        with pytest.raises(FormatError):
            Entry.from_line(canonical({**log.entry(0).to_dict(), name: bad}))
    for name in ("size", "time_ns"):
        with pytest.raises(FormatError):
            Head.from_bytes(canonical({**log.head.to_dict(), name: bad}))


# ---- Reading a log that was changed under a running process ----


def test_changed_entries_are_not_served_as_genuine(log, path):
    genuine = path.read_bytes()
    entry_id = log.entry(1).id
    forged = Entry.from_line(genuine.splitlines()[1].replace(b"user-1", b"user-9"))
    rehashed = canonical({**forged.to_dict(), "entry_hash": forged.compute_hash()})
    for line in (canonical(forged.to_dict()), rehashed, b"x" * len(rehashed)):
        path.write_bytes(genuine.replace(genuine.splitlines()[1], line))
        for read in (lambda: log.entry(1), lambda: log.find(entry_id), lambda: [*log.entries()]):
            with pytest.raises(IntegrityError):
                read()
    path.write_bytes(genuine)
    assert log.entry(1).actor == "user-1"


# ---- Crashes and live logs ----


def test_a_torn_last_line_is_an_interrupted_write(log, path):
    """After a power cut the end of a line can be on disk while its start is still zeros."""
    whole = path.read_bytes()
    torn = b"\x00" * 4096 + b'tail of the entry"}\n'
    path.write_bytes(whole + torn)
    result = verify_log(path, key=KEY)
    assert result.valid and "interrupted" in result.notes[0]
    log.append("AFTER", "a")
    assert log.verify().valid and path.read_bytes().startswith(whole + b'{"actor"')

    # The same damage to an entry that the head covers is not an accident.
    whole = path.read_bytes()
    last = whole.splitlines(keepends=True)[-1]
    path.write_bytes(whole[: -len(last)] + torn)
    assert not verify_log(path, key=KEY).valid
    with pytest.raises(IntegrityError):
        TamperEvidentLog.open(path, KEY)
    # Nor is damage with more entries behind it.
    path.write_bytes(whole + torn + torn)
    assert not verify_log(path, key=KEY).valid
    with pytest.raises(IntegrityError):
        TamperEvidentLog.open(path, KEY)


def test_a_failed_head_write_keeps_the_log_usable(log, path, monkeypatch):
    def full(*_):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(os, "replace", full)
    with pytest.raises(OSError):
        log.append("UNCONFIRMED", "a")
    monkeypatch.undo()
    assert verify_log(path, key=KEY).valid
    log.append("NEXT", "a")
    assert [e.event_type for e in log.entries(offset=5)] == ["UNCONFIRMED", "NEXT"]
    result = verify_log(path, key=KEY)
    assert result.valid and not result.notes
    assert not list(path.parent.glob(".*"))


WRITER = """
import sys
from tamperlog import TamperEvidentLog
from tamperlog.keys import load_signing_key
log = TamperEvidentLog.open(sys.argv[1], b"k" * 32, load_signing_key(sys.argv[2]))
print("ready", flush=True)
while True:
    log.append("W", "w")
"""


def test_an_auditor_can_check_a_log_while_it_is_written(path, tmp_path):
    private = create_signing_key(tmp_path / "s.pem", tmp_path / "s.pub")
    TamperEvidentLog.create(path, KEY, private)
    command = [sys.executable, "-c", WRITER, str(path), str(tmp_path / "s.pem")]
    with subprocess.Popen(command, stdout=subprocess.PIPE) as writer:
        try:
            writer.stdout.readline()
            results = [verify_log(path, public_key=private.public_key()) for _ in range(150)]
            assert writer.poll() is None
        finally:
            writer.kill()
    assert [r.errors for r in results if not r.valid] == []
    assert results[-1].size > results[0].size
