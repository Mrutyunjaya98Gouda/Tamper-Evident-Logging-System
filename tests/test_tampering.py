"""Every way of changing the files must be noticed, without the help of the writing process."""

import json
import shutil
from dataclasses import replace

import pytest
from conftest import KEY
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from tamperlog import Head, IntegrityError, KeyChangedError, TamperEvidentLog, verify_log
from tamperlog.keys import create_signing_key
from tamperlog.records import Entry, canonical
from tamperlog.verify import head_path


def lines(path):
    return path.read_bytes().splitlines(keepends=True)


def write(path, content):
    path.write_bytes(b"".join(content))


def change(line, **fields):
    return canonical({**json.loads(line), **fields}) + b"\n"


def rehash(line, **fields):
    """What an attacker without the key can do: change an entry and fix its hash."""
    entry = Entry.from_line(change(line, **fields))
    return change(line, **fields, entry_hash=entry.compute_hash())


def test_an_untouched_log_is_valid(log, path):
    result = verify_log(path, key=KEY)
    assert result.valid and result.size == 5 and not result.notes
    assert result.root == log.head.root


@pytest.mark.parametrize(
    ("field", "value"),
    [("time_ns", 1), ("event_type", "X"), ("actor", "mallory"), ("description", ""),
     ("metadata", {}), ("id", "x"), ("prev_hash", "0" * 64), ("mac", "0" * 64), ("seq", 9)],
)  # fmt: skip
def test_a_changed_field(log, path, field, value):
    content = lines(path)
    for forge in (change, rehash):
        write(path, [*content[:2], forge(content[2], **{field: value}), *content[3:]])
        result = verify_log(path, key=KEY)
        assert not result.valid and result.first_bad_seq == 2


@pytest.mark.parametrize("n", [1, 2, 5])
def test_removing_the_newest_entries(log, path, n):
    write(path, lines(path)[:-n])
    result = verify_log(path, key=KEY)
    assert not result.valid
    assert "removed from the end" in " ".join(result.errors)
    assert not log.verify().valid


def test_removing_and_reordering_and_inserting(log, path):
    a, b, c, d, e = lines(path)
    for forged in (
        [b, c, d, e],
        [a, c, d, e],
        [a, c, b, d, e],
        [a, b, b, c, d, e],
        [e, d, c, b, a],
    ):
        write(path, forged)
        assert not verify_log(path, key=KEY).valid


def test_a_rollback_with_an_old_head_needs_an_anchor_or_a_live_process(log, path, tmp_path):
    old_log, old_head = path.read_bytes(), head_path(path).read_bytes()
    anchor = log.append("ALERT", "ids", "Intrusion detected") and log.head
    path.write_bytes(old_log)
    head_path(path).write_bytes(old_head)
    # The files alone are a true earlier state. This is the documented limit.
    assert verify_log(path, key=KEY).valid
    assert not verify_log(path, key=KEY, anchors=[anchor]).valid
    assert not log.verify().valid
    with pytest.raises(IntegrityError):
        log.append("LOGIN", "x")


def test_a_replaced_log(log, path, tmp_path):
    anchor = log.head
    path.unlink()
    head_path(path).unlink()
    with pytest.raises(FileNotFoundError):
        TamperEvidentLog.open(path, KEY)
    TamperEvidentLog.create(path, KEY)
    assert verify_log(path, key=KEY).valid
    assert "different log" in " ".join(verify_log(path, key=KEY, anchors=[anchor]).errors)
    with pytest.raises(IntegrityError):
        log.append("LOGIN", "x")


def test_entries_from_another_log_with_the_same_key(log, path, tmp_path):
    other = TamperEvidentLog.create(tmp_path / "other.log", KEY)
    for i in range(5):
        other.append("LOGIN", f"fake-{i}")
    shutil.copy(tmp_path / "other.log", path)
    assert not verify_log(path, key=KEY).valid


def test_missing_and_damaged_files(log, path):
    head = head_path(path).read_bytes()
    for content in (None, b"", b"{}", head[:-20], head.replace(b'"size":5', b'"size":4')):
        head_path(path).unlink(missing_ok=True)
        if content is not None:
            head_path(path).write_bytes(content)
        assert not verify_log(path, key=KEY).valid
        with pytest.raises((IntegrityError, FileNotFoundError)):
            TamperEvidentLog.open(path, KEY)
    head_path(path).write_bytes(head)
    path.unlink()
    assert not verify_log(path, key=KEY).valid


def test_content_hidden_from_the_hash_is_refused(log, path):
    content = lines(path)
    hidden = content[2].replace(b'{"actor"', b'{"actor":"mallory","actor"', 1)
    spaced = content[2].replace(b'":', b'": ', 1)
    for line in (hidden, spaced, b"[" * 100_000 + b"\n", b"\xff\n", b"\n"):
        write(path, [*content[:2], line, *content[3:]])
        result = verify_log(path, key=KEY)
        assert not result.valid and result.first_bad_seq == 2


def test_the_wrong_key(log, path):
    assert not verify_log(path, key=b"x" * 32).valid
    with pytest.raises(IntegrityError):
        TamperEvidentLog.open(path, b"x" * 32)


def test_nothing_is_appended_to_a_tampered_log(log, path):
    write(path, lines(path)[:-1])
    before = path.read_bytes()
    for use in (lambda: log.append("LOGIN", "x"), lambda: TamperEvidentLog.open(path, KEY)):
        with pytest.raises(IntegrityError):
            use()
    assert path.read_bytes() == before


def test_an_outsider_can_verify_with_the_public_key_only(path, tmp_path):
    private = create_signing_key(tmp_path / "s.pem", tmp_path / "s.pub")
    log = TamperEvidentLog.create(path, KEY, private)
    log.append("LOGIN", "a")
    log.append("LOGIN", "b")
    public = private.public_key()
    assert verify_log(path, public_key=public).valid
    # Appending without the signing key would silently drop the signature.
    with pytest.raises(KeyChangedError, match="signed"):
        TamperEvidentLog.open(path, KEY)
    # The MAC key alone cannot forge the signature.
    head_path(path).write_bytes(replace(log.head, signature="").to_bytes())
    shared_key_holder = TamperEvidentLog.open(path, KEY)
    shared_key_holder.append("LOGIN", "forged")
    assert not verify_log(path, public_key=public).valid


def test_without_a_key_the_result_says_so(log, path):
    result = verify_log(path)
    assert result.valid and not result.authenticated and "No key" in result.notes[0]


@settings(max_examples=300, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(st.data())
def test_any_changed_byte_is_noticed(tmp_path_factory, data):
    root = tmp_path_factory.mktemp("log")
    path = root / "a.log"
    log = TamperEvidentLog.create(path, KEY)
    for i in range(3):
        log.append("E", f"u{i}", "é", {"k": [i, None, 1.5]})
    target = data.draw(st.sampled_from([path, head_path(path)]))
    content = bytearray(target.read_bytes())
    position = data.draw(st.integers(0, len(content) - 1))
    content[position] = data.draw(st.integers(0, 255).filter(lambda b: b != content[position]))
    target.write_bytes(content)
    result = verify_log(path, key=KEY)
    # Losing the head file's final newline changes no information.
    if not (target != path and position == len(content) - 1):
        assert not result.valid


@given(st.binary(max_size=300))
def test_garbage_never_crashes_the_parser(data):
    for parse in (Entry.from_line, Head.from_bytes):
        with pytest.raises(ValueError):
            parse(data)
