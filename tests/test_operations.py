"""Health, logs, backup and restore, and what a service meets when it runs for long."""

import contextlib
import json
import logging
import os
import shutil
import subprocess
import sys
import threading
from dataclasses import replace

import pytest
from conftest import KEY
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from tamperlog import IntegrityError, TamperEvidentLog, verify_log
from tamperlog.backup import back_up
from tamperlog.checking import Checking
from tamperlog.cli import _secret, main
from tamperlog.files import head_path, segment_path
from tamperlog.keys import create_signing_key, load_public_key, load_signing_key
from tamperlog.logs import JsonFormatter
from tamperlog.server import MAX_BODY_BYTES, create_app

WRITE, READ = {"Authorization": f"Bearer {'w' * 32}"}, {"Authorization": f"Bearer {'r' * 32}"}
ENTRY = {"event_type": "E", "actor": "a"}


def client_for(log, **options):
    app = create_app(log, write_token="w" * 32, read_token="r" * 32, **options)
    return TestClient(app, raise_server_exceptions=False)


# ---- The server ----


def test_the_server_sees_entries_of_other_processes(log, path):
    api = client_for(log)
    entry = TamperEvidentLog.open(path, KEY).append("OTHER", "b")
    assert api.get("/head", headers=READ).json()["size"] == 6
    TamperEvidentLog.open(path, KEY).append("OTHER", "c")
    assert len(api.get("/entries", headers=READ).json()) == 7
    assert api.get(f"/entries/{entry.id}", headers=READ).json()["entry"]["actor"] == "b"
    TamperEvidentLog.open(path, KEY).append("OTHER", "d")
    assert api.get("/proofs/inclusion/7", headers=READ).status_code == 200


def test_a_large_request_is_refused_before_it_is_parsed(log):
    api = client_for(log)
    big = json.dumps({**ENTRY, "metadata": {"x": "y" * MAX_BODY_BYTES}}).encode()
    assert api.post("/entries", content=big, headers=WRITE).status_code == 413
    # The size is counted, not believed.
    chunks = (big[i : i + 65536] for i in range(0, len(big), 65536))
    assert api.post("/entries", content=chunks, headers=WRITE).status_code == 413
    # Small enough to be accepted, but every character needs six bytes on the disk.
    wide = json.dumps({**ENTRY, "metadata": {"x": "é" * 300_000}}, ensure_ascii=False).encode()
    assert api.post("/entries", content=wide, headers=WRITE).status_code == 422
    assert api.post("/entries", json=ENTRY, headers=WRITE).status_code == 201
    assert len(log) == 6


def test_health_names_what_is_wrong(log, path, monkeypatch):
    checking = Checking(log, 3600)
    api = client_for(log, background=[checking])
    assert api.get("/health").json() == {"status": "ok", "problems": []}

    genuine = path.read_bytes()
    path.write_bytes(genuine.replace(b"user-1", b"user-9"))
    # Nothing was appended, so only the regular verification notices it.
    assert api.get("/health").status_code == 200
    checking.work()
    reply = api.get("/health")
    assert reply.status_code == 503 and reply.json()["problems"] == ["checking"]
    path.write_bytes(genuine)
    checking.work()
    assert api.get("/health").status_code == 200

    path.write_bytes(genuine[:100])
    assert api.get("/health").json()["problems"] == ["log"]
    path.unlink()
    assert api.get("/health").json()["problems"] == ["log"]
    path.write_bytes(genuine)
    usage = shutil.disk_usage(path.parent)
    monkeypatch.setattr(shutil, "disk_usage", lambda _: usage._replace(free=1000))
    assert api.get("/health").json()["problems"] == ["disk space"]


def test_the_regular_verification_runs_by_itself(log, path, caplog):
    checking = Checking(log, 0.02)
    with client_for(log, background=[checking]):
        path.write_bytes(path.read_bytes().replace(b"user-1", b"user-9"))
        for _ in range(500):
            if not checking.is_healthy():
                break
            threading.Event().wait(0.01)
    assert not checking.is_healthy() and "not valid" in caplog.text
    shutil.rmtree(path.parent)
    checking.work()
    assert "cannot be verified" in caplog.text


def test_a_full_disk_is_an_answer(log, monkeypatch):
    def full(*_):
        raise OSError(28, "No space left on device")

    api = client_for(log)
    monkeypatch.setattr(os, "pwrite", full)
    reply = api.post("/entries", json=ENTRY, headers=WRITE)
    assert reply.status_code == 503 and "written" in reply.json()["detail"]
    monkeypatch.undo()
    assert api.post("/entries", json=ENTRY, headers=WRITE).status_code == 201


def test_messages_are_json_and_leave_out_the_query():
    def line(name, message, *args, exc_info=None, **extra):
        record = logging.LogRecord(name, logging.INFO, "", 0, message, args, exc_info)
        vars(record).update(extra)
        text = JsonFormatter().format(record)
        assert "\n" not in text
        return json.loads(text)

    access = ("127.0.0.1:1", "GET", "/entries?actor=alice", "1.1", 200)
    request = line("uvicorn.access", '%s - "%s %s HTTP/%s" %d', *access)
    assert request["path"] == "/entries" and request["status"] == 200
    assert "alice" not in json.dumps(request)
    assert line("tamperlog", "a\nb", why="c\nd")["why"] == "c\nd"
    try:
        raise ValueError("x")
    except ValueError:
        assert "ValueError" in line("x", "failed", exc_info=sys.exc_info())["exception"]


def test_tokens_from_files(tmp_path, monkeypatch):
    (tmp_path / "token").write_text("from a file\n")
    monkeypatch.setenv("X", "from the environment")
    assert _secret("X") == "from the environment"
    monkeypatch.setenv("X_FILE", str(tmp_path / "token"))
    assert _secret("X") == "from a file"


def test_an_auditor_can_get_read_access(log, path):
    """New files keep the mode that the administrator gave to the log."""
    for file in (path, head_path(path)):
        file.chmod(0o640)
    log.append("E", "a")
    log.rotate()
    log.append("E", "b")
    for file in (path, head_path(path), segment_path(path, 2), head_path(segment_path(path, 2))):
        assert file.stat().st_mode & 0o777 == 0o640


# ---- Backup and restore ----


WRITER = """
import sys
from tamperlog import TamperEvidentLog
log = TamperEvidentLog.open(sys.argv[1], b"k" * 32, segment_bytes=20_000)
print("ready", flush=True)
while True:
    log.append("W", "w", "x" * 100)
"""


def test_backups_of_a_log_that_is_written_and_rotated(log, path, tmp_path):
    copy = tmp_path / "backup"
    copy.mkdir()
    sizes = []
    with subprocess.Popen([sys.executable, "-c", WRITER, path], stdout=subprocess.PIPE) as writer:
        try:
            writer.stdout.readline()
            for _ in range(25):
                assert back_up(path, copy).valid
                result = verify_log(copy / path.name, key=KEY)
                assert result.valid, result.errors
                sizes.append(result.size)
            assert writer.poll() is None
        finally:
            writer.kill()
    assert sizes == sorted(sizes) and sizes[-1] > sizes[0] and result.segments > 1


def test_restore_after_the_disk_was_lost(log, path, tmp_path):
    (tmp_path / "backup").mkdir()
    log.rotate()
    log.append("E", "in the backup")
    assert back_up(path, tmp_path / "backup").valid
    anchor = log.head
    lost = log.append("E", "after the backup") and log.head
    before = {p.name for p in path.parent.glob("audit.log*")}
    for file in path.parent.glob("audit.log*"):
        file.unlink()

    for file in (tmp_path / "backup").iterdir():
        shutil.copy(file, path.parent)
    assert {p.name for p in path.parent.glob("audit.log*")} == before - {"audit.log.lock"}
    assert verify_log(path, key=KEY, anchors=[anchor]).valid
    # An anchor from after the backup shows that entries are gone.
    assert not verify_log(path, key=KEY, anchors=[lost]).valid
    restored = TamperEvidentLog.open(path, KEY)
    restored.append("RESTORED", "admin")
    assert restored.verify().valid
    assert "in the backup" in [e.actor for e in restored.entries()]


def test_a_backup_does_not_copy_unchanged_files_again(log, path, tmp_path):
    copy = tmp_path / "backup"
    copy.mkdir()
    log.rotate()
    back_up(path, copy)
    first = (copy / path.name).stat().st_ino
    log.append("E", "a")
    back_up(path, copy)
    assert (copy / path.name).stat().st_ino == first


def test_a_changed_log_never_replaces_a_good_backup(log, path, tmp_path, capsys):
    copy = tmp_path / "backup"
    copy.mkdir()
    genuine, command = path.read_bytes(), ["backup", str(path), str(copy)]
    assert main(command) == 0
    log.append("E", "a")
    for changed in (path.read_bytes().replace(b"user-1", b"user-9"), genuine[:-200], b""):
        path.write_bytes(changed)
        assert main(command) == 1
        assert (copy / path.name).read_bytes() == genuine
        assert verify_log(copy / path.name, key=KEY).valid


def test_a_backup_after_an_interrupted_write(log, path, tmp_path):
    copy = tmp_path / "backup"
    copy.mkdir()
    with open(path, "ab") as f:
        f.write(b'{"actor":"never confirmed')
    assert back_up(path, copy).notes[0].startswith("No key")
    log.append("E", "a")
    assert back_up(path, copy).valid
    assert verify_log(copy / path.name, key=KEY).size == 6


def test_a_damaged_head_does_not_reach_the_backup(log, path, tmp_path, capsys):
    copy = tmp_path / "backup"
    copy.mkdir()
    assert main(["backup", str(path), str(copy)]) == 0
    assert main(["backup", str(path), str(path.parent)]) == 2
    head_path(path).write_bytes(b"{}")
    good = (copy / path.name).read_bytes()
    assert main(["backup", str(path), str(copy)]) == 1  # like any other sign of tampering
    assert (copy / path.name).read_bytes() == good and verify_log(copy / path.name, key=KEY).valid
    (tmp_path / "empty").mkdir()
    assert main(["backup", str(path), str(tmp_path / "empty")]) == 2
    assert list((tmp_path / "empty").iterdir()) == []


@pytest.mark.parametrize("change", ["tag", "signature", "older"])
def test_a_changed_head_never_replaces_that_of_a_good_backup(path, tmp_path, change):
    """The backup may be all that is left, and nobody can make its head again without keys."""
    signing_key = Ed25519PrivateKey.generate()
    keys = {"key": KEY, "public_key": signing_key.public_key()}
    log = TamperEvidentLog.create(path, KEY, signing_key)
    log.append("E", "a")
    older = log.head
    log.append("E", "b")
    copy = tmp_path / "backup"
    copy.mkdir()
    assert back_up(path, copy).valid
    bad = {
        "tag": replace(log.head, mac="0" * 64),
        "signature": replace(log.head, signature=""),
        "older": older,
    }[change]
    head_path(path).write_bytes(bad.to_bytes())
    with contextlib.suppress(IntegrityError):
        back_up(path, copy)
    assert verify_log(copy / path.name, **keys).valid


def test_a_backup_can_check_the_log_with_a_public_key_first(path, tmp_path, capsys):
    """Without a key, a forged addition cannot be told from a genuine one."""
    create_signing_key(tmp_path / "s.pem", tmp_path / "s.pub")
    log = TamperEvidentLog.create(path, KEY, load_signing_key(tmp_path / "s.pem"))
    log.append("E", "a")
    copy = tmp_path / "backup"
    copy.mkdir()
    command = ["backup", str(path), str(copy), "--public-key", str(tmp_path / "s.pub")]
    assert main(command) == 0
    log.append("E", "b")
    head_path(path).write_bytes(replace(log.head, signature="").to_bytes())
    assert main(command) == 1
    assert "signature" in capsys.readouterr().err
    assert verify_log(copy / path.name, public_key=load_public_key(tmp_path / "s.pub")).valid
