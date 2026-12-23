"""Anchoring to a second machine: a real witness on a local port, and attacks on both sides."""

import json
import logging
import socket
import threading
import time
from dataclasses import replace

import pytest
import uvicorn
from conftest import KEY
from fastapi.testclient import TestClient

from tamperlog import TamperEvidentLog, verify_log
from tamperlog.anchor import Anchoring, AnchorRefused, Witness
from tamperlog.cli import main
from tamperlog.files import head_path, segment_path
from tamperlog.records import Head, canonical, read_heads
from tamperlog.server import create_app
from tamperlog.witness import HeadStore, create_witness

TOKEN = "t" * 32


class Running:
    """A witness that listens on a free port, and can be stopped and started again."""

    def __init__(self, directory):
        self.directory = directory
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        self.url = f"http://127.0.0.1:{self.port}"

    def start(self):
        self.app = create_witness(self.directory, ["audit"], TOKEN)
        config = uvicorn.Config(self.app, port=self.port, log_level="warning")
        self.server = uvicorn.Server(config)
        self.thread = threading.Thread(target=self.server.run)
        self.thread.start()
        while not self.server.started:
            time.sleep(0.01)

    def stop(self):
        self.server.should_exit = True
        self.thread.join()
        self.app.state.close()

    @property
    def heads(self):
        return list(read_heads((self.directory / "audit.jsonl").read_bytes()))


@pytest.fixture
def running(tmp_path):
    (tmp_path / "witness").mkdir()
    witness = Running(tmp_path / "witness")
    witness.start()
    yield witness
    if witness.thread.is_alive():
        witness.stop()


@pytest.fixture
def client(running):
    return Witness(running.url, "audit", TOKEN)


def files(path):
    names = [p for p in path.parent.iterdir() if p.is_file() and not p.name.endswith(".lock")]
    return {p: p.read_bytes() for p in names}


def test_the_witness_follows_the_log_and_its_rotations(log, path, client, running):
    client.anchor(log)
    client.anchor(log)  # nothing new
    log.append("E", "a")
    client.anchor(log)
    log.rotate()
    log.append("E", "b")
    log.rotate(b"2" * 32)
    log.append("E", "c")
    head = client.anchor(log)
    assert head == log.head
    # After the first two: the end of segment 1, the end of segment 2, and now.
    assert [h.size for h in running.heads] == [5, 6, 7, 3, 2]
    running.stop()
    running.start()
    log.append("E", "d")
    client.anchor(log)
    assert running.heads[-1] == log.head
    keys = {"key": b"2" * 32, "old_keys": [KEY]}
    assert verify_log(path, anchors=running.heads, **keys).valid


def test_a_log_that_starts_empty(path, client, running):
    log = TamperEvidentLog.create(path, KEY)
    client.anchor(log)
    log.append("E", "a")
    client.anchor(log)
    assert [h.size for h in running.heads] == [0, 1]


@pytest.mark.parametrize("rotate", [False, True])
def test_a_rollback_is_refused_and_can_be_proven(log, path, client, running, rotate):
    client.anchor(log)
    old = files(path)
    if rotate:
        log.rotate()
    log.append("ALERT", "ids", "Intrusion detected")
    client.anchor(log)
    for file in files(path):
        file.unlink()
    for file, data in old.items():
        file.write_bytes(data)
    rolled_back = TamperEvidentLog.open(path, KEY)
    # The files alone are a true earlier state, so only the witness can tell.
    assert verify_log(path, key=KEY).valid
    with pytest.raises(AnchorRefused):
        client.anchor(rolled_back)
    assert not verify_log(path, key=KEY, anchors=running.heads).valid
    # Also after the thief went on writing, past the size that the witness knows.
    for _ in range(9):
        rolled_back.append("E", "nothing happened")
    with pytest.raises(AnchorRefused):
        client.anchor(rolled_back)
    assert running.heads[-1].size == (2 if rotate else 6)


def test_a_new_log_under_the_same_name_is_refused(log, path, client):
    client.anchor(log)
    for file in files(path):
        file.unlink()
    with pytest.raises(AnchorRefused, match="not here"):
        client.anchor(TamperEvidentLog.create(path, KEY))


def test_a_rewritten_older_segment_is_refused(log, path, client, running):
    """Somebody with all current keys writes the history again."""
    client.anchor(log)
    for file in files(path):
        file.unlink()
    forged = TamperEvidentLog.create(path, KEY)
    forged.append("LOGIN", "somebody else")
    forged.rotate()
    forged.append("E", "x")
    head, proof = forged.head, forged.inclusion_proof(0)
    api = TestClient(running.app)
    auth = {"Authorization": f"Bearer {TOKEN}"}
    body = {"head": head.to_dict(), "proof": proof["proof"]}
    for opening in (None, forged.entry(0).to_dict(), forged.entry(1).to_dict(), {"x": 1}):
        reply = api.post("/logs/audit/heads", json={**body, "opening": opening}, headers=auth)
        assert reply.status_code == 409
    assert running.heads == [log.head]


def test_wrong_proofs_are_refused(log, client, running):
    client.anchor(log)
    log.append("E", "a")
    api, auth = TestClient(running.app), {"Authorization": f"Bearer {TOKEN}"}
    good = log.consistency_proof(5)
    same_size = replace(log.head, size=5, root="0" * 64).to_dict()
    for head, proof in (
        (good["head"], []),
        (good["head"], good["proof"][:-1]),
        (good["head"], ["zz"]),
        (good["head"], ["00"] * 64),
        (same_size, []),
        ({**good["head"], "size": 7}, good["proof"]),
    ):
        reply = api.post("/logs/audit/heads", json={"head": head, "proof": proof}, headers=auth)
        assert reply.status_code == 409, (head, proof)
    for head in ({}, {**good["head"], "size": -1}, {**good["head"], "extra": 1}):
        reply = api.post("/logs/audit/heads", json={"head": head}, headers=auth)
        assert reply.status_code == 422
    reply = api.post(
        "/logs/audit/heads",
        content='{"head": "\\ud800"}',
        headers=auth | {"Content-Type": "application/json"},
    )
    assert reply.status_code == 422
    assert len(running.heads) == 1


def test_access_to_the_witness(running, log):
    api = TestClient(running.app)
    paths = [("GET", "head"), ("GET", "heads"), ("POST", "heads")]
    for method, path in paths:
        for auth in ({}, {"Authorization": "Bearer wrong"}, {"Authorization": f"bearer {TOKEN}"}):
            reply = api.request(method, f"/logs/audit/{path}", headers=auth, json={"head": {}})
            assert reply.status_code == 401
        good = {"Authorization": f"Bearer {TOKEN}"}
        reply = api.request(method, f"/logs/other/{path}", headers=good, json={"head": {}})
        assert reply.status_code == 404
    body = b"x" * 70_000
    assert api.post("/logs/audit/heads", headers=good, content=body).status_code == 413
    assert api.get("/health").json() == {"status": "ok"}


def test_the_token_is_not_sent_in_the_clear_or_to_strangers(running, tmp_path):
    for url in ("http://witness.example", "ftp://localhost", "witness.example"):
        with pytest.raises(ValueError, match="https"):
            Witness(url, "audit", TOKEN)
    for name, token in (("../x", TOKEN), ("audit", "")):
        with pytest.raises(ValueError):
            Witness(running.url, name, token)

    seen = []

    async def redirecting(scope, receive, send):
        seen.append(scope["path"])
        location = (b"location", f"{running.url}/stolen".encode())
        await send({"type": "http.response.start", "status": 302, "headers": [location]})
        await send({"type": "http.response.body", "body": b""})

    other = Running(tmp_path)
    server = uvicorn.Server(uvicorn.Config(redirecting, port=other.port, lifespan="off"))
    thread = threading.Thread(target=server.run)
    thread.start()
    while not server.started:
        time.sleep(0.01)
    try:
        with pytest.raises(OSError, match="302"):
            Witness(other.url, "audit", TOKEN)._call("/head")
    finally:
        server.should_exit = True
        thread.join()
    assert seen == ["/logs/audit/head"]


def test_wrong_settings_stop_the_witness(tmp_path):
    for names, token in ((["audit"], "short"), ([], TOKEN), (["../x"], TOKEN), (["A"], TOKEN)):
        with pytest.raises(ValueError):
            create_witness(tmp_path, names, token)
    app = create_witness(tmp_path, ["audit"], TOKEN)
    with pytest.raises(ValueError, match="Another"):
        create_witness(tmp_path, ["audit"], TOKEN)
    app.state.close()


def test_the_store_after_a_power_cut_and_with_damage(tmp_path, log):
    file = tmp_path / "a.jsonl"
    store = HeadStore(file)
    store.add(log.head, [], None)
    store.close()
    whole = file.read_bytes()
    file.write_bytes(whole + b'{"head":{"last')
    store = HeadStore(file)
    assert store.latest == log.head and file.read_bytes() == whole
    store.close()
    file.write_bytes(whole.replace(b'"size":5', b'"size":x') + whole)
    with pytest.raises(ValueError, match="line 1"):
        HeadStore(file)


def test_a_full_disk_at_the_witness(tmp_path, log, monkeypatch):
    store = HeadStore(tmp_path / "a.jsonl")
    old, head = log.head, log.append("E", "a") and log.head
    store.add(old, [], None)
    before = store.path.read_bytes()
    import os

    real = os.write
    monkeypatch.setattr(os, "write", lambda fd, data: real(fd, data[:9]))
    proof = log.consistency_proof(5)["proof"]
    with pytest.raises(OSError):
        store.add(head, proof, None)
    monkeypatch.undo()
    assert store.path.read_bytes() == before and store.latest == old
    store.add(head, proof, None)
    assert store.latest == head
    store.close()


def wait_for(condition):
    for _ in range(500):
        if condition():
            return
        time.sleep(0.01)
    raise AssertionError("timed out")


def test_anchoring_in_the_background(log, path, running, client, caplog):
    anchoring = Anchoring(log, client, 0.05)
    app = create_app(log, write_token="w" * 32, read_token="r" * 32, background=[anchoring])
    with TestClient(app) as api:
        write = {"Authorization": f"Bearer {'w' * 32}"}

        def post():
            entry = {"event_type": "E", "actor": "a"}
            assert api.post("/entries", json=entry, headers=write).status_code == 201

        post()
        wait_for(lambda: running.heads and running.heads[-1].size == 6)
        # The witness is away. The log goes on, and catches up later.
        running.stop()
        wait_for(lambda: "anchoring failed" in caplog.text)
        post()
        assert not anchoring.refused
        running.start()
        wait_for(lambda: running.heads[-1].size == 7)
        assert anchoring.is_healthy()
        post()
    assert running.heads[-1].size == 8  # a normal stop anchors the rest

    with open(running.directory / "audit.jsonl", "ab") as f:
        forged = replace(log.head, size=99, root="0" * 64)
        f.write(canonical(forged.to_dict()) + b"\n")
    running.stop()
    running.start()
    with caplog.at_level(logging.CRITICAL):
        again = Anchoring(log, client, 0.05)
        again.start()
        wait_for(lambda: again.refused)
        again.stop(10)
    assert "another history" in caplog.text and not again.is_healthy()
    with pytest.raises(ValueError):
        Anchoring(log, client, 0)


def test_the_command_line(log, path, running, tmp_path, monkeypatch, capsys):
    (tmp_path / "key").write_text(KEY.hex())
    command = ["anchor", str(path), "--key", str(tmp_path / "key"), "--name", "audit"]
    command += ["--witness", running.url]
    monkeypatch.delenv("TAMPERLOG_WITNESS_TOKEN", raising=False)
    assert main(command) == 2
    monkeypatch.setenv("TAMPERLOG_WITNESS_TOKEN", "wrong")
    assert main(command) == 2 and "401" in capsys.readouterr().err
    monkeypatch.setenv("TAMPERLOG_WITNESS_TOKEN", TOKEN)
    assert main(command) == 0
    anchors = str(running.directory / "audit.jsonl")
    check = ["verify", str(path), "--key", str(tmp_path / "key"), "--anchor", anchors]
    assert main(check) == 0
    # The log was put back to a state from before.
    genuine = path.read_bytes().splitlines(keepends=True)
    for file in files(path):
        if file.name.startswith("audit.log"):
            file.unlink()
    short = TamperEvidentLog.create(path, KEY)
    short.append("E", "a")
    assert main(command) == 1 and main(check) == 1
    assert len(genuine) == 5 and not segment_path(path, 2).exists() and head_path(path).exists()


def test_heads_can_be_read_from_both_kinds_of_files(log):
    plain = canonical(log.head.to_dict())
    stored = canonical({"head": log.head.to_dict(), "received_ns": 1})
    assert list(read_heads(plain + b"\n" + stored + b"\n")) == [log.head, log.head]
    for bad in (b"[]", b"{}", b"x", json.dumps(log.head.to_dict()).encode(), b"[" * 100_000):
        with pytest.raises(ValueError, match="line 2"):
            list(read_heads(plain + b"\n" + bad))
    assert Head.from_bytes(plain) == log.head
