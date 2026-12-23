import pytest
from conftest import KEY
from fastapi.testclient import TestClient

from tamperlog import TamperEvidentLog
from tamperlog.cli import main
from tamperlog.keys import load_mac_key, load_signing_key
from tamperlog.server import create_app

WRITE, READ = "w" * 32, "r" * 32


def test_command_line_from_start_to_finish(tmp_path, capsys):
    log, keys = str(tmp_path / "logs" / "a.log"), tmp_path / "keys"
    (tmp_path / "logs").mkdir()
    assert main(["init", log, "--key-dir", str(tmp_path / "logs")]) == 2
    assert main(["init", log, "--key-dir", str(keys), "--sign"]) == 0
    assert (keys / "mac.key").stat().st_mode & 0o077 == 0
    write = ["--key", str(keys / "mac.key"), "--signing-key", str(keys / "signing.pem")]
    for actor in ("alice", "bob"):
        assert (
            main(["append", log, *write, "LOGIN", actor, "--metadata", '{"ip": "10.0.0.1"}']) == 0
        )
    capsys.readouterr()
    assert main(["head", log]) == 0
    anchor = tmp_path / "anchor.json"
    anchor.write_text(capsys.readouterr().out)

    check = ["verify", log, "--anchor", str(anchor)]
    assert main([*check, "--key", str(keys / "mac.key")]) == 0
    assert main([*check, "--public-key", str(keys / "signing.pub.pem"), "--json"]) == 0
    capsys.readouterr()

    with open(log, "rb+") as f:
        f.truncate(len(f.readline()))
    assert main([*check, "--key", str(keys / "mac.key")]) == 1
    assert "NOT VALID" in capsys.readouterr().out
    assert main(["append", log, *write, "LOGIN", "eve"]) == 1
    assert main(["verify", log, "--key", str(anchor)]) == 2


def test_key_files_are_checked(tmp_path):
    for content in ("", "zz", "00" * 16):
        (tmp_path / "k").write_text(content)
        with pytest.raises(ValueError):
            load_mac_key(tmp_path / "k")


@pytest.fixture
def client(log):
    return TestClient(create_app(log, write_token=WRITE, read_token=READ))


def call(client, method, path, token=None, **kwargs):
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    if "content" in kwargs:
        # Otherwise the server does not read it as JSON and refuses it for that.
        headers["Content-Type"] = "application/json"
    return client.request(method, path, headers=headers, **kwargs)


ENTRY = {"event_type": "LOGIN", "actor": "alice"}


def test_writers_cannot_read_and_readers_cannot_write(client):
    for token in (None, "wrong", READ):
        assert call(client, "POST", "/entries", token, json=ENTRY).status_code == 401
    reads = [
        "/entries",
        "/head",
        "/verify",
        "/proofs/inclusion/0",
        "/proofs/consistency/1",
        "/entries/x",
    ]
    for path in reads:
        for token in (None, "wrong", WRITE):
            assert call(client, "GET", path, token).status_code == 401
    assert call(client, "GET", "/health").status_code == 200


def test_the_api(client):
    reply = call(client, "POST", "/entries", WRITE, json=ENTRY)
    assert reply.status_code == 201 and reply.json()["head"]["size"] == 6
    entry = reply.json()["entry"]
    assert call(client, "GET", f"/entries/{entry['id']}", READ).json() == {
        "segment": 1,
        "entry": entry,
    }
    assert len(call(client, "GET", "/entries?limit=2&offset=1", READ).json()) == 2
    assert call(client, "GET", "/verify", READ).json()["valid"] is True
    assert (
        call(client, "GET", "/proofs/inclusion/5", READ).json()["entry_hash"] == entry["entry_hash"]
    )
    assert call(client, "GET", "/proofs/consistency/3", READ).status_code == 200
    for missing in (
        "/entries/none",
        "/proofs/inclusion/99",
        "/proofs/inclusion/-1",
        "/proofs/consistency/0",
    ):
        assert call(client, "GET", missing, READ).status_code == 404
    assert call(client, "POST", "/entries", WRITE, json={"actor": "x"}).status_code == 422
    for method in ("DELETE", "PUT", "PATCH"):
        assert call(client, method, f"/entries/{entry['id']}", WRITE).status_code == 405


def test_the_running_service_notices_tampering_on_disk(client, path):
    content = path.read_bytes()
    path.write_bytes(content.replace(b"user-1", b"user-9"))
    assert call(client, "GET", "/verify", READ).json()["valid"] is False
    path.write_bytes(content[: content.index(b"\n") + 1])
    assert call(client, "GET", "/verify", READ).json()["valid"] is False
    reply = call(client, "POST", "/entries", WRITE, json=ENTRY)
    assert reply.status_code == 503 and "user" not in reply.text


def test_weak_tokens_stop_the_server(path):
    log = TamperEvidentLog.create(path, KEY)
    for write, read in (("", ""), ("short", READ), (WRITE, ""), (WRITE, WRITE)):
        with pytest.raises(ValueError):
            create_app(log, write_token=write, read_token=read)


def test_a_writer_cannot_make_the_log_unreadable(client):
    deep = '{"a":' * 300 + "1" + "}" * 300
    for metadata in ('{"x": "\\ud800"}', deep):
        body = f'{{"event_type": "E", "actor": "a", "metadata": {metadata}}}'
        reply = call(client, "POST", "/entries", WRITE, content=body)
        assert reply.status_code == 422 and ("nested" in reply.text or "Unicode" in reply.text)
    assert len(call(client, "GET", "/entries", READ).json()) == 5


def test_broken_unicode_outside_of_the_metadata_is_refused(client):
    for body in (
        '{"event_type": "E", "actor": "\\ud800"}',
        '{"event_type": "E", "actor": {"\\ud800": 1}}',
    ):
        reply = call(client, "POST", "/entries", WRITE, content=body)
        assert reply.status_code == 422 and "actor" in reply.text


def test_changed_entries_are_not_served(client, path):
    path.write_bytes(path.read_bytes().replace(b"user-1", b"user-9"))
    assert call(client, "GET", "/entries", READ).status_code == 503


def test_an_encrypted_signing_key_is_a_clear_error(tmp_path):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    (tmp_path / "k.pem").write_bytes(
        Ed25519PrivateKey.generate().private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(b"secret"),
        )
    )
    with pytest.raises(ValueError, match="password"):
        load_signing_key(tmp_path / "k.pem")


def test_a_failed_init_leaves_no_keys_behind(tmp_path, capsys):
    keys = tmp_path / "keys"
    assert main(["init", str(tmp_path / "missing" / "a.log"), "--key-dir", str(keys)]) == 2
    assert "missing" in capsys.readouterr().err
    assert not (keys / "mac.key").exists()
    (tmp_path / "logs").mkdir()
    log = str(tmp_path / "logs" / "a.log")
    assert main(["init", log, "--key-dir", str(keys)]) == 0
    assert main(["init", log, "--key-dir", str(tmp_path / "other")]) == 2
    assert not (tmp_path / "other" / "mac.key").exists()


def test_rotation_on_the_command_line(tmp_path, capsys):
    (tmp_path / "logs").mkdir()
    log, k1, k2 = str(tmp_path / "logs" / "a.log"), tmp_path / "k1", tmp_path / "k2"

    def write(keys):
        return ["--key", str(keys / "mac.key"), "--signing-key", str(keys / "signing.pem")]

    assert main(["init", log, "--key-dir", str(k1), "--sign"]) == 0
    assert main(["append", log, *write(k1), "LOGIN", "alice"]) == 0
    assert main(["rotate", log, *write(k1), "--new-key-dir", str(tmp_path / "logs")]) == 2
    assert main(["rotate", log, *write(k1), "--sign"]) == 2
    assert main(["rotate", log, *write(k1)]) == 0
    assert main(["rotate", log, *write(k1), "--new-key-dir", str(k1)]) == 2
    assert main(["rotate", log, *write(k1), "--new-key-dir", str(k2)]) == 0
    assert main(["append", log, *write(k1), "LOGIN", "bob"]) != 0
    assert main(["append", log, *write(k2), "--segment-mb", "0.0001", "LOGIN", "bob"]) == 0
    assert main(["append", log, *write(k2), "--segment-mb", "0.0001", "LOGIN", "eve"]) == 0

    capsys.readouterr()
    anchors = tmp_path / "anchors.jsonl"
    for number in ("1", "2", "3", "4"):
        assert main(["head", log, "--segment", number]) == 0
    assert main(["head", log]) == 0
    anchors.write_text(capsys.readouterr().out)
    check = ["verify", log, "--anchor", str(anchors)]
    new, old = str(k2 / "mac.key"), str(k1 / "mac.key")
    assert main([*check, "--key", new, "--old-key", old]) == 0
    assert "in 4 segments" in capsys.readouterr().out
    public = ["--public-key", str(k2 / "signing.pub.pem")]
    assert main([*check, *public, "--old-public-key", str(k1 / "signing.pub.pem")]) == 0
    assert main([*check, "--key", old]) == 1
    assert main(["verify", log, "--key", new, "--first-segment", "3"]) == 0
    assert main(["verify", log, "--key", new, "--old-key", old, "--first-segment", "3"]) == 1


def test_the_api_after_a_rotation(log, client):
    first = call(client, "GET", "/entries?limit=1", READ).json()[0]
    log.rotate()
    reply = call(client, "POST", "/entries", WRITE, json=ENTRY).json()
    assert reply["segment"] == 2 and reply["head"]["size"] == 2
    found = call(client, "GET", f"/entries/{first['id']}", READ).json()
    assert found == {"segment": 1, "entry": first}
    assert len(call(client, "GET", "/entries", READ).json()) == 5 + 1 + 2
    assert len(call(client, "GET", "/entries?segment=2", READ).json()) == 2
    proof = call(client, "GET", "/proofs/inclusion/0?segment=1", READ).json()
    assert proof["entry_hash"] == first["entry_hash"] and proof["head"]["size"] == 6
    for missing in ("/entries?segment=3", "/proofs/inclusion/0?segment=0"):
        assert call(client, "GET", missing, READ).status_code == 404
    assert call(client, "GET", "/proofs/consistency/1?segment=9", READ).status_code == 404
    assert call(client, "GET", "/verify", READ).json()["segments"] == 2


def test_a_server_with_old_keys_stops_writing(log, client, path):
    TamperEvidentLog.open(path, KEY).rotate(b"n" * 32)
    reply = call(client, "POST", "/entries", WRITE, json=ENTRY)
    assert reply.status_code == 503 and "keys were changed" in reply.text


def test_other_kinds_of_keys_are_refused(tmp_path):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

    from tamperlog.keys import load_public_key

    other = X25519PrivateKey.generate()
    pem = serialization.Encoding.PEM
    (tmp_path / "private").write_bytes(
        other.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    (tmp_path / "public").write_bytes(
        other.public_key().public_bytes(pem, serialization.PublicFormat.SubjectPublicKeyInfo)
    )
    for load, file in ((load_signing_key, "private"), (load_public_key, "public")):
        with pytest.raises(ValueError, match="not an Ed25519"):
            load(tmp_path / file)
