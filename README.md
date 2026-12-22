# tamperlog

An append-only audit log for Python. If anyone without the key changes, removes, reorders or inserts an entry, verification fails. To notice that the whole log was put back to an earlier state, you also need [a copy of a head stored elsewhere](#what-it-detects).

[![CI](https://github.com/Mrutyunjaya98Gouda/Tamper-Evident-Logging-System/actions/workflows/ci.yml/badge.svg)](https://github.com/Mrutyunjaya98Gouda/Tamper-Evident-Logging-System/actions/workflows/ci.yml)

The core has no dependencies. It runs on Linux and Intel Macs with Python 3.11 or later. It has not been tested on Apple silicon.

## Try it

```bash
git clone https://github.com/Mrutyunjaya98Gouda/Tamper-Evident-Logging-System.git
cd Tamper-Evident-Logging-System
python3 -m venv .venv && . .venv/bin/activate
pip install '.[signing]'
mkdir -p logs
tamperlog init logs/audit.log --key-dir ~/.tamperlog --sign
tamperlog append logs/audit.log --key ~/.tamperlog/mac.key --signing-key ~/.tamperlog/signing.pem \
    LOGIN alice "Signed in" --metadata '{"ip": "10.0.0.1"}'
tamperlog verify logs/audit.log --key ~/.tamperlog/mac.key
```

Now delete the last line of `logs/audit.log` and verify again. It reports that entries were removed from the end, and the exit status is 1.

From Python:

```python
from tamperlog import TamperEvidentLog
from tamperlog.keys import load_mac_key

log = TamperEvidentLog.open("logs/audit.log", load_mac_key("/path/to/mac.key"))
log.append("PAYMENT", "alice", "Paid invoice 42", {"amount": "10.00"})
assert log.verify().valid
```

If the log was created with `--sign`, pass the signing key to `open` as well. Otherwise the new head has no signature.

## What it detects

| Attack on the files | Detected with |
|---|---|
| Change, insert, reorder or remove entries in the middle | MAC key or public key |
| Remove the newest entries | MAC key or public key |
| Hide text from the hash, for example with duplicate JSON keys | Any verification |
| Swap in entries from another log with the same key | MAC key or public key |
| Restore an older copy of the log **and** its head | An anchor, or the process that is still running |
| Delete the log and start a new one | An anchor |

**An anchor is a head that you stored somewhere else.** Without one, nothing on the same disk can prove that the files were not rolled back together. Save one regularly to a place that the log's machine cannot change:

```bash
tamperlog head logs/audit.log | ssh backup 'cat > anchors/$(date +%s).json'
tamperlog verify logs/audit.log --key ~/.tamperlog/mac.key --anchor anchors/1766430000.json
```

### What it does not do

- **It does not prevent tampering.** It makes tampering visible.
- **It cannot protect against a stolen MAC key.** Whoever has the key can write a new, valid history after the last anchor. Anyone who can write to the log has this key, so keep signing and writing on a separate machine if that matters to you.
- **It does not hide entries.** The log is plain JSON.
- **It does not prove when something happened.** Timestamps come from the machine's clock.
- **It has had no independent security review.**

## How it works

- Every entry holds the SHA-256 of the entry before it and an HMAC-SHA256 tag.
- A signed **head** records the number of entries and the root of an [RFC 9162](https://www.rfc-editor.org/rfc/rfc9162#section-2.1) Merkle tree. It is replaced after every entry.
- The head can also carry an Ed25519 signature. An auditor can then verify the whole log with the public key, and cannot write to it.
- `append` returns only when both the entry and the head are on disk. An interrupted write is repaired on the next start.
- A file lock lets several processes on one machine write to the same log. Do not use it on a network drive.
- Entries are compared with their hash when they are read. A running process never returns an entry that was changed on disk.

The file format is described in [docs/FORMAT.md](docs/FORMAT.md), with test vectors for other implementations.

## REST API

```bash
pip install '.[server]'
export TAMPERLOG_WRITE_TOKEN=$(openssl rand -hex 32) TAMPERLOG_READ_TOKEN=$(openssl rand -hex 32)
tamperlog serve logs/audit.log --key ~/.tamperlog/mac.key --signing-key ~/.tamperlog/signing.pem
```

| Request | Token | Result |
|---|---|---|
| `POST /entries` | write | Adds an entry. The reply contains the new head as a receipt |
| `GET /entries`, `GET /entries/{id}` | read | Entries, with `event_type`, `actor`, `offset` and `limit` filters |
| `GET /verify` | read | Checks the files on disk |
| `GET /head` | read | The current head |
| `GET /proofs/inclusion/{seq}`, `GET /proofs/consistency/{old_size}` | read | Merkle proofs |

The server listens on `127.0.0.1`. To offer it to other machines, put it behind a reverse proxy with TLS.

## Speed

On a 4-core cloud machine (Xeon at 2.1 GHz, ext4), `benchmarks/bench.py 20000` measured about 650 appends a second, each one flushed to disk, and about 24,000 verified entries a second. Your numbers depend mostly on the disk.

Memory use is about 240 bytes for each entry, for proofs and lookups.

## Development

```bash
pip install -e '.[dev]'
pytest
ruff check . && ruff format --check .
```

The tests cover the published Certificate Transparency vectors, random single-byte changes, writers that are killed halfway, four processes writing at once, and an audit during writes. A second implementation of [the file format](docs/FORMAT.md) checks the files without using the package.

**Version 1 logs cannot be read by version 2.** See [CHANGELOG.md](CHANGELOG.md).

## License

[Apache-2.0](LICENSE)
