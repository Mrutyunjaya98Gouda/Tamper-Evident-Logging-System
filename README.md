# tamperlog

An append-only audit log for Python. If anyone without the key changes, removes, reorders or inserts an entry, verification fails. To notice that the whole log was put back to an earlier state, you also need [a copy of a head stored elsewhere](#what-it-detects).

[![CI](https://github.com/Mrutyunjaya98Gouda/Tamper-Evident-Logging-System/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Mrutyunjaya98Gouda/Tamper-Evident-Logging-System/actions/workflows/ci.yml?query=branch%3Amain)
[![Release](https://img.shields.io/github/v/release/Mrutyunjaya98Gouda/Tamper-Evident-Logging-System?include_prereleases)](https://github.com/Mrutyunjaya98Gouda/Tamper-Evident-Logging-System/releases)
[![Licence: Apache-2.0](https://img.shields.io/badge/licence-Apache--2.0-blue)](LICENSE)

**State: production-ready** by the project's own [twelve gates](docs/READINESS.md), which link to the evidence. There has been **no independent security review**, and nobody is known to use it yet. The newest version is [2.0.0](https://github.com/Mrutyunjaya98Gouda/Tamper-Evident-Logging-System/releases/tag/v2.0.0).

The core has no dependencies. It needs Python 3.11 or later, and is tested on Linux and on Macs with Intel. Macs with Apple silicon are [not proven yet](docs/READINESS.md#not-tested).

This is version 2.0.0 after somebody deleted the newest of two entries:

```console
$ tamperlog verify logs/audit.log --key ~/.tamperlog/mac.key
VALID: 2 entries, root dac0f01f1d0699a4b4f23e8e5a732bcfd36390d46cb390ce935f8b6377a0564a
  note: No anchor was given, so a rollback of the log and its head is not covered.
$ sed -i '$d' logs/audit.log
$ tamperlog verify logs/audit.log --key ~/.tamperlog/mac.key
NOT VALID: 1 entries, root 08aa062d2e7524961487432d3ff44e7c6736e19b8812912dc25e29b21ae32aa0
  error: The log has 1 entries but the head records 2. Entries were removed from the end.
  note: No anchor was given, so a rollback of the log and its head is not covered.
```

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

To install the released version instead of the newest code:

```bash
pip install 'tamperlog[signing] @ https://github.com/Mrutyunjaya98Gouda/Tamper-Evident-Logging-System/releases/download/v2.0.0/tamperlog-2.0.0-py3-none-any.whl'
```

[Checking a release](docs/OPERATIONS.md#checking-a-release) shows how to check where that file comes from. This project is not on PyPI. The package `tamperlog` there belongs to somebody else.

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

## How it works

```mermaid
flowchart LR
    append[append] --> entry["Entry: hash of the entry before it, HMAC tag"]
    entry --> tree[Merkle tree over all entries]
    tree --> head["Head: size and root, HMAC tag, Ed25519 signature"]
    head -- every minute --> witness[(Witness on a second machine)]
    head -- rotation --> next["Next segment, perhaps with new keys. Names the last root"]
```

- Every entry holds the SHA-256 of the entry before it and an HMAC-SHA256 tag.
- A signed **head** records the number of entries and the root of an [RFC 9162](https://www.rfc-editor.org/rfc/rfc9162#section-2.1) Merkle tree. It is replaced after every entry.
- The head can also carry an Ed25519 signature. An auditor can then verify the whole log with the public key, and cannot write to it.
- `append` returns only when both the entry and the head are on disk. An interrupted write is repaired on the next start.
- In a signed log, nothing counts that the signature does not cover, even with a valid HMAC tag.
- A file lock lets several processes on one machine write to the same log. Do not use it on a network drive.
- Entries are compared with their hash when they are read. A running process never returns an entry that was changed on disk.

The file format is described in [docs/FORMAT.md](docs/FORMAT.md), with test vectors for other implementations.

## What it detects

| Attack on the files | Detected with |
|---|---|
| Change, insert, reorder or remove entries in the middle | MAC key or public key |
| Remove the newest entries | MAC key or public key |
| Hide text from the hash, for example with duplicate JSON keys | Any verification |
| Swap in entries from another log with the same key | MAC key or public key |
| Restore an older copy of the log **and** its head | An anchor, or the process that is still running |
| Delete the log and start a new one | An anchor |
| Remove, exchange or shorten files of a [rotated](#rotation) log | MAC key or public key |
| Rewrite old files with stolen current keys | The old MAC keys or old public keys |

**An anchor is a head that you stored somewhere else.** Without one, nothing on the same disk can prove that the files were not rolled back together. There are two ways to store them, and both need a machine that the log's machine cannot change:

- [A witness](#a-witness) does it by itself, and refuses a log that was rolled back.
- Without a witness, copy the head regularly, for example with `cron`:

```bash
tamperlog head logs/audit.log | ssh backup 'cat >> anchors.jsonl'
tamperlog verify logs/audit.log --key ~/.tamperlog/mac.key --anchor anchors.jsonl
```

## Evidence

| Claim | Where it is tested |
|---|---|
| Any changed byte is noticed, and so are removed entries | [test_tampering.py](tests/test_tampering.py) |
| In a signed log, the MAC key alone is not enough to forge entries | [test_partial_thieves.py](tests/test_partial_thieves.py) |
| A power cut or a killed writer loses no confirmed entry | [test_power_cut.py](tests/test_power_cut.py), simulated |
| Other programs can read the format | [Format](docs/FORMAT.md) with [test vectors](docs/vectors) |
| The commands under "Try it" work as written | [readme.sh](tests/scripts/readme.sh), in CI |

The [threat model](docs/THREAT_MODEL.md) names the test for each attacker, and [READINESS.md](docs/READINESS.md#not-tested) what was not tested.

## What it does not do

- **It does not prevent tampering.** It makes tampering visible.
- **It cannot protect against a stolen MAC key.** Whoever has the key can write a new, valid history after the last anchor or the last [change of keys](#rotation). Anyone who can write to the log has this key, so keep signing and writing on a separate machine if that matters to you.
- **It does not hide entries.** The log is plain JSON.
- **It does not prove when something happened.** Timestamps come from the machine's clock.

The [threat model](docs/THREAT_MODEL.md) names each attacker, what they can do, and the test for it. [Compared with other tools](docs/COMPARISON.md) says when to use something else.

## Rotation

A log can continue in a new file, for example when it gets large. The old file is then never written again, and you can archive it.

```bash
tamperlog rotate logs/audit.log --key ~/.tamperlog/mac.key --signing-key ~/.tamperlog/signing.pem \
    --new-key-dir ~/.tamperlog-2
tamperlog verify logs/audit.log --key ~/.tamperlog-2/mac.key --old-key ~/.tamperlog/mac.key
```

- Without `--new-key-dir`, the keys stay the same. `append` and `serve` can also rotate by themselves: `--segment-mb 100`.
- **Change the keys to protect the past.** Move the old `mac.key` to the machine that verifies, and delete the old `signing.pem`. Whoever takes over the log's machine later cannot rewrite the older files without being noticed by somebody who has the old `mac.key` or the old `signing.pub.pem`.
- `verify` checks all files as one log. If you moved the oldest ones to an archive, name the first one that should be there: `--first-segment 3`.
- Restart programs that write to the log after a change of keys. Until then, they refuse to write.

## A witness

A witness is a small service on a second machine. It keeps the heads of a log, and accepts a new one only with a Merkle proof that the log grew since the last one. It never sees your entries. Install it there with `pip install '.[server]'`, and give both machines the same `TAMPERLOG_WITNESS_TOKEN`.

```bash
# on the second machine, behind a reverse proxy with TLS
mkdir -p heads
tamperlog witness heads --name audit

# on the machine with the log: once, or in the background of the server
tamperlog anchor logs/audit.log --key ~/.tamperlog/mac.key --signing-key ~/.tamperlog/signing.pem \
    --witness https://witness.example --name audit
tamperlog serve logs/audit.log --key ~/.tamperlog/mac.key --signing-key ~/.tamperlog/signing.pem \
    --witness https://witness.example --name audit --anchor-seconds 60
```

If the log was rolled back, replaced or rewritten, `tamperlog anchor` ends with status 1, and the server reports it in its log. `heads/audit.jsonl` on the second machine is a file for `tamperlog verify --anchor`. It also has the time at which the witness got each head, by its own clock.

- Entries after the last anchor are not protected. That is at most `--anchor-seconds`, if the witness can be reached. The log goes on without it.
- The first head is taken on trust, so start the witness together with the log.
- Whoever steals the token can send false heads. The real log is then refused, which you notice. False heads never make a changed log valid, because `verify` also checks them with your key.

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

After a rotation, `GET /entries` starts with the oldest file. It and the proofs accept `segment`, and proofs are about the newest segment without it.

The server listens on `127.0.0.1`. To offer it to other machines, put it behind a reverse proxy with TLS. It verifies the whole log every hour, and `GET /health` reports a damaged log, a refusal by the witness, and a disk that is almost full.

[docs/OPERATIONS.md](docs/OPERATIONS.md) has the set-up with systemd, all settings, backup and restore, changing keys, and troubleshooting.

## Speed

Measured on a cloud machine with 4 CPUs (Xeon at 2.8 GHz, ext4, Python 3.13) with `benchmarks/bench.py` and `benchmarks/load.py`. Your numbers depend mostly on the disk.

| | |
|---|---|
| Append, each one flushed to disk | 740 entries a second |
| Append over REST | 300 a second with 1, 8 or 64 clients. With 64 clients, the median answer takes 0.2 s |
| REST with 400 clients | Above 256 connections, the server refuses with 503. No confirmed entry was lost |
| Verify | 17,000 entries a second |
| Open a segment of 100,000 entries | 5 s |
| Make a proof in it | 0.13 s |

An entry like the ones in the benchmark needs about 420 bytes on the disk and about 300 to 440 bytes of memory while its segment is the current one. Opening a log reads only the current segment, so [rotation](#rotation) limits memory and start time.

## Development

```bash
./check.sh
```

The tests cover the published Certificate Transparency vectors, random single-byte changes, writers that are killed halfway, power cuts sector by sector (simulated), four processes writing and rotating at once, a rotation that stops before every single change to the disk, forgeries with stolen keys, and an audit during writes. A second implementation of [the file format](docs/FORMAT.md) checks the files without using the package. CI also fills a real file system, runs the services under systemd, and fuzzes the parser, the verifier and the witness guided by coverage.

**Version 1 logs cannot be read by version 2.** See [CHANGELOG.md](CHANGELOG.md).

See [CONTRIBUTING.md](CONTRIBUTING.md), and [SECURITY.md](SECURITY.md) for reports of vulnerabilities.

## Documents

[Operations](docs/OPERATIONS.md) · [Threat model](docs/THREAT_MODEL.md) · [Format](docs/FORMAT.md) · [Readiness](docs/READINESS.md) · [Comparison](docs/COMPARISON.md) · [Decisions](docs/DECISIONS.md) · [Changes](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Report a vulnerability](SECURITY.md)

## License

[Apache-2.0](LICENSE)
