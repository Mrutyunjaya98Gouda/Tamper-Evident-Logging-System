# Changelog

## Unreleased

### Fixed
- The server and the witness answer 422 instead of 500 to a request with half of a Unicode surrogate pair outside of the metadata. Nothing was written in either case.

## 2.0.0 (23 December 2026)

The project is now an installable package, `tamperlog`. The file format and the API are new, and version 1 logs cannot be read.

### Fixed
- Removing the newest entries is detected. Version 1 reported such a log as valid.
- Verification reads the file. Version 1 checked its own memory, so a running service missed every change on disk.
- A damaged line is an error. Version 1 skipped it.
- Reads and writes over REST need a token, and the server listens on this machine only.
- The key is no longer stored beside the log.
- Several processes can write to one log. Version 1 corrupted the chain.
- An entry stays out of memory if the disk write fails.
- An entry that was changed on disk is refused when it is read, not only when the log is verified.
- A signed log cannot be opened for writing without its signing key.
- The server sees entries that other processes wrote, and refuses requests over 1 MB.
- The Merkle tree follows RFC 9162. Version 1 allowed different logs with the same root.

### Added
- Signed heads, anchors, consistency proofs, optional Ed25519 signatures, and a command line tool.
- A witness on another machine, and anchoring by command or in the background of the server.
- `tamperlog backup`, systemd units, JSON messages, regular verification in the server, and a health check that notices a broken log.
- Rotation: `tamperlog rotate` finishes a file and continues in a new one, with new keys if you want. `--segment-mb` does it by size.
- Test vectors for the file format in `docs/vectors`.

### Fixed before the release, by a separate review
None of this was ever in a released version.
- With the MAC key and an old signed head, somebody could write the later part of a signed log again. A verifier with both keys accepted it, and the next writer signed it. A thief of the newest keys could shorten older files in the same way.
- Ctrl-C during a rotation could leave a log that counted as tampered with.
- A changed head could replace the good one in a backup. `tamperlog backup` now takes `--public-key` or `--key`.

### Removed
- The documentation described Ed25519 signatures and a write-ahead log that did not exist. Signatures now do. There is no write-ahead log.
