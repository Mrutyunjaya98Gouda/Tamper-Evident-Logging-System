"""Checks a log on disk. Nothing here trusts a running process or writes anything."""

import fcntl
import hmac
import os
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

from .keys import signature_is_valid
from .merkle import RootBuilder, leaf_hash
from .records import Entry, FormatError, Head, genesis_hash

MAX_LINE_BYTES = 1024 * 1024
MAX_ERRORS = 100

INTERRUPTED = (
    "The last line is incomplete. A write was interrupted before it was "
    "confirmed, and the next write removes it."
)


@dataclass
class VerificationResult:
    size: int = 0
    root: str = ""
    errors: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    first_bad_seq: int | None = None
    authenticated: bool = False  # a MAC key or a public key was used

    @property
    def valid(self) -> bool:
        return not self.errors

    def _add(self, message: str, seq: int | None = None) -> None:
        if seq is not None and self.first_bad_seq is None:
            self.first_bad_seq = seq
        if len(self.errors) < MAX_ERRORS:
            self.errors.append(message)


def head_path(log_path: str | os.PathLike[str]) -> Path:
    return Path(f"{os.fspath(log_path)}.head")


@contextmanager
def _writers_paused(path: str | os.PathLike[str]) -> Iterator[None]:
    """Keep a head and the entries it covers together while a log is in use.

    Nothing is created: a copy of a log has no lock file and no writers.
    """
    try:
        fd = os.open(f"{os.fspath(path)}.lock", os.O_RDONLY)
    except OSError:
        yield
        return
    try:
        fcntl.flock(fd, fcntl.LOCK_SH)
        yield
    finally:
        os.close(fd)


def verify_log(
    path: str | os.PathLike[str],
    *,
    key: bytes | None = None,
    public_key=None,
    anchors: Iterable[Head] = (),
    end_offset: int | None = None,
    head: Head | None = None,
) -> VerificationResult:
    """Read the whole log and check it.

    ``key`` checks every entry and the head. ``public_key`` checks the head's
    Ed25519 signature, which commits to every entry, so an outside party can
    verify a log without being able to write to it. ``anchors`` are heads that
    were stored somewhere else earlier. They reveal a log that was rolled back
    together with its head.
    """
    result = VerificationResult(authenticated=key is not None or public_key is not None)
    if not result.authenticated:
        result.notes.append("No key was given, so only internal consistency was checked.")

    if head is None:
        with _writers_paused(path):
            try:
                head = Head.from_bytes(head_path(path).read_bytes())
            except FileNotFoundError:
                result._add("The head file is missing.")
            except FormatError as e:
                result._add(f"The head file is damaged: {e}.")
            if end_offset is None and os.path.exists(path):
                end_offset = os.stat(path).st_size
    if head is not None:
        if key is not None and not hmac.compare_digest(head.mac, head.compute_mac(key)):
            result._add("The head's authentication tag is wrong.")
        if public_key is not None and not signature_is_valid(
            public_key, head.signature, head.signed_bytes()
        ):
            result._add("The head's signature is missing or wrong.")

    # Roots to compare on the way, by size.
    expected: dict[int, list[tuple[str, str]]] = {}
    for anchor in anchors:
        if head is not None and anchor.log_id != head.log_id:
            result._add("An anchor belongs to a different log. The log may have been replaced.")
        if key is not None and not hmac.compare_digest(anchor.mac, anchor.compute_mac(key)):
            result._add(f"The anchor for {anchor.size} entries has a wrong authentication tag.")
        if public_key is not None and not signature_is_valid(
            public_key, anchor.signature, anchor.signed_bytes()
        ):
            result._add(f"The anchor for {anchor.size} entries has a wrong signature.")
        expected.setdefault(anchor.size, []).append(("anchor", anchor.root))
    if head is not None:
        expected.setdefault(head.size, []).append(("head", head.root))

    builder = RootBuilder()

    def compare_roots() -> None:
        for source, root in expected.pop(builder.size, []):
            if root != builder.root().hex():
                result._add(f"The first {builder.size} entries do not match the {source}.")

    compare_roots()
    previous = genesis_hash(head.log_id) if head is not None else None
    try:
        with open(path, "rb") as f:
            remaining = end_offset if end_offset is not None else os.fstat(f.fileno()).st_size
            while remaining > 0:
                line = f.readline(min(remaining, MAX_LINE_BYTES + 1))
                if not line:
                    break
                remaining -= len(line)
                seq = builder.size
                if not line.endswith(b"\n"):
                    if remaining == 0:
                        result.notes.append(INTERRUPTED)
                    else:
                        result._add(f"Entry {seq} is too long.", seq)
                    break
                try:
                    entry = Entry.from_line(line)
                except FormatError as e:
                    if head is not None and seq == head.size and remaining == 0:
                        result.notes.append(INTERRUPTED)
                        break
                    result._add(f"Entry {seq} is damaged: {e}. The rest was not checked.", seq)
                    break
                if entry.seq != seq:
                    result._add(f"Expected entry {seq} but found {entry.seq}.", seq)
                if previous is not None and entry.prev_hash != previous:
                    result._add(f"Entry {seq} does not follow the one before it.", seq)
                actual_hash = entry.compute_hash()
                if entry.entry_hash != actual_hash:
                    result._add(f"Entry {seq} was changed: its hash is wrong.", seq)
                if key is not None and not hmac.compare_digest(entry.mac, entry.compute_mac(key)):
                    result._add(f"Entry {seq} has a wrong authentication tag.", seq)
                previous = entry.entry_hash
                # The computed hash, so the root reflects what the file really says.
                builder.add(leaf_hash(bytes.fromhex(actual_hash)))
                compare_roots()
    except FileNotFoundError:
        result._add("The log file is missing.")

    result.size = builder.size
    result.root = builder.root().hex()
    for size in sorted(expected):
        for source, _ in expected[size]:
            result._add(
                f"The log has {builder.size} entries but the {source} records {size}. "
                "Entries were removed from the end.",
                builder.size,
            )
    if head is not None and builder.size > head.size:
        extra = builder.size - head.size
        if key is not None and result.valid:
            result.notes.append(f"{extra} authentic entries are newer than the head.")
        else:
            result._add(f"{extra} entries are not covered by the head.", head.size)
    return result
