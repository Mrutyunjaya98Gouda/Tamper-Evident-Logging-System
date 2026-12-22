"""An append-only log that several threads and processes can write to."""

import fcntl
import hmac
import json
import os
import secrets
import tempfile
import threading
import time
import uuid
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from . import merkle
from .records import Entry, FormatError, Head, check_content, genesis_hash
from .verify import MAX_LINE_BYTES, VerificationResult, head_path, verify_log


class IntegrityError(Exception):
    """The log on disk is not what this log wrote, so nothing was appended."""


def _flush(fd: int) -> None:
    """Wait until the data is on the disk itself."""
    if hasattr(fcntl, "F_FULLFSYNC"):  # On macOS, fsync stops at the drive's cache.
        try:
            fcntl.fcntl(fd, fcntl.F_FULLFSYNC)
            return
        except OSError:
            pass  # not every file system supports it
    os.fsync(fd)


def _flush_directory(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY)
    try:
        _flush(fd)
    finally:
        os.close(fd)


class TamperEvidentLog:
    """Use :meth:`create` once and :meth:`open` afterwards.

    A missing log is an error when opening. Otherwise deleting the files would
    quietly start a new, valid, empty log.
    """

    def __init__(self, path: str | os.PathLike[str], key: bytes, signing_key=None):
        if len(key) < 32:
            raise ValueError("The key must have at least 32 bytes.")
        self.path = Path(path)
        self._head_path = head_path(path)
        self._key = key
        self._signing_key = signing_key
        self._thread_lock = threading.RLock()
        self._tree = merkle.RootBuilder()
        self._leaves: list[bytes] = []
        self._offsets: list[int] = []
        self._ids: dict[str, int] = {}
        self._end = 0  # bytes of the file that were read and checked
        with self._exclusive():
            self._head = self._read_head()
            self._last_hash = genesis_hash(self._head.log_id)
            self._catch_up()

    @classmethod
    def create(
        cls, path: str | os.PathLike[str], key: bytes, signing_key=None
    ) -> "TamperEvidentLog":
        """Start a new log. Fails if either file already exists."""
        path = Path(path)
        if head_path(path).exists():
            raise FileExistsError(head_path(path))
        os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
        log_id = secrets.token_hex(16)
        head = Head(log_id, 0, merkle.root([]).hex(), genesis_hash(log_id), time.time_ns())
        _write_head(head_path(path), _seal(head, key, signing_key))
        return cls(path, key, signing_key)

    @classmethod
    def open(cls, path: str | os.PathLike[str], key: bytes, signing_key=None) -> "TamperEvidentLog":
        return cls(path, key, signing_key)

    # ---- Writing ----

    def append(
        self,
        event_type: str,
        actor: str,
        description: str = "",
        metadata: dict[str, Any] | None = None,
    ) -> Entry:
        """Add an entry. When this returns, the entry and the new head are on disk."""
        # A round trip gives the values that a reader will see: text keys, lists for tuples.
        try:
            metadata = json.loads(json.dumps(metadata or {}, allow_nan=False))
        except RecursionError as e:
            raise ValueError("The metadata is nested too deeply.") from e
        check_content(str(event_type), str(actor), str(description), metadata)
        with self._exclusive():
            self._catch_up()
            entry = Entry(
                seq=self._tree.size,
                id=str(uuid.uuid4()),
                time_ns=time.time_ns(),
                event_type=str(event_type),
                actor=str(actor),
                description=str(description),
                metadata=metadata,
                prev_hash=self._last_hash,
            )
            entry = Entry(
                **{
                    **entry.to_dict(),
                    "entry_hash": entry.compute_hash(),
                    "mac": entry.compute_mac(self._key),
                }
            )
            line = entry.to_line()
            if len(line) > MAX_LINE_BYTES:
                raise ValueError("The entry is larger than 1 MB.")
            self._write_line(line)
            # Memory changes only after the disk did.
            self._remember(entry, len(line))
            self._save_head()
            return entry

    def _write_line(self, line: bytes) -> None:
        fd = os.open(self.path, os.O_WRONLY)
        try:
            try:
                if os.pwrite(fd, line, self._end) != len(line):
                    raise OSError("The disk accepted only part of the entry.")
                _flush(fd)
            except OSError:
                os.ftruncate(fd, self._end)
                raise
        finally:
            os.close(fd)

    def _save_head(self) -> None:
        head = Head(
            self._head.log_id,
            self._tree.size,
            self._tree.root().hex(),
            self._last_hash,
            time.time_ns(),
        )
        head = _seal(head, self._key, self._signing_key)
        _write_head(self._head_path, head)
        self._head = head

    def _remember(self, entry: Entry, length: int) -> None:
        leaf = merkle.leaf_hash(bytes.fromhex(entry.entry_hash))
        self._leaves.append(leaf)
        self._offsets.append(self._end)
        self._end += length
        self._last_hash = entry.entry_hash
        # Readers take no lock. These two make the entry visible, so they come last.
        self._tree.add(leaf)
        self._ids[entry.id] = entry.seq

    @contextmanager
    def _exclusive(self) -> Iterator[None]:
        """One writer at a time, across threads and processes on this machine."""
        with self._thread_lock:
            fd = os.open(f"{self.path}.lock", os.O_RDWR | os.O_CREAT, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                yield
            finally:
                os.close(fd)

    def _read_head(self) -> Head:
        try:
            head = Head.from_bytes(self._head_path.read_bytes())
        except FormatError as e:
            raise IntegrityError(f"The head file is damaged: {e}.") from e
        if not hmac.compare_digest(head.mac, head.compute_mac(self._key)):
            raise IntegrityError("The head's authentication tag is wrong. Is this the right key?")
        return head

    def _catch_up(self) -> None:
        """Read what other processes appended, and repair an interrupted write."""
        head = self._read_head()
        if head.log_id != self._head.log_id:
            raise IntegrityError("The log was replaced by another one.")
        with open(self.path, "rb") as f:
            size = os.fstat(f.fileno()).st_size
            if size < self._end:
                raise IntegrityError("The log file is shorter than before.")
            f.seek(self._end)
            while line := f.readline(MAX_LINE_BYTES + 1):
                if not line.endswith(b"\n"):
                    if len(line) > MAX_LINE_BYTES:
                        raise IntegrityError(f"Entry {self._tree.size} is too long.")
                    break  # an interrupted write: the next append overwrites it
                try:
                    entry = Entry.from_line(line)
                except FormatError as e:
                    if self._tree.size == head.size and f.tell() == size:
                        break  # also an interrupted write: its end reached the disk first
                    raise IntegrityError(f"Entry {self._tree.size} is damaged: {e}.") from e
                self._check_next(entry, len(line))
        if self._tree.size < head.size:
            raise IntegrityError(
                f"The log has {self._tree.size} entries but its head records {head.size}. "
                "Entries were removed from the end."
            )
        if size > self._end:
            fd = os.open(self.path, os.O_WRONLY)
            try:
                os.ftruncate(fd, self._end)
                _flush(fd)
            finally:
                os.close(fd)
        if self._tree.size == head.size:
            if head.root != self._tree.root().hex():
                raise IntegrityError("The entries do not match the head.")
            self._head = head
        else:
            # A crash between writing an entry and its head. The entry is authentic.
            self._save_head()

    def _check_next(self, entry: Entry, length: int) -> None:
        seq = self._tree.size
        if (
            entry.seq != seq
            or entry.prev_hash != self._last_hash
            or entry.entry_hash != entry.compute_hash()
            or not hmac.compare_digest(entry.mac, entry.compute_mac(self._key))
        ):
            raise IntegrityError(f"Entry {seq} was changed. Run a verification for details.")
        self._remember(entry, length)

    # ---- Reading ----

    def __len__(self) -> int:
        return self._tree.size

    @property
    def head(self) -> Head:
        """The current head. Store copies elsewhere and pass them to :meth:`verify`."""
        return self._head

    def refresh(self) -> None:
        """Pick up entries from other processes."""
        with self._exclusive():
            self._catch_up()

    def verify(self, anchors: Iterable[Head] = ()) -> VerificationResult:
        """Check the files on disk against the key, the anchors and this process's memory."""
        with self._exclusive():
            remembered = self._head
            try:
                end = os.stat(self.path).st_size
            except FileNotFoundError:
                end = 0
            try:
                on_disk = Head.from_bytes(self._head_path.read_bytes())
            except (FileNotFoundError, FormatError):
                on_disk = None
        public_key = self._signing_key.public_key() if self._signing_key else None
        return verify_log(
            self.path,
            key=self._key,
            public_key=public_key,
            anchors=[*anchors, remembered],
            end_offset=end,
            head=on_disk,
        )

    def entry(self, seq: int) -> Entry:
        if not 0 <= seq < len(self):
            raise IndexError("no such entry")
        with open(self.path, "rb") as f:
            f.seek(self._offsets[seq])
            return self._genuine(seq, f.readline(MAX_LINE_BYTES))

    def _genuine(self, seq: int, line: bytes) -> Entry:
        """The entry in ``line``, if it is still what this process checked or wrote."""
        try:
            entry = Entry.from_line(line)
        except FormatError as e:
            raise IntegrityError(f"Entry {seq} is damaged: {e}.") from e
        if merkle.leaf_hash(bytes.fromhex(entry.compute_hash())) != self._leaves[seq]:
            raise IntegrityError(f"Entry {seq} was changed on disk.")
        return entry

    def find(self, entry_id: str) -> Entry | None:
        seq = self._ids.get(entry_id)
        return None if seq is None else self.entry(seq)

    def entries(
        self,
        *,
        offset: int = 0,
        limit: int | None = None,
        event_type: str | None = None,
        actor: str | None = None,
    ) -> Iterator[Entry]:
        """Read entries from disk in order. The offset counts matching entries."""
        remaining = limit
        with open(self.path, "rb") as f:
            for seq in range(len(self)):
                if remaining == 0:
                    return
                entry = self._genuine(seq, f.readline(MAX_LINE_BYTES))
                if event_type is not None and entry.event_type != event_type:
                    continue
                if actor is not None and entry.actor != actor:
                    continue
                if offset > 0:
                    offset -= 1
                    continue
                if remaining is not None:
                    remaining -= 1
                yield entry

    def inclusion_proof(self, seq: int) -> dict[str, Any]:
        """Proof that one entry is in the log, checkable without the other entries."""
        with self._thread_lock:
            proof = merkle.inclusion_proof(self._leaves, seq)
            return {
                "seq": seq,
                "entry_hash": self.entry(seq).entry_hash,
                "proof": [p.hex() for p in proof],
                "head": self._head.to_dict(),
            }

    def consistency_proof(self, old_size: int) -> dict[str, Any]:
        """Proof that the log only grew since it had ``old_size`` entries."""
        with self._thread_lock:
            proof = merkle.consistency_proof(self._leaves, old_size)
            return {
                "old_size": old_size,
                "proof": [p.hex() for p in proof],
                "head": self._head.to_dict(),
            }


def _seal(head: Head, key: bytes, signing_key) -> Head:
    signature = signing_key.sign(head.signed_bytes()).hex() if signing_key is not None else ""
    return Head(**{**head.to_dict(), "mac": head.compute_mac(key), "signature": signature})


def _write_head(path: Path, head: Head) -> None:
    # The rename is atomic, so a reader sees the old head or the new one.
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}-")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(head.to_bytes())
            f.flush()
            _flush(f.fileno())
        os.replace(temporary, path)
    except BaseException:
        os.unlink(temporary)
        raise
    _flush_directory(path.parent)


def verify_inclusion(entry: Entry, proof: dict[str, Any], head: Head) -> bool:
    """Check an inclusion proof against a head that you already trust."""
    leaf = merkle.leaf_hash(bytes.fromhex(entry.compute_hash()))
    path = [bytes.fromhex(p) for p in proof["proof"]]
    return merkle.verify_inclusion(leaf, entry.seq, head.size, path, bytes.fromhex(head.root))


def verify_consistency(old: Head, new: Head, proof: dict[str, Any]) -> bool:
    """Check that ``new`` extends ``old``, for two heads that you already trust."""
    if old.log_id != new.log_id:
        return False
    if old.size == 0:
        return True
    path = [bytes.fromhex(p) for p in proof["proof"]]
    return merkle.verify_consistency(
        old.size, new.size, bytes.fromhex(old.root), bytes.fromhex(new.root), path
    )
