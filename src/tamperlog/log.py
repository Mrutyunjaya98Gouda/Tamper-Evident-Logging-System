"""An append-only log that several threads and processes can write to."""

import fcntl
import hmac
import json
import logging
import mmap
import os
import secrets
import threading
import time
import uuid
from collections import OrderedDict
from collections.abc import Iterable, Iterator
from contextlib import contextmanager, suppress
from dataclasses import replace
from pathlib import Path
from typing import Any

from . import merkle
from .files import (
    MAX_LINE_BYTES,
    flush,
    flush_directory,
    head_path,
    replace_file,
    segment_numbers,
    segment_path,
)
from .keys import public_key_hex, signature_is_valid
from .records import (
    CLOSE_EVENT,
    OPEN_EVENT,
    RESERVED_PREFIX,
    Closing,
    Entry,
    FormatError,
    Head,
    Link,
    Opening,
    check_content,
    genesis_hash,
    mac_key_id,
    read_link,
)
from .verify import VerificationResult, is_unfinished_segment, take_snapshot, verify_log

CACHED_SEGMENTS = 2  # finished segments that stay in memory after somebody read them
_logger = logging.getLogger("tamperlog.log")


class IntegrityError(Exception):
    """The log on disk is not what this log wrote, so nothing was appended."""


class KeyChangedError(Exception):
    """The keys are not the ones that the log uses now."""


class _Segment:
    """One file of a log, and what is known about its checked entries."""

    def __init__(self, log_path: Path, number: int, log_id: str):
        self.path = segment_path(log_path, number)
        self.number = number
        self.log_id = log_id
        self.head: Head | None = None
        self.tree = merkle.RootBuilder()
        self.leaves: list[bytes] = []
        self.offsets: list[int] = []
        self.ids: dict[str, int] = {}
        self.end = 0  # bytes of the file that were read and checked
        self.unconfirmed = b""  # what this process wrote last, until its head is written
        self.last_hash = genesis_hash(log_id)
        self.opening: Opening | None = None
        self.closing: Closing | None = None

    def remember(self, entry: Entry, length: int) -> None:
        link = read_link(entry, self.closing)
        if isinstance(link, Opening):
            self.opening = link
        leaf = merkle.leaf_hash(bytes.fromhex(entry.entry_hash))
        self.leaves.append(leaf)
        self.offsets.append(self.end)
        self.end += length
        self.last_hash = entry.entry_hash
        # Readers take no lock. These two make the entry visible, so they come last.
        self.tree.add(leaf)
        self.ids[entry.id] = entry.seq
        if isinstance(link, Closing):
            self.closing = link

    def read_on(self, confirmed: int, key: bytes | None, *, signed: bool = False) -> int:
        """Check what was added to the file and return the size of the file.

        ``confirmed`` entries must be there. Everything behind ``self.end`` is an
        interrupted write. Without a key, the caller must compare the root.

        In a ``signed`` log, a whole entry behind the confirmed ones is an interrupted
        write too. Its tag only proves that somebody with the MAC key wrote it, and
        signing it here would turn a forged entry into a genuine one.
        """
        with open(self.path, "rb") as f:
            size = os.fstat(f.fileno()).st_size
            if size < self.end:
                raise IntegrityError("The log file is shorter than before.")
            f.seek(self.end)
            while line := f.readline(MAX_LINE_BYTES + 1):
                seq = self.tree.size
                if not line.endswith(b"\n"):
                    if len(line) > MAX_LINE_BYTES:
                        raise IntegrityError(f"Entry {seq} is too long.")
                    break  # an interrupted write: the next append overwrites it
                if signed and seq >= confirmed:
                    if f.tell() != size:
                        raise IntegrityError(
                            f"Several entries from {seq} on are not covered by the signed head. "
                            "A crash leaves one at most."
                        )
                    if line != self.unconfirmed:
                        _logger.warning(
                            "removed an entry that is not covered by the signed head",
                            extra={"segment": self.number, "seq": seq},
                        )
                    break
                try:
                    entry = Entry.from_line(line)
                except FormatError as e:
                    if seq == confirmed and f.tell() == size:
                        break  # also an interrupted write: its end reached the disk first
                    raise IntegrityError(f"Entry {seq} is damaged: {e}.") from e
                if (
                    entry.seq != seq
                    or entry.prev_hash != self.last_hash
                    or entry.entry_hash != entry.compute_hash()
                    or (
                        key is not None
                        and not hmac.compare_digest(entry.mac, entry.compute_mac(key))
                    )
                ):
                    raise IntegrityError(
                        f"Entry {seq} was changed. Run a verification for details."
                    )
                try:
                    self.remember(entry, len(line))
                except FormatError as e:
                    raise IntegrityError(f"Entry {seq} is not allowed: {e}.") from e
        if self.tree.size < confirmed:
            raise IntegrityError(
                f"The log has {self.tree.size} entries but its head records {confirmed}. "
                "Entries were removed from the end."
            )
        if (self.opening.segment if self.opening else 1) != self.number:
            raise IntegrityError(f"{self.path} is not segment {self.number} of this log.")
        return size

    def write_line(self, line: bytes) -> None:
        fd = os.open(self.path, os.O_WRONLY)
        try:
            try:
                if os.pwrite(fd, line, self.end) != len(line):
                    raise OSError("The disk accepted only part of the entry.")
                flush(fd)
            except OSError:
                os.ftruncate(fd, self.end)
                raise
        finally:
            os.close(fd)

    def genuine(self, seq: int, line: bytes) -> Entry:
        """The entry in ``line``, if it is still what this process checked or wrote."""
        try:
            entry = Entry.from_line(line)
        except FormatError as e:
            raise IntegrityError(f"Entry {seq} is damaged: {e}.") from e
        if merkle.leaf_hash(bytes.fromhex(entry.compute_hash())) != self.leaves[seq]:
            raise IntegrityError(f"Entry {seq} was changed on disk.")
        return entry

    def entry(self, seq: int) -> Entry:
        if not 0 <= seq < self.tree.size:
            raise IndexError("no such entry")
        with open(self.path, "rb") as f:
            f.seek(self.offsets[seq])
            return self.genuine(seq, f.readline(MAX_LINE_BYTES))

    def entries(self) -> Iterator[Entry]:
        with open(self.path, "rb") as f:
            for seq in range(self.tree.size):
                yield self.genuine(seq, f.readline(MAX_LINE_BYTES))


class TamperEvidentLog:
    """Use :meth:`create` once and :meth:`open` afterwards.

    A missing log is an error when opening. Otherwise deleting the files would
    quietly start a new, valid, empty log.

    A log is one file until it is rotated. Then it continues in a new segment,
    and the finished segment is never written again. ``len()``, ``head`` and the
    proofs are about one segment, by default the current one.
    """

    def __init__(
        self,
        path: str | os.PathLike[str],
        key: bytes,
        signing_key=None,
        *,
        segment_bytes: int | None = None,
    ):
        _check_key(key)
        if segment_bytes is not None and segment_bytes < 1:
            raise ValueError("The segment size must be positive.")
        self.path = Path(path)
        self._segment_bytes = segment_bytes
        self._use_keys(key, signing_key)
        self._thread_lock = threading.RLock()
        self._links: dict[int, Link] = {}  # what is known about finished segments
        self._finished: OrderedDict[int, _Segment] = OrderedDict()
        self._finished_lock = threading.RLock()
        if not segment_numbers(self.path):
            raise FileNotFoundError(f"There is no log at {self.path}.")
        with self._exclusive():
            self._active = self._find_last_segment()
            self._catch_up()

    def _use_keys(self, key: bytes, signing_key) -> None:
        self._key = key
        self._key_id = mac_key_id(key)
        self._signing_key = signing_key
        self._public_key = signing_key.public_key() if signing_key is not None else None

    @classmethod
    def create(
        cls,
        path: str | os.PathLike[str],
        key: bytes,
        signing_key=None,
        *,
        segment_bytes: int | None = None,
    ) -> "TamperEvidentLog":
        """Start a new log. Fails if any file of a log with this name exists."""
        _check_key(key)
        path = Path(path)
        if numbers := segment_numbers(path):
            raise FileExistsError(f"{segment_path(path, numbers[0])} belongs to a log.")
        segment = _Segment(path, 1, secrets.token_hex(16))
        _create_file(segment.path)
        _write_head(path, _head_of(segment, key, signing_key))
        return cls(path, key, signing_key, segment_bytes=segment_bytes)

    @classmethod
    def open(
        cls,
        path: str | os.PathLike[str],
        key: bytes,
        signing_key=None,
        *,
        segment_bytes: int | None = None,
    ) -> "TamperEvidentLog":
        """Open a log with its current keys.

        With ``segment_bytes``, an entry that would make the current segment larger
        starts a new segment.
        """
        return cls(path, key, signing_key, segment_bytes=segment_bytes)

    # ---- Writing ----

    def append(
        self,
        event_type: str,
        actor: str,
        description: str = "",
        metadata: dict[str, Any] | None = None,
    ) -> Entry:
        """Add an entry. When this returns, the entry and the new head are on disk."""
        return self.append_with_receipt(event_type, actor, description, metadata)[0]

    def append_with_receipt(
        self,
        event_type: str,
        actor: str,
        description: str = "",
        metadata: dict[str, Any] | None = None,
    ) -> tuple[Entry, int, Head]:
        """Like :meth:`append`, but also returns the segment and the first head with the entry."""
        event_type, actor, description = str(event_type), str(actor), str(description)
        if event_type.startswith(RESERVED_PREFIX):
            raise ValueError(f"Event types that start with {RESERVED_PREFIX} are reserved.")
        # A round trip gives the values that a reader will see: text keys, lists for tuples.
        try:
            metadata = json.loads(json.dumps(metadata or {}, allow_nan=False))
        except RecursionError as e:
            raise ValueError("The metadata is nested too deeply.") from e
        check_content(event_type, actor, description, metadata)
        with self._exclusive():
            self._catch_up()
            entry = _new_entry(self._active, self._key, event_type, actor, description, metadata)
            length = len(entry.to_line())
            if length > MAX_LINE_BYTES:
                raise ValueError("The entry is larger than 1 MB.")
            segment = self._active
            has_content = segment.tree.size > (1 if segment.opening else 0)
            if self._segment_bytes and has_content and segment.end + length > self._segment_bytes:
                self._start_next_segment(self._key, self._signing_key)
                entry = _new_entry(
                    self._active, self._key, event_type, actor, description, metadata
                )
            self._add(self._active, entry)
            return entry, self._active.number, self._active.head

    def rotate(self, key: bytes | None = None, signing_key=None) -> None:
        """Finish the current segment and continue in a new one.

        A new key is used from the new segment on. Without one, the key stays. The
        finished segment names the new keys, and the new segment names the root of
        the finished one, so neither can be exchanged or removed unnoticed.
        """
        if key is not None:
            _check_key(key)
        with self._exclusive():
            self._catch_up()
            self._start_next_segment(key or self._key, signing_key or self._signing_key)

    def _start_next_segment(self, key: bytes, signing_key) -> None:
        old = self._active
        new = _Segment(self.path, old.number + 1, secrets.token_hex(16))
        public_key = signing_key.public_key() if signing_key is not None else None
        closing = _new_entry(
            old,
            self._key,
            CLOSE_EVENT,
            metadata=Closing(new.log_id, mac_key_id(key), public_key_hex(public_key)).metadata(),
        )
        link = Link(
            log_id=old.log_id,
            size=old.tree.size + 1,
            root=old.tree.root_with(merkle.leaf_hash(bytes.fromhex(closing.entry_hash))).hex(),
            last_hash=closing.entry_hash,
            mac_key=self._key_id,
            public_key=public_key_hex(self._public_key),
        )
        opening = _new_entry(new, key, OPEN_EVENT, metadata=Opening(new.number, link).metadata())
        try:
            # The new segment first. A closed segment without a next one is therefore
            # never the result of a crash, and always counts as tampering.
            _create_file(new.path, _mode_of(old.path))
            line = opening.to_line()
            new.write_line(line)
            new.remember(opening, len(line))
            new.head = _head_of(new, key, signing_key)
            _write_head(new.path, new.head)
            self._add(old, closing)
        except Exception:
            # Look at the disk to finish or undo it. If that fails as well, or after an
            # interruption, the next writer does it.
            with suppress(Exception):
                self._catch_up()
            raise
        self._use_keys(key, signing_key)
        self._active = new

    def _add(self, segment: _Segment, entry: Entry) -> None:
        line = segment.unconfirmed = entry.to_line()
        segment.write_line(line)
        head = _head_of(segment, self._key, self._signing_key, entry)
        _write_head(segment.path, head)
        # Memory changes only after the disk did. If the head failed, the next call reads
        # again what the disk has.
        segment.remember(entry, len(line))
        segment.head, segment.unconfirmed = head, b""

    def _save_head(self, segment: _Segment) -> None:
        head = _head_of(segment, self._key, self._signing_key)
        _write_head(segment.path, head)
        segment.head = head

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

    def _read_head(self, number: int, known: Head | None = None) -> Head:
        path = head_path(segment_path(self.path, number))
        try:
            head = Head.from_bytes(path.read_bytes())
        except FormatError as e:
            raise IntegrityError(f"The head file {path.name} is damaged: {e}.") from e
        if head == known:
            return head
        if not hmac.compare_digest(head.mac, head.compute_mac(self._key)):
            raise IntegrityError(
                f"The authentication tag of {path.name} is wrong. Is this the right key? If a "
                "change of keys was interrupted, open the log once with the old keys."
            )
        if self._public_key is None:
            if head.signature:
                # The next head would have no signature, and nobody would notice.
                raise KeyChangedError("This log is signed. Give its signing key as well.")
        elif not signature_is_valid(self._public_key, head.signature, head.signed_bytes()):
            raise KeyChangedError(
                f"{path.name} is not signed with this signing key. Use a rotation to change it."
            )
        return head

    def _find_last_segment(self) -> _Segment:
        """The segment to continue with, or the one before it after an interrupted rotation."""
        numbers = segment_numbers(self.path)
        number = numbers[-1]
        if number - 1 in numbers:
            try:
                before = Head.from_bytes(
                    head_path(segment_path(self.path, number - 1)).read_bytes()
                )
                with open(segment_path(self.path, number), "rb") as f:
                    link = read_link(Entry.from_line(f.readline(MAX_LINE_BYTES)), None)
                finished = isinstance(link, Opening) and (
                    (before.log_id, before.size, before.root, before.last_hash)
                    == (
                        link.previous.log_id,
                        link.previous.size,
                        link.previous.root,
                        link.previous.last_hash,
                    )
                )
            except (FormatError, FileNotFoundError):
                finished = False
            if not finished:
                number -= 1
        return _Segment(self.path, number, self._read_head(number).log_id)

    def _catch_up(self) -> None:
        """Read what other processes appended, and repair an interrupted write."""
        segment = self._active
        while True:
            self._read_segment(segment)
            self._active = segment
            if segment.closing is None:
                break
            segment = self._next_segment(segment)
        self._remove_unfinished_segment(segment.number + 1)

    def _read_segment(self, segment: _Segment) -> None:
        head = self._read_head(segment.number, segment.head)
        if head.log_id != segment.log_id:
            raise IntegrityError("The log was replaced by another one.")
        size = segment.read_on(head.size, self._key, signed=self._public_key is not None)
        if size > segment.end:
            fd = os.open(segment.path, os.O_WRONLY)
            try:
                os.ftruncate(fd, segment.end)
                flush(fd)
            finally:
                os.close(fd)
        if segment.tree.size == head.size:
            if head.root != segment.tree.root().hex():
                raise IntegrityError("The entries do not match the head.")
            segment.head = head
        else:
            # A crash between writing an entry and its head, in a log without signatures. The
            # entry is authentic. Or somebody put back an older head while this process runs.
            self._save_head(segment)

    def _next_segment(self, old: _Segment) -> _Segment:
        """The segment that follows a finished one, after another process rotated the log."""
        number = old.number + 1
        if number not in segment_numbers(self.path):
            raise IntegrityError(f"Segment {number} of the log is missing.")
        closing = old.closing
        if (closing.next_mac_key, closing.next_public_key) != (
            self._key_id,
            public_key_hex(self._public_key),
        ):
            raise KeyChangedError(f"The log has new keys since segment {number}. Use those.")
        new = _Segment(self.path, number, closing.next_log_id)
        self._read_segment(new)
        expected = Link(
            old.log_id,
            old.tree.size,
            old.tree.root().hex(),
            old.last_hash,
            self._key_id,
            public_key_hex(self._public_key),
        )
        if new.opening is None or new.opening.previous != expected:
            raise IntegrityError(f"Segment {number} does not continue segment {old.number}.")
        return new

    def _remove_unfinished_segment(self, number: int) -> None:
        """Undo a rotation that was interrupted before the old segment was closed."""
        path = segment_path(self.path, number)
        if not path.exists() and not head_path(path).exists():
            return
        snapshot = take_snapshot(self.path)
        size = snapshot.sizes.get(number)
        if size is None or not is_unfinished_segment(path, size, snapshot.heads[number]):
            raise IntegrityError(
                f"Segment {number} has entries, but segment {number - 1} was never finished."
            )
        # That the old segment has no closing entry must reach the disk before the removal.
        fd = os.open(segment_path(self.path, number - 1), os.O_WRONLY)
        try:
            flush(fd)
        finally:
            os.close(fd)
        _remove_segment(path)

    # ---- Reading ----

    def __len__(self) -> int:
        """Entries in the current segment."""
        return self._active.tree.size

    @property
    def segment(self) -> int:
        """The number of the current segment."""
        return self._active.number

    @property
    def oldest_segment(self) -> int:
        """The number of the oldest segment that was not moved away."""
        return self._present_segments().start

    @property
    def head(self) -> Head:
        """The current head. Store copies elsewhere and pass them to :meth:`verify`."""
        return self._active.head

    def head_of(self, segment: int) -> Head:
        """The current head of one segment."""
        return self._head_for(self._get_segment(segment))

    def refresh(self) -> None:
        """Pick up entries from other processes."""
        with self._exclusive():
            self._catch_up()

    def verify(self, anchors: Iterable[Head] = (), **options: Any) -> VerificationResult:
        """Check the files on disk against the keys, the anchors and this process's memory.

        ``options`` are ``old_keys``, ``old_public_keys`` and ``first_segment`` of
        :func:`verify_log`.
        """
        with self._exclusive():
            remembered = self._active.head
            snapshot = take_snapshot(self.path)
        return verify_log(
            self.path,
            key=self._key,
            public_key=self._public_key,
            anchors=[*anchors, remembered],
            snapshot=snapshot,
            **options,
        )

    def _get_segment(self, number: int | None) -> _Segment:
        active = self._active
        if number is None or number == active.number:
            return active
        if not self._present_segments().start <= number < active.number:
            raise IndexError("no such segment")
        with self._finished_lock:
            if number not in self._finished:
                self._finished[number] = self._read_finished_segment(number)
            self._finished.move_to_end(number)
            while len(self._finished) > CACHED_SEGMENTS:
                self._finished.popitem(last=False)
            return self._finished[number]

    def _read_finished_segment(self, number: int) -> _Segment:
        """Read a finished segment. It is genuine if its root is the one in the next segment."""
        link = self._link_to(number)
        segment = _Segment(self.path, number, link.log_id)
        try:
            size = segment.read_on(link.size, self._key if link.mac_key == self._key_id else None)
        except FileNotFoundError as e:
            raise IntegrityError(f"Segment {number} of the log is missing.") from e
        if (
            segment.closing is None
            or segment.end != size
            or segment.tree.size != link.size
            or segment.tree.root().hex() != link.root
        ):
            raise IntegrityError(f"Segment {number} was changed on disk.")
        return segment

    def _head_for(self, segment: _Segment) -> Head:
        """The head that goes with a proof. That of a finished segment is read on demand.

        Its entries can be read without it, because the next segment vouches for them.
        """
        if segment.head is None:
            name = head_path(segment.path).name
            try:
                head = Head.from_bytes(head_path(segment.path).read_bytes())
            except (FormatError, FileNotFoundError) as e:
                raise IntegrityError(f"{name} is damaged or missing.") from e
            if (head.log_id, head.size, head.root) != (
                segment.log_id,
                segment.tree.size,
                segment.tree.root().hex(),
            ):
                raise IntegrityError(f"{name} is not the last head of its segment.")
            segment.head = head
        return segment.head

    def _link_to(self, number: int) -> Link:
        """What the segment after ``number`` says about it, going back from the current one."""
        active = self._active
        at = active.number - 1
        link = active.opening.previous
        while at > number:
            at -= 1
            if at not in self._links:
                self._links[at] = self._opening(at + 1, link).previous
            link = self._links[at]
        return link

    def _opening(self, number: int, link: Link) -> Opening:
        """The opening of a finished segment, whose own link is ``link``."""
        try:
            with open(segment_path(self.path, number), "rb") as f:
                entry = Entry.from_line(f.readline(MAX_LINE_BYTES))
            opening = read_link(entry, None)
        except FileNotFoundError as e:
            raise IntegrityError(f"Segment {number} of the log is missing.") from e
        except FormatError as e:
            raise IntegrityError(f"Segment {number} is damaged: {e}.") from e
        # Our own tag is enough, because only one opening was ever made for each log_id.
        # Otherwise the whole segment is read and compared with its root.
        if (
            link.mac_key != self._key_id
            or not hmac.compare_digest(entry.mac, entry.compute_mac(self._key))
            or entry.prev_hash != genesis_hash(link.log_id)
        ):
            segment = _Segment(self.path, number, link.log_id)
            segment.read_on(link.size, None)
            if segment.tree.size != link.size or segment.tree.root().hex() != link.root:
                raise IntegrityError(f"Segment {number} was changed on disk.")
            opening = segment.opening
        if not isinstance(opening, Opening) or opening.segment != number:
            raise IntegrityError(f"Segment {number} was changed on disk.")
        return opening

    def segment_with(self, log_id: str) -> int | None:
        """The number of the segment with this ``log_id``, if it is here."""
        active = self._active
        if log_id == active.log_id:
            return active.number
        for number in range(active.number - 1, self._present_segments().start - 1, -1):
            if self._link_to(number).log_id == log_id:
                return number
        return None

    def _present_segments(self) -> range:
        """Numbers from the oldest segment that was not moved away to the current one."""
        last = self._active.number
        return range(min(segment_numbers(self.path), default=last), last + 1)

    def entry(self, seq: int, segment: int | None = None) -> Entry:
        return self._get_segment(segment).entry(seq)

    def find(self, entry_id: str) -> Entry | None:
        found = self.locate(entry_id)
        return None if found is None else found[1]

    def locate(self, entry_id: str) -> tuple[int, Entry] | None:
        """The segment and the entry with this ID. Searches the newest segment first."""
        for number in reversed(self._present_segments()):
            if number != self._active.number and not _contains(
                segment_path(self.path, number), entry_id
            ):
                continue
            segment = self._get_segment(number)
            seq = segment.ids.get(entry_id)
            if seq is not None:
                return number, segment.entry(seq)
        return None

    def entries(
        self,
        *,
        offset: int = 0,
        limit: int | None = None,
        event_type: str | None = None,
        actor: str | None = None,
        segment: int | None = None,
    ) -> Iterator[Entry]:
        """Read entries from disk in order. The offset counts matching entries.

        Without ``segment``, this starts with the oldest segment that is here.
        """
        remaining = limit
        for number in self._present_segments() if segment is None else (segment,):
            if remaining == 0:
                return
            for entry in self._get_segment(number).entries():
                if event_type is not None and entry.event_type != event_type:
                    continue
                if actor is not None and entry.actor != actor:
                    continue
                if offset > 0:
                    offset -= 1
                    continue
                yield entry
                if remaining is not None:
                    remaining -= 1
                    if remaining == 0:
                        return

    def inclusion_proof(self, seq: int, segment: int | None = None) -> dict[str, Any]:
        """Proof that one entry is in its segment, checkable without the other entries."""
        found = self._get_segment(segment)
        with self._thread_lock:
            proof = merkle.inclusion_proof(found.leaves, seq)
            return {
                "segment": found.number,
                "seq": seq,
                "entry_hash": found.entry(seq).entry_hash,
                "proof": [p.hex() for p in proof],
                "head": self._head_for(found).to_dict(),
            }

    def consistency_proof(self, old_size: int, segment: int | None = None) -> dict[str, Any]:
        """Proof that a segment only grew since it had ``old_size`` entries."""
        found = self._get_segment(segment)
        with self._thread_lock:
            proof = merkle.consistency_proof(found.leaves, old_size)
            return {
                "segment": found.number,
                "old_size": old_size,
                "proof": [p.hex() for p in proof],
                "head": self._head_for(found).to_dict(),
            }


def _check_key(key: bytes) -> None:
    if len(key) < 32:
        raise ValueError("The key must have at least 32 bytes.")


def _new_entry(
    segment: _Segment,
    key: bytes,
    event_type: str,
    actor: str = "tamperlog",
    description: str = "",
    metadata: dict[str, Any] | None = None,
) -> Entry:
    """The next entry of a segment, not yet written."""
    entry = Entry(
        seq=segment.tree.size,
        id=str(uuid.uuid4()),
        time_ns=time.time_ns(),
        event_type=event_type,
        actor=actor,
        description=description,
        metadata=metadata or {},
        prev_hash=segment.last_hash,
    )
    return replace(entry, entry_hash=entry.compute_hash(), mac=entry.compute_mac(key))


def _head_of(segment: _Segment, key: bytes, signing_key, entry: Entry | None = None) -> Head:
    """The head of what is known about a segment, with one more ``entry`` if given."""
    if entry is None:
        size, root, last_hash = segment.tree.size, segment.tree.root(), segment.last_hash
    else:
        leaf = merkle.leaf_hash(bytes.fromhex(entry.entry_hash))
        size, root = segment.tree.size + 1, segment.tree.root_with(leaf)
        last_hash = entry.entry_hash
    head = Head(segment.log_id, size, root.hex(), last_hash, time.time_ns())
    signature = signing_key.sign(head.signed_bytes()).hex() if signing_key is not None else ""
    return replace(head, mac=head.compute_mac(key), signature=signature)


def _create_file(path: Path, mode: int = 0o600) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.fchmod(fd, mode)
    finally:
        os.close(fd)


def _mode_of(path: Path) -> int:
    """The group may be allowed to read. Every new file then gets the same mode."""
    return path.stat().st_mode & 0o640


def _remove_segment(path: Path) -> None:
    head_path(path).unlink(missing_ok=True)
    path.unlink(missing_ok=True)
    flush_directory(path.parent)


def _contains(path: Path, text: str) -> bool:
    """Whether a file can contain an entry with this ID. Much faster than checking the file."""
    try:
        with open(path, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as data:
            return data.find(json.dumps(text).encode()) >= 0
    except (FileNotFoundError, ValueError):  # missing or empty
        return False


def _write_head(segment: Path, head: Head) -> None:
    # A reader sees the old head or the new one, never a part.
    replace_file(head_path(segment), head.to_bytes(), _mode_of(segment))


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
