"""Checks a log on disk. Nothing here trusts a running process or writes anything."""

import fcntl
import hmac
import os
from collections.abc import Iterable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .files import MAX_LINE_BYTES, head_path, segment_numbers, segment_path
from .keys import public_key_hex, signature_is_valid
from .merkle import RootBuilder, leaf_hash
from .records import (
    Closing,
    Entry,
    FormatError,
    Head,
    Link,
    Opening,
    genesis_hash,
    mac_key_id,
    read_link,
)

MAX_ERRORS = 100

NO_HEAD = "The head file is missing."
INTERRUPTED = (
    "The last line is incomplete. A write was interrupted before it was "
    "confirmed, and the next write removes it."
)


@dataclass
class VerificationResult:
    size: int = 0  # entries in all segments that were checked
    segments: int = 0
    root: str = ""  # of the newest segment
    errors: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    first_bad_segment: int | None = None
    first_bad_seq: int | None = None
    authenticated: bool = False  # a MAC key or a public key was used

    @property
    def valid(self) -> bool:
        return not self.errors


@dataclass(frozen=True)
class Snapshot:
    """The heads and file sizes at one moment. Later entries are not looked at."""

    numbers: list[int]
    heads: dict[int, Head | str]  # text says what is wrong with a head
    sizes: dict[int, int | None]  # None for a missing file


def take_snapshot(path: str | os.PathLike[str]) -> Snapshot:
    """The caller must keep writers away."""
    heads: dict[int, Head | str] = {}
    sizes: dict[int, int | None] = {}
    # Without any file, the first segment is reported as missing.
    numbers = segment_numbers(path) or [1]
    for number in numbers:
        file = segment_path(path, number)
        try:
            heads[number] = Head.from_bytes(head_path(file).read_bytes())
        except FileNotFoundError:
            heads[number] = NO_HEAD
        except FormatError as e:
            heads[number] = f"The head file is damaged: {e}."
        sizes[number] = os.stat(file).st_size if file.exists() else None
    return Snapshot(numbers, heads, sizes)


@contextmanager
def writers_paused(path: str | os.PathLike[str]) -> Iterator[None]:
    """Keep a head and the entries it covers together while a log is in use.

    Nothing is created: a copy of a log has no lock file and no writers.
    """
    try:
        fd = os.open(f"{os.fspath(path)}.lock", os.O_RDONLY)
    except FileNotFoundError:
        yield
        return
    try:
        fcntl.flock(fd, fcntl.LOCK_SH)
        yield
    finally:
        os.close(fd)


class _Report:
    """What was found in one segment."""

    def __init__(self, number: int) -> None:
        self.number = number
        self.errors: list[str] = []
        self.notes: list[str] = []
        self.first_bad_seq: int | None = None
        self.builder = RootBuilder()
        self.opening: Opening | None = None
        self.closing: Closing | None = None
        self.log_id: str | None = None
        # The names of the keys: proven by a key, or stated by the next segment.
        self.mac_key: str | None = None
        self.public_key: str | None = None

    def error(self, message: str, seq: int | None = None) -> None:
        if seq is not None and self.first_bad_seq is None:
            self.first_bad_seq = seq
        if len(self.errors) < MAX_ERRORS:
            self.errors.append(message)


class _Keys:
    """The keys that the verifier trusts, by name. The first one is the current one."""

    def __init__(self, mac_keys: Sequence[bytes], public_keys: Sequence[Any]) -> None:
        self.mac = {mac_key_id(key): key for key in mac_keys}
        self.public = {public_key_hex(key): key for key in public_keys}
        self.used: set[str] = set()

    def of_mac(self, head: Head) -> str | None:
        """The name of the key that made the head's tag."""
        for name, key in self.mac.items():
            if hmac.compare_digest(head.mac, head.compute_mac(key)):
                return name
        return None

    def of_signature(self, head: Head) -> str | None:
        for name, key in self.public.items():
            if signature_is_valid(key, head.signature, head.signed_bytes()):
                return name
        return None


def verify_log(
    path: str | os.PathLike[str],
    *,
    key: bytes | None = None,
    public_key=None,
    old_keys: Iterable[bytes] = (),
    old_public_keys: Iterable[Any] = (),
    anchors: Iterable[Head] = (),
    first_segment: int = 1,
    snapshot: Snapshot | None = None,
) -> VerificationResult:
    """Read the whole log, with all its segments, and check it.

    ``key`` checks every entry and the head. ``public_key`` checks the head's
    Ed25519 signature, which commits to every entry, so an outside party can
    verify a log without being able to write to it. With it, nothing counts that the
    signature does not cover. Both are the current keys, and the newest segment must
    use them.

    ``old_keys`` and ``old_public_keys`` were used before a rotation. They are
    optional, because every segment commits to the one before it. With them, even
    the holder of the current keys cannot rewrite the older segments.

    ``anchors`` are heads that were stored somewhere else earlier. They reveal a
    log that was rolled back together with its head.

    ``first_segment`` is the oldest segment that should be here. A higher number
    than 1 accepts that the ones before it were moved to an archive.
    """
    old_keys, old_public_keys = list(old_keys), list(old_public_keys)
    if (old_keys and key is None) or (old_public_keys and public_key is None):
        raise ValueError("Old keys need the current key as well.")
    keys = _Keys(
        [key, *old_keys] if key is not None else [],
        [public_key, *old_public_keys] if public_key is not None else [],
    )
    if snapshot is None:
        with writers_paused(path):
            snapshot = take_snapshot(path)

    result = VerificationResult(authenticated=key is not None or public_key is not None)
    if not result.authenticated:
        result.notes.append("No key was given, so only internal consistency was checked.")

    last = snapshot.numbers[-1]
    if first_segment > last:
        result.errors.append(f"Segment {first_segment} is missing.")
        return result
    anchors = list(anchors)
    reports: list[_Report] = []
    after: _Report | None = None
    # From the newest to the oldest, because each segment vouches for the one before it.
    present = [number for number in snapshot.numbers if number >= first_segment]
    for number in reversed(present):
        report = _Report(number)
        unused, used = list(anchors), set(keys.used)
        _check_segment(report, after, path, snapshot, keys, anchors)
        if after is None and _is_unfinished_rotation(report, path, snapshot):
            # It does not count, so it must not answer for an anchor or an old key either.
            anchors, keys.used = unused, used
            result.notes.append(
                f"A rotation was interrupted before segment {number} was in use. "
                "The next write removes it."
            )
            last = number - 1
            continue
        reports.append(report)
        after = report
        before = max((n for n in present if n < number), default=first_segment - 1)
        if before < number - 1:
            after = _Report(number - 1)
            missing = (
                "This segment is missing."
                if before == number - 2
                else f"Segments {before + 1} to {number - 1} are missing."
            )
            after.error(missing, 0)
            reports.append(after)

    if not reports:  # only the start of an interrupted rotation
        result.errors.append(f"Segment {first_segment} is missing.")
        return result
    oldest = reports[-1].opening
    for anchor in anchors:  # those that belong to no segment here
        if oldest and anchor.log_id == oldest.previous.log_id:
            if anchor.size > oldest.previous.size or (
                anchor.size == oldest.previous.size and anchor.root != oldest.previous.root
            ):
                reports[-1].error("An anchor does not match the segment before this one.", 0)
            else:
                result.notes.append(
                    f"The anchor for {anchor.size} entries belongs to segment "
                    f"{first_segment - 1}, which was not checked."
                )
        else:
            result.errors.append(
                f"An anchor belongs to a different log, or to a segment that is not here (log_id "
                f"{anchor.log_id}). The log may have been replaced."
            )
    for names, kind in ((keys.mac, "MAC key"), (keys.public, "public key")):
        unused = len(names.keys() - keys.used - set(list(names)[:1]))
        if unused:
            # Otherwise a thief of the newest key could write all segments again with it.
            result.errors.append(
                f"{unused} old {kind}(s) that you gave made no segment here. If those segments "
                "are in an archive, leave the keys out."
            )

    result.segments = sum(report.number in snapshot.numbers for report in reports)
    result.root = reports[0].builder.root().hex()
    for report in reversed(reports):
        result.size += report.builder.size
        prefix = f"Segment {report.number}: " if last > 1 else ""
        result.errors += [prefix + message for message in report.errors]
        result.notes += [prefix + message for message in report.notes]
        if report.errors and result.first_bad_segment is None:
            result.first_bad_segment = report.number
            result.first_bad_seq = report.first_bad_seq
    del result.errors[MAX_ERRORS:]
    return result


def is_unfinished_segment(file: Path, size: int, head: Head | str) -> bool:
    """Whether a segment is what an interrupted rotation leaves: no entry of a user in it.

    It has at most its first line, and either no head yet or one that counts only this line.
    """
    if head != NO_HEAD and not (isinstance(head, Head) and head.size == 1):
        return False
    with open(file, "rb") as f:
        return len(f.readline(MAX_LINE_BYTES)) == size


def _is_unfinished_rotation(
    report: _Report, path: str | os.PathLike[str], snapshot: Snapshot
) -> bool:
    """Whether the newest segment holds nothing yet, and the one before it was not closed."""
    number, before = report.number, report.number - 1
    size = snapshot.sizes[number]
    if size is None or not is_unfinished_segment(
        segment_path(path, number), size, snapshot.heads[number]
    ):
        return False
    if not isinstance(snapshot.heads.get(before), Head) or snapshot.sizes[before] is None:
        return False
    older = _Report(before)
    _check_entries(older, segment_path(path, before), snapshot, None, None, {})
    return older.closing is None


def _check_segment(
    report: _Report,
    after: _Report | None,
    path: str | os.PathLike[str],
    snapshot: Snapshot,
    keys: _Keys,
    anchors: list[Head],
) -> None:
    """Check one segment. ``after`` is the report on the next one, or None for the newest."""
    head = snapshot.heads[report.number]
    link = after.opening.previous if after is not None and after.opening is not None else None
    if isinstance(head, str):
        report.error(head)
        head = None
    if head is not None:
        report.log_id = head.log_id
        _check_keys(report, head, link, newest=after is None, keys=keys)

    # Roots to compare on the way, by size.
    expected: dict[int, list[tuple[str, str]]] = {}
    if head is not None:
        expected.setdefault(head.size, []).append(("head", head.root))
    if link is not None:
        expected.setdefault(link.size, []).append(("next segment", link.root))
    for anchor in [a for a in anchors if head is not None and a.log_id == head.log_id]:
        anchors.remove(anchor)
        if keys.mac and keys.of_mac(anchor) != report.mac_key and report.mac_key in keys.mac:
            report.error(f"The anchor for {anchor.size} entries has a wrong authentication tag.")
        if (
            keys.public
            and report.public_key in keys.public
            and keys.of_signature(anchor) != report.public_key
        ):
            report.error(f"The anchor for {anchor.size} entries has a wrong signature.")
        expected.setdefault(anchor.size, []).append(("anchor", anchor.root))

    key = keys.mac.get(report.mac_key) if report.mac_key else None
    _check_entries(report, segment_path(path, report.number), snapshot, head, key, expected)

    size = report.builder.size
    for missing in sorted(expected):
        for source, _ in expected[missing]:
            report.error(
                f"The log has {size} entries but the {source} records {missing}. "
                "Entries were removed from the end.",
                size,
            )
    if head is not None and size > head.size:
        extra = size - head.size
        if keys.public and report.public_key:
            # Their tags only prove that somebody with the MAC key made them. The holder of
            # an old signed head could otherwise replace everything after it.
            report.error(
                f"{extra} entries are not covered by the signed head. If it is one, and a write "
                "was just interrupted, the next write removes it.",
                head.size,
            )
        elif key is not None and not report.errors:
            report.notes.append(f"{extra} authentic entries are newer than the head.")
        else:
            report.error(f"{extra} entries are not covered by the head.", head.size)
    if report.first_bad_seq is None:  # otherwise the rest was perhaps not read
        _check_neighbours(report, after, link, head)


def _check_keys(
    report: _Report, head: Head, link: Link | None, *, newest: bool, keys: _Keys
) -> None:
    report.mac_key = keys.of_mac(head)
    report.public_key = keys.of_signature(head)
    keys.used |= {name for name in (report.mac_key, report.public_key) if name}
    for names, found, stated, wrong in (
        (
            keys.mac,
            report.mac_key,
            link and link.mac_key,
            "The head's authentication tag is wrong.",
        ),
        (
            keys.public,
            report.public_key,
            link and link.public_key,
            "The head's signature is missing or wrong.",
        ),
    ):
        if not names:
            continue
        if newest:
            if found != next(iter(names)):
                report.error(wrong)
        elif found is None and (stated is None or stated in names):
            report.error(wrong)
        elif found is None:
            what = "was not signed" if stated == "" else "used a key that you did not give"
            report.notes.append(f"It {what}. It was checked through the segment after it.")
        elif stated is not None and found != stated:
            report.error("The next segment names another key for this one.")
    if link is not None:
        report.mac_key = report.mac_key or link.mac_key
        report.public_key = link.public_key if report.public_key is None else report.public_key


def _check_entries(
    report: _Report,
    file: Path,
    snapshot: Snapshot,
    head: Head | None,
    key: bytes | None,
    expected: dict[int, list[tuple[str, str]]],
) -> None:
    builder = report.builder

    def compare_roots() -> None:
        for source, root in expected.pop(builder.size, []):
            if root != builder.root().hex():
                report.error(f"The first {builder.size} entries do not match the {source}.")

    compare_roots()
    previous = genesis_hash(head.log_id) if head is not None else None
    remaining = snapshot.sizes[report.number]
    if remaining is None:
        report.error("The log file is missing.")
        return
    with open(file, "rb") as f:
        while remaining > 0:
            line = f.readline(min(remaining, MAX_LINE_BYTES + 1))
            if not line:
                break
            remaining -= len(line)
            seq = builder.size
            if not line.endswith(b"\n"):
                if remaining == 0 and len(line) <= MAX_LINE_BYTES:
                    report.notes.append(INTERRUPTED)
                else:
                    report.error(f"Entry {seq} is too long.", seq)
                break
            try:
                entry = Entry.from_line(line)
            except FormatError as e:
                if head is not None and seq == head.size and remaining == 0:
                    report.notes.append(INTERRUPTED)
                    break
                report.error(f"Entry {seq} is damaged: {e}. The rest was not checked.", seq)
                break
            if entry.seq != seq:
                report.error(f"Expected entry {seq} but found {entry.seq}.", seq)
            if previous is not None and entry.prev_hash != previous:
                report.error(f"Entry {seq} does not follow the one before it.", seq)
            actual_hash = entry.compute_hash()
            if entry.entry_hash != actual_hash:
                report.error(f"Entry {seq} was changed: its hash is wrong.", seq)
            if key is not None and not hmac.compare_digest(entry.mac, entry.compute_mac(key)):
                report.error(f"Entry {seq} has a wrong authentication tag.", seq)
            try:
                found = read_link(entry, report.closing)
            except FormatError as e:
                report.error(f"Entry {seq} is not allowed: {e}.", seq)
            else:
                report.opening = found if isinstance(found, Opening) else report.opening
                report.closing = found if isinstance(found, Closing) else report.closing
            previous = entry.entry_hash
            # The computed hash, so the root reflects what the file really says.
            builder.add(leaf_hash(bytes.fromhex(actual_hash)))
            compare_roots()
    if head is not None and builder.size == head.size and previous != head.last_hash:
        report.error("The last entry does not match the head.")


def _check_neighbours(
    report: _Report, after: _Report | None, link: Link | None, head: Head | None
) -> None:
    """Check that this segment, the one before it and the one after it name each other."""
    size = report.builder.size
    if (report.opening.segment if report.opening else 1) != report.number:
        report.error(f"This is not segment {report.number} of the log.", 0)
    if after is None:
        if report.closing is not None:
            report.error("It was finished, but the segment after it is missing.", size)
        return
    if report.closing is None:
        report.error("It was never finished, but there is a segment after it.", size)
        return
    if link is None:
        # The next segment is damaged or missing, which was already reported there.
        return
    if INTERRUPTED in report.notes:
        report.error("There is data behind its last entry.", size)
    if head is not None and head.log_id != link.log_id:
        report.error("The next segment belongs to a different log.")
    closing = report.closing
    for named, actual in (
        (closing.next_log_id, after.log_id),
        (closing.next_mac_key, after.mac_key),
        (closing.next_public_key, after.public_key),
    ):
        if actual is not None and named != actual:
            report.error("The next segment is not the one that this segment names.", size - 1)
            break
