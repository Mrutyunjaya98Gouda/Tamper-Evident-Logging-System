"""A consistent copy of a log that is in use."""

import os
from collections.abc import Iterator
from pathlib import Path
from typing import BinaryIO

from .files import MAX_LINE_BYTES, head_path, replace_file, segment_path
from .log import IntegrityError
from .records import FormatError, Head
from .verify import VerificationResult, take_snapshot, verify_log, writers_paused


def back_up(
    log: str | os.PathLike[str],
    directory: str | os.PathLike[str],
    *,
    key: bytes | None = None,
    public_key=None,
) -> VerificationResult:
    """Copy all segments into a directory and check the copy.

    Writers wait only while the sizes and heads are read. Files that are already in
    the directory from the last backup and did not change are not copied again. A
    backup that the log does not continue is never replaced: one of the two was changed.

    Give the current ``public_key`` or ``key`` to also refuse a log with forged entries or
    a forged head. Without one, only its inner consistency can be checked.
    """
    log, directory = Path(log), Path(directory)
    if directory.resolve() == log.resolve().parent:
        raise ValueError("The backup needs a different directory from the log.")
    with writers_paused(log):
        snapshot = take_snapshot(log)
    # The first segments can be in an archive already.
    options = {"key": key, "public_key": public_key, "first_segment": snapshot.numbers[0]}
    copies = [segment_path(directory / log.name, number) for number in snapshot.numbers]
    if any(copy.exists() for copy in copies):
        found = verify_log(log, snapshot=snapshot, **options)
        if not found.valid:
            raise IntegrityError(
                f"The log is not valid, so the backup was not touched: {' '.join(found.errors[:3])}"
            )
    for number, target in zip(snapshot.numbers, copies, strict=True):
        head, size = snapshot.heads[number], snapshot.sizes[number]
        source = segment_path(log, number)
        if not isinstance(head, Head) or size is None:
            raise ValueError(f"{source} or its head is missing or damaged. Verify the log first.")
        with open(source, "rb") as f:
            _copy(f, size, target)
        if not _is_same_state(head_path(target), head):
            replace_file(head_path(target), head.to_bytes())
    return verify_log(directory / log.name, **options)


def _is_same_state(target: Path, head: Head) -> bool:
    """Whether the backup has a head for these entries. A new one could have a forged tag."""
    try:
        old = Head.from_bytes(target.read_bytes())
    except (FileNotFoundError, FormatError):
        return False
    return (old.log_id, old.size, old.root) == (head.log_id, head.size, head.root)


def _copy(source: BinaryIO, size: int, target: Path) -> None:
    # The start of an interrupted write would differ from what comes there later.
    source.seek(max(0, size - MAX_LINE_BYTES))
    tail = source.read(min(size, MAX_LINE_BYTES))
    size -= len(tail) - (tail.rfind(b"\n") + 1)
    if target.exists():
        # The log only grows, so an older copy is the beginning of a newer one.
        if target.stat().st_size > size or not _is_beginning(target, source):
            raise IntegrityError(
                f"{target} is not an earlier state of the log, so it was not replaced. Verify "
                "both. For a new backup, use an empty directory."
            )
        if target.stat().st_size == size:
            return
    source.seek(0)
    replace_file(target, _first_bytes(source, size))


def _first_bytes(source: BinaryIO, size: int) -> Iterator[bytes]:
    while size > 0:
        data = source.read(min(size, 1024 * 1024))
        if not data:
            raise OSError("The log became shorter during the backup.")
        size -= len(data)
        yield data


def _is_beginning(target: Path, source: BinaryIO) -> bool:
    source.seek(0)
    with open(target, "rb") as f:
        while data := f.read(1024 * 1024):
            if source.read(len(data)) != data:
                return False
    return True
