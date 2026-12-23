"""Where a log keeps its files, and how they get to the disk."""

import fcntl
import os
import re
import tempfile
from collections.abc import Iterable
from pathlib import Path

MAX_LINE_BYTES = 1024 * 1024


def head_path(log_path: str | os.PathLike[str]) -> Path:
    return Path(f"{os.fspath(log_path)}.head")


def segment_path(log_path: str | os.PathLike[str], number: int) -> Path:
    """The first segment has the name of the log, so a log without rotation is one file."""
    return Path(log_path) if number == 1 else Path(f"{os.fspath(log_path)}.{number:06d}")


def segment_numbers(log_path: str | os.PathLike[str]) -> list[int]:
    """The segments that have at least one of their two files, oldest first."""
    log_path = Path(log_path)
    pattern = re.compile(re.escape(log_path.name) + r"\.([0-9]{6,})(\.head)?")
    found = {1} if log_path.exists() or head_path(log_path).exists() else set()
    for name in os.listdir(log_path.parent):
        match = pattern.fullmatch(name)
        # The second condition refuses other spellings of a number, such as 0000002.
        if match and int(match[1]) > 1 and f"{int(match[1]):06d}" == match[1]:
            found.add(int(match[1]))
    return sorted(found)


def flush(fd: int) -> None:
    """Wait until the data is on the disk itself."""
    if hasattr(fcntl, "F_FULLFSYNC"):  # On macOS, fsync stops at the drive's cache.
        try:
            fcntl.fcntl(fd, fcntl.F_FULLFSYNC)
            return
        except OSError:
            pass  # not every file system supports it
    os.fsync(fd)


def flush_directory(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY)
    try:
        flush(fd)
    finally:
        os.close(fd)


def replace_file(path: Path, data: bytes | Iterable[bytes], mode: int = 0o600) -> None:
    """Write a file as a whole or not at all. When this returns, it is on the disk."""
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}-")
    try:
        with os.fdopen(fd, "wb") as f:
            os.fchmod(f.fileno(), mode)
            f.writelines([data] if isinstance(data, bytes) else data)
            f.flush()
            flush(f.fileno())
        os.replace(temporary, path)
    except BaseException:
        os.unlink(temporary)
        raise
    flush_directory(path.parent)
