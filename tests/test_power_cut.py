"""What can be on a disk after the power failed, sector by sector.

Everything that was flushed is there. Of a write that was not flushed yet, any part can be
there: the file can have its new length, while some sectors still hold zeros.
"""

import random

import pytest
from conftest import KEY

from tamperlog import TamperEvidentLog, verify_log
from tamperlog.files import head_path, segment_path

SECTOR = 512


def torn(data, start, seed):
    """``data`` at the offset ``start`` of a file, with only some of its sectors written."""
    choose = random.Random(seed)  # noqa: S311
    length = choose.choice([0, len(data), choose.randrange(len(data) + 1)])
    share = choose.choice([0, 0.2, 0.5, 0.8, 1])
    result, at = bytearray(length), 0
    while at < length:
        end = min(length, at + SECTOR - (start + at) % SECTOR)
        if choose.random() < share:
            result[at:end] = data[at:end]
        at = end
    return bytes(result)


def check(path, confirmed):
    """All confirmed entries are there, before and after the next write."""
    result = verify_log(path, key=KEY)
    assert result.valid, result.errors
    log = TamperEvidentLog.open(path, KEY)
    log.append("AFTER", "a")
    entries = [e.to_line() for e in log.entries()]
    assert entries[: len(confirmed)] == confirmed
    result = verify_log(path, key=KEY)
    assert result.valid and not result.notes
    return log


@pytest.mark.parametrize("size", [0, 700, 5_000])
def test_during_an_append(log, path, size):
    whole, head = path.read_bytes(), head_path(path).read_bytes()
    log.append("E", "a", "x" * size)
    line = path.read_bytes()[len(whole) :]
    outcomes = set()
    for seed in range(200):
        path.write_bytes(whole + torn(line, len(whole), seed))
        head_path(path).write_bytes(head)
        outcomes.add(len(check(path, whole.splitlines(keepends=True))))
    assert outcomes == {6, 7}  # the entry was lost, or it was there as a whole


def test_during_a_rotation(log, path):
    second = segment_path(path, 2)
    whole, head = path.read_bytes(), head_path(path).read_bytes()
    confirmed = whole.splitlines(keepends=True)
    log.rotate()
    closing = path.read_bytes()[len(whole) :]
    new, new_head = second.read_bytes(), head_path(second).read_bytes()

    def restore(closing_part, new_part, with_head):
        path.write_bytes(whole + closing_part)
        head_path(path).write_bytes(head)
        second.write_bytes(new_part)
        head_path(second).unlink(missing_ok=True)
        if with_head:
            head_path(second).write_bytes(new_head)

    segments = set()
    for seed in range(150):
        # First the new segment is written. Its head comes after its entry was flushed.
        restore(b"", torn(new, 0, seed), with_head=False)
        assert check(path, confirmed).segment == 1
        # Then the old segment is closed.
        restore(torn(closing, len(whole), seed), new, with_head=True)
        segments.add(check(path, confirmed).segment)
    assert segments == {1, 2}
