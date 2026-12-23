#!/usr/bin/env bash
# Fills a real, small file system. Needs root to mount it: sudo tests/scripts/full_disk.sh PYTHON
set -euo pipefail
python=${1:-python3}
work=$(mktemp -d)
trap 'umount "$work"; rmdir "$work"' EXIT
mount -t tmpfs -o size=512k tmpfs "$work"
"$python" - "$work" <<'EOF'
import errno, sys
from pathlib import Path
from tamperlog import TamperEvidentLog, verify_log

folder, key = Path(sys.argv[1]), b"k" * 32
path, ballast = folder / "audit.log", folder / "ballast"
ballast.write_bytes(b"x" * 100_000)
log = TamperEvidentLog.create(path, key, segment_bytes=60_000)
confirmed, failures = [], 0


def fill():
    """Write until the disk is full, and go on trying. Any refusal may come at any point."""
    global failures
    failed = 0
    for i in range(5_000):
        try:
            confirmed.append(log.append("E", str(len(confirmed)), "x" * (i % 7 * 300)).id)
        except OSError as e:
            assert e.errno == errno.ENOSPC or "only part" in str(e), e
            failed += 1
            if failed == 200:
                break
    assert failed == 200, "the disk was never full"
    failures += failed


def check(what):
    result = verify_log(path, key=key)
    assert result.valid, result.errors
    seen = [e.id for e in log.entries(event_type="E")]
    # An entry can be there although its head could not be written. The caller got an error.
    assert set(confirmed) <= set(seen), "a confirmed entry is gone"
    print(f"{what}: {len(confirmed)} confirmed, {len(seen)} in the log, {result.segments} segments")


fill()
check("disk full")
ballast.unlink()
log = TamperEvidentLog.open(path, key, segment_bytes=60_000)
before = len(confirmed)
fill()
assert len(confirmed) > before
check("after some space was freed and used again")
assert failures == 400 and log.segment > 2
EOF
echo "a full disk loses no confirmed entry"
