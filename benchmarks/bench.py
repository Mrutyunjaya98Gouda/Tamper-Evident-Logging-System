"""Measures the library. Usage: python benchmarks/bench.py [entries of the large log]

The large log is written without waiting for the disk, because only reading it is measured.
"""

import os
import platform
import sys
import tempfile
import time
import tracemalloc
from pathlib import Path

from tamperlog import TamperEvidentLog, files, verify_log
from tamperlog import log as internals

KEY = b"b" * 32


def timed(work):
    start = time.perf_counter()
    result = work()
    return time.perf_counter() - start, result


def fill(log, count):
    for i in range(count):
        log.append("LOGIN", f"user-{i}", "Signed in", {"ip": "10.0.0.1"})


large = int(sys.argv[1]) if len(sys.argv) > 1 else 100_000
print(f"Python {platform.python_version()}, {os.cpu_count()} CPUs, {platform.machine()}")
with tempfile.TemporaryDirectory(dir=".") as directory:
    path = Path(directory) / "small.log"
    log = TamperEvidentLog.create(path, KEY)
    seconds, _ = timed(lambda: fill(log, 3_000))
    print(f"append, each one flushed to disk:  {3_000 / seconds:10,.0f} entries/s")

    path = Path(directory) / "large.log"
    internals.flush = files.flush = lambda _fd: None
    log = TamperEvidentLog.create(path, KEY)
    fill(log, large)
    print(f"size of an entry on the disk:      {path.stat().st_size / large:10,.0f} bytes")
    seconds, result = timed(lambda: verify_log(path, key=KEY))
    assert result.valid
    print(f"verify:                            {large / seconds:10,.0f} entries/s")
    seconds, log = timed(lambda: TamperEvidentLog.open(path, KEY))
    print(f"open a segment of {large:,} entries: {seconds:10.1f} s")
    seconds, _ = timed(lambda: log.inclusion_proof(large // 3))
    print(f"proof in this segment:             {seconds * 1000:10.0f} ms")
    tracemalloc.start()
    before = tracemalloc.get_traced_memory()[0]
    small = 5_000
    again = Path(directory) / "memory.log"
    log = TamperEvidentLog.create(again, KEY)
    fill(log, small)
    used = tracemalloc.get_traced_memory()[0] - before
    print(f"memory for an entry:               {used / small:10,.0f} bytes")
