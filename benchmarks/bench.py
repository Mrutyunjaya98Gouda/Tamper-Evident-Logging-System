"""Measures append and verify speed. Usage: python benchmarks/bench.py [entries]"""

import sys
import tempfile
import time
from pathlib import Path

from tamperlog import TamperEvidentLog, verify_log

count = int(sys.argv[1]) if len(sys.argv) > 1 else 5_000
key = b"b" * 32
with tempfile.TemporaryDirectory(dir=".") as directory:
    path = Path(directory) / "bench.log"
    log = TamperEvidentLog.create(path, key)
    start = time.perf_counter()
    for i in range(count):
        log.append("LOGIN", f"user-{i}", "Signed in", {"ip": "10.0.0.1"})
    appended = time.perf_counter() - start
    start = time.perf_counter()
    assert verify_log(path, key=key).valid
    verified = time.perf_counter() - start
    print(f"append: {count / appended:,.0f} entries/s, each one flushed to disk")
    print(f"verify: {count / verified:,.0f} entries/s")
