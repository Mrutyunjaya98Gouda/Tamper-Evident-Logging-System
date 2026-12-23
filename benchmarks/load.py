"""Puts a real server under load. Usage: python benchmarks/load.py [seconds for each step]

Clients are processes on the same machine, so they take CPU time from the server. Every
confirmed entry must be in the log at the end.
"""

import http.client
import json
import multiprocessing
import os
import secrets
import socket
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from tamperlog import TamperEvidentLog, verify_log
from tamperlog.keys import create_mac_key

BODY = json.dumps({"event_type": "LOAD", "actor": "client", "metadata": {"ip": "10.0.0.1"}})


def client(port, token, until, results):
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    times, refused = [], 0
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    while time.time() < until:
        start = time.perf_counter()
        try:
            connection.request("POST", "/entries", BODY, headers)
            reply = connection.getresponse()
            reply.read()
        except (OSError, http.client.HTTPException):
            connection.close()
            refused += 1
            continue
        if reply.status == 201:
            times.append(time.perf_counter() - start)
        else:
            refused += 1
            connection.close()
    results.put((times, refused))


def main():
    seconds = float(sys.argv[1]) if len(sys.argv) > 1 else 5
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    with tempfile.TemporaryDirectory(dir=".") as directory:
        path, key_file = Path(directory) / "a.log", Path(directory) / "key"
        key = create_mac_key(key_file)
        TamperEvidentLog.create(path, key)
        token = secrets.token_hex(32)
        tokens = {
            "TAMPERLOG_WRITE_TOKEN": token,
            "TAMPERLOG_READ_TOKEN": secrets.token_hex(32),
        }
        command = [sys.executable, "-m", "tamperlog.cli", "serve", path, "--key", key_file]
        server = subprocess.Popen(
            [*command, "--port", str(port)], env=os.environ | tokens, stderr=subprocess.DEVNULL
        )
        try:
            while True:
                try:
                    socket.create_connection(("127.0.0.1", port), 1).close()
                    break
                except OSError:
                    time.sleep(0.1)
            confirmed = 0
            print("clients  entries/s   median      99 %   refused")
            for clients in (1, 8, 64, 400):
                results = multiprocessing.Queue()
                until = time.time() + seconds
                workers = [
                    multiprocessing.Process(target=client, args=(port, token, until, results))
                    for _ in range(clients)
                ]
                for w in workers:
                    w.start()
                answers = [results.get() for _ in workers]
                for w in workers:
                    w.join()
                times = [t * 1000 for some, _ in answers for t in some]
                confirmed += len(times)
                slow = statistics.quantiles(times, n=100)[98]
                print(
                    f"{clients:7} {len(times) / seconds:10,.0f} {statistics.median(times):6.0f} ms"
                    f" {slow:6.0f} ms {sum(r for _, r in answers):9,}"
                )
        finally:
            server.terminate()
            server.wait()
        result = verify_log(path, key=key)
        assert result.valid and result.size >= confirmed, result
        print(f"{confirmed:,} confirmed, {result.size:,} in the log, and it is valid")


if __name__ == "__main__":
    main()
