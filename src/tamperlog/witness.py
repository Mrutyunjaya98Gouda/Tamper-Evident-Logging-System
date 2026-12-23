"""A witness: a small service on another machine that remembers the heads of a log.

It accepts a new head only with a proof that the log grew since the last one. A log
that was rolled back, replaced or rewritten is therefore refused, and the stored heads
are the anchors that :func:`tamperlog.verify_log` compares with the files. The witness
never sees an entry of the log, except the ones that connect two segments.
"""

import fcntl
import logging
import os
import re
import threading
import time
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field

from .files import flush, flush_directory
from .log import verify_consistency, verify_inclusion
from .records import Entry, Head, Opening, canonical, read_heads, read_link
from .web import BodyLimit, refuse_invalid_requests, requires

MAX_BODY_BYTES = 64 * 1024
_NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
_logger = logging.getLogger("tamperlog.witness")


class Conflict(Exception):
    """The head does not continue what the witness has seen."""


class HeadStore:
    """The heads of one log, oldest first, in a file that only grows."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.latest: Head | None = None
        self._lock = threading.Lock()
        self._fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            fcntl.flock(self._fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as e:
            os.close(self._fd)
            raise ValueError(f"Another witness uses {path}.") from e
        flush_directory(path.parent)
        data = path.read_bytes()
        complete = data[: data.rfind(b"\n") + 1]
        if complete != data:  # an interrupted write, which was never confirmed
            os.ftruncate(self._fd, len(complete))
        for head in read_heads(complete):
            self.latest = head

    def add(self, head: Head, proof: list[str], opening: dict[str, Any] | None) -> None:
        with self._lock:
            if head == self.latest:
                return
            _check_growth(self.latest, head, proof, opening)
            if self.latest and (head.log_id, head.size) == (self.latest.log_id, self.latest.size):
                return  # the same state of the log, sealed again after a crash
            record = canonical({"head": head.to_dict(), "received_ns": time.time_ns()}) + b"\n"
            end = os.fstat(self._fd).st_size
            try:
                if os.write(self._fd, record) != len(record):
                    raise OSError("The disk accepted only part of the head.")
                flush(self._fd)
            except OSError:
                os.ftruncate(self._fd, end)
                raise
            self.latest = head

    def read(self) -> str:
        with self._lock:
            return self.path.read_text(encoding="ascii")

    def close(self) -> None:
        os.close(self._fd)


def _check_growth(
    old: Head | None, new: Head, proof: list[str], opening: dict[str, Any] | None
) -> None:
    if old is None:
        return  # the first head is taken on trust
    path = {"proof": proof}
    try:
        if new.log_id == old.log_id:
            if new.size < old.size:
                raise Conflict(f"This log had {old.size} entries before.")
            if not verify_consistency(old, new, path):
                raise Conflict(f"The first {old.size} entries are not what they were.")
            return
        if opening is None:
            raise Conflict("This is a different log.")
        entry = Entry.from_line(canonical(opening))
        link = read_link(entry, None)
        if not isinstance(link, Opening) or not verify_inclusion(entry, path, new):
            raise Conflict("The proof for the first entry of the segment is wrong.")
    except ValueError as e:
        raise Conflict("The proof is malformed.") from e
    previous = link.previous
    if (previous.log_id, previous.size, previous.root) != (old.log_id, old.size, old.root):
        raise Conflict("The segment does not continue the one that was seen last.")


class NewHead(BaseModel):
    head: dict[str, Any]
    proof: list[str] = Field(default_factory=list, max_length=64)
    opening: dict[str, Any] | None = None


def create_witness(directory: str | os.PathLike[str], names: Iterable[str], token: str) -> FastAPI:
    """The service for the logs with these names. Other names are refused."""
    directory = Path(directory)
    allowed = requires(token)
    stores: dict[str, HeadStore] = {}
    for name in names:
        if not _NAME.fullmatch(name):
            raise ValueError(f"{name!r} is not a name: use a-z, 0-9, - and _.")
        stores[name] = HeadStore(directory / f"{name}.jsonl")
    if not stores:
        raise ValueError("Give the name of at least one log.")

    app = FastAPI(title="Witness for tamper-evident logs", version="2.0.0")
    app.add_middleware(BodyLimit, limit=MAX_BODY_BYTES)
    refuse_invalid_requests(app)

    def store(name: str) -> HeadStore:
        if name not in stores:
            raise HTTPException(404, "The witness was not set up for this log.")
        return stores[name]

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/logs/{name}/head", dependencies=allowed)
    def latest(name: str) -> dict[str, Any] | None:
        head = store(name).latest
        return head.to_dict() if head else None

    @app.get("/logs/{name}/heads", dependencies=allowed)
    def heads(name: str) -> PlainTextResponse:
        """All heads, one for each line. Use the answer as an anchor file."""
        return PlainTextResponse(store(name).read())

    @app.post("/logs/{name}/heads", dependencies=allowed)
    def add(name: str, new: NewHead) -> Any:
        found = store(name)
        try:
            head = Head.from_bytes(canonical(new.head))
        except ValueError as e:
            raise HTTPException(422, "This is not a head.") from e
        try:
            found.add(head, new.proof, new.opening)
        except Conflict as e:
            _logger.error("refused a head", extra={"log": name, "size": head.size, "why": str(e)})
            return JSONResponse({"detail": str(e)}, 409)
        return {"size": head.size, "log_id": head.log_id}

    def close() -> None:
        for each in stores.values():
            each.close()

    app.state.close = close
    return app
