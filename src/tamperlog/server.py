"""REST API. Needs the ``server`` extra.

Writers and readers have separate tokens, so an application that reports events
cannot read the log. There is no way to change or delete an entry.
"""

import hmac
import logging
import shutil
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager
from typing import Annotated, Any

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from .background import Background
from .log import IntegrityError, KeyChangedError, TamperEvidentLog
from .web import BodyLimit, refuse_invalid_requests, requires

# An entry can have 1 MB on disk. Escapes there make it larger than here, never smaller.
MAX_BODY_BYTES = 1024 * 1024
MIN_FREE_BYTES = 64 * 1024 * 1024
STOP_SECONDS = 30
_logger = logging.getLogger("tamperlog.server")


class NewEntry(BaseModel):
    event_type: str = Field(min_length=1, max_length=64, examples=["LOGIN_FAILURE"])
    actor: str = Field(min_length=1, max_length=256, examples=["alice@example.com"])
    description: str = Field(default="", max_length=4096)
    metadata: dict[str, Any] = Field(default_factory=dict)


def create_app(
    log: TamperEvidentLog,
    *,
    write_token: str,
    read_token: str,
    background: Sequence[Background] = (),
    verify_options: dict[str, Any] | None = None,
) -> FastAPI:
    writer, reader = requires(write_token), requires(read_token)
    if hmac.compare_digest(write_token.encode(), read_token.encode()):
        raise ValueError("The write and read tokens must be different.")

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        for work in background:
            work.start()
        yield
        for work in background:
            work.stop(STOP_SECONDS)

    app = FastAPI(title="Tamper-evident log", version="2.0.0", lifespan=lifespan)
    app.add_middleware(BodyLimit, limit=MAX_BODY_BYTES)
    refuse_invalid_requests(app)

    @app.exception_handler(IntegrityError)
    def integrity_error(_request, error) -> JSONResponse:
        _logger.critical("the log failed its integrity check", extra={"why": str(error)})
        return JSONResponse({"detail": "The log failed its integrity check."}, 503)

    @app.exception_handler(KeyChangedError)
    def key_changed(_request, error) -> JSONResponse:
        _logger.critical("the log has other keys", extra={"why": str(error)})
        return JSONResponse({"detail": "The keys were changed. Restart with the new ones."}, 503)

    @app.exception_handler(OSError)
    def os_error(_request, error) -> JSONResponse:
        _logger.error("the log cannot be used", extra={"why": str(error)})
        return JSONResponse({"detail": "The log cannot be written or read now."}, 503)

    @app.get("/health")
    def health() -> JSONResponse:
        """Names what is wrong, without details, because it needs no token."""
        problems = [work.name for work in background if not work.is_healthy()]
        try:
            log.refresh()
            if shutil.disk_usage(log.path.parent).free < MIN_FREE_BYTES:
                problems.append("disk space")
        except (IntegrityError, KeyChangedError, OSError):
            problems.append("log")
        status = "failing" if problems else "ok"
        return JSONResponse({"status": status, "problems": problems}, 503 if problems else 200)

    @app.post("/entries", status_code=201, dependencies=writer)
    def append(entry: NewEntry) -> dict[str, Any]:
        try:
            saved, segment, head = log.append_with_receipt(
                entry.event_type, entry.actor, entry.description, entry.metadata
            )
        except ValueError as e:
            raise HTTPException(422, str(e)) from e
        # The head is the writer's receipt. Later heads must be consistent with it.
        return {"segment": segment, "entry": saved.to_dict(), "head": head.to_dict()}

    @app.get("/entries", dependencies=reader)
    def list_entries(
        offset: Annotated[int, Query(ge=0)] = 0,
        limit: Annotated[int, Query(ge=1, le=1000)] = 100,
        event_type: str | None = None,
        actor: str | None = None,
        segment: int | None = None,
    ) -> list[dict[str, Any]]:
        log.refresh()
        try:
            found = log.entries(
                offset=offset, limit=limit, event_type=event_type, actor=actor, segment=segment
            )
            return [e.to_dict() for e in found]
        except IndexError as e:
            raise HTTPException(404, "No such segment.") from e

    @app.get("/entries/{entry_id}", dependencies=reader)
    def get_entry(entry_id: str) -> dict[str, Any]:
        log.refresh()
        found = log.locate(entry_id)
        if found is None:
            raise HTTPException(404, "No such entry.")
        return {"segment": found[0], "entry": found[1].to_dict()}

    @app.get("/head", dependencies=reader)
    def head() -> dict[str, Any]:
        log.refresh()
        return log.head.to_dict()

    @app.get("/verify", dependencies=reader)
    def verify() -> dict[str, Any]:
        result = log.verify(**(verify_options or {}))
        return {"valid": result.valid, **vars(result)}

    @app.get("/proofs/inclusion/{seq}", dependencies=reader)
    def inclusion(seq: int, segment: int | None = None) -> dict[str, Any]:
        log.refresh()
        try:
            return log.inclusion_proof(seq, segment)
        except IndexError as e:
            raise HTTPException(404, "No such entry.") from e

    @app.get("/proofs/consistency/{old_size}", dependencies=reader)
    def consistency(old_size: int, segment: int | None = None) -> dict[str, Any]:
        log.refresh()
        try:
            return log.consistency_proof(old_size, segment)
        except (ValueError, IndexError) as e:
            raise HTTPException(404, "The log never had that size.") from e

    return app
