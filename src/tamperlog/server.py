"""REST API. Needs the ``server`` extra.

Writers and readers have separate tokens, so an application that reports events
cannot read the log. There is no way to change or delete an entry.
"""

import hmac
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Annotated, Any

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from .anchor import Anchoring
from .log import IntegrityError, KeyChangedError, TamperEvidentLog
from .web import BodyLimit, requires

# An entry can have 1 MB on disk. Escapes there make it larger than here, never smaller.
MAX_BODY_BYTES = 1024 * 1024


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
    anchoring: Anchoring | None = None,
) -> FastAPI:
    writer, reader = requires(write_token), requires(read_token)
    if hmac.compare_digest(write_token.encode(), read_token.encode()):
        raise ValueError("The write and read tokens must be different.")

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        if anchoring:
            anchoring.start()
        yield
        if anchoring:
            anchoring.stop()

    app = FastAPI(title="Tamper-evident log", version="2.0.0", lifespan=lifespan)
    app.add_middleware(BodyLimit, limit=MAX_BODY_BYTES)

    @app.exception_handler(IntegrityError)
    def integrity_error(_request, _error) -> JSONResponse:
        return JSONResponse({"detail": "The log failed its integrity check."}, 503)

    @app.exception_handler(KeyChangedError)
    def key_changed(_request, _error) -> JSONResponse:
        return JSONResponse({"detail": "The keys were changed. Restart with the new ones."}, 503)

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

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
        try:
            found = log.entries(
                offset=offset, limit=limit, event_type=event_type, actor=actor, segment=segment
            )
            return [e.to_dict() for e in found]
        except IndexError as e:
            raise HTTPException(404, "No such segment.") from e

    @app.get("/entries/{entry_id}", dependencies=reader)
    def get_entry(entry_id: str) -> dict[str, Any]:
        found = log.locate(entry_id)
        if found is None:
            raise HTTPException(404, "No such entry.")
        return {"segment": found[0], "entry": found[1].to_dict()}

    @app.get("/head", dependencies=reader)
    def head() -> dict[str, Any]:
        return log.head.to_dict()

    @app.get("/verify", dependencies=reader)
    def verify() -> dict[str, Any]:
        result = log.verify()
        return {"valid": result.valid, **vars(result)}

    @app.get("/proofs/inclusion/{seq}", dependencies=reader)
    def inclusion(seq: int, segment: int | None = None) -> dict[str, Any]:
        try:
            return log.inclusion_proof(seq, segment)
        except IndexError as e:
            raise HTTPException(404, "No such entry.") from e

    @app.get("/proofs/consistency/{old_size}", dependencies=reader)
    def consistency(old_size: int, segment: int | None = None) -> dict[str, Any]:
        try:
            return log.consistency_proof(old_size, segment)
        except (ValueError, IndexError) as e:
            raise HTTPException(404, "The log never had that size.") from e

    return app
