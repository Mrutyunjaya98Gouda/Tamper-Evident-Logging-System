"""What both HTTP services need: tokens and a limit for the size of a request."""

import hmac
from typing import Annotated, Any

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

MIN_TOKEN_LENGTH = 32


def requires(token: str) -> list[Any]:
    """A dependency that accepts only this bearer token."""
    if len(token) < MIN_TOKEN_LENGTH:
        raise ValueError(f"A token needs at least {MIN_TOKEN_LENGTH} characters.")

    def check(authorization: Annotated[str | None, Header()] = None) -> None:
        if not hmac.compare_digest((authorization or "").encode(), f"Bearer {token}".encode()):
            raise HTTPException(401, "Missing or wrong token.", {"WWW-Authenticate": "Bearer"})

    return [Depends(check)]


def refuse_invalid_requests(app: FastAPI) -> None:
    """Say what is wrong without the input, which may be text that JSON cannot hold."""

    @app.exception_handler(RequestValidationError)
    def refuse(_request: Any, error: RequestValidationError) -> JSONResponse:
        problems = [{name: e[name] for name in ("type", "loc", "msg")} for e in error.errors()]
        return JSONResponse({"detail": problems}, 422)


class BodyLimit:
    """ASGI middleware that reads the body first and refuses one that is too large."""

    def __init__(self, app: Any, limit: int) -> None:
        self.app, self.limit = app, limit

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        chunks, size, more = [], 0, True
        while more:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            chunks.append(message.get("body", b""))
            size += len(chunks[-1])
            more = message.get("more_body", False)
            if size > self.limit:
                await send(
                    {
                        "type": "http.response.start",
                        "status": 413,
                        "headers": [
                            (b"content-type", b"application/json"),
                            (b"connection", b"close"),
                        ],
                    }
                )
                body = b'{"detail":"The request is too large."}'
                await send({"type": "http.response.body", "body": body})
                return
        body = b"".join(chunks)
        sent = False

        async def replay() -> Any:
            nonlocal sent
            if sent:
                return await receive()
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}

        await self.app(scope, replay, send)
