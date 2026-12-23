"""Sends the heads of a log to a witness on another machine. See :mod:`tamperlog.witness`."""

import json
import logging
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from .log import TamperEvidentLog
from .records import Head, canonical

TIMEOUT_SECONDS = 10
MAX_ANSWER_BYTES = 64 * 1024
_logger = logging.getLogger("tamperlog.anchor")


class AnchorRefused(Exception):
    """The witness remembers another history. One of the two was changed."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect would send the token to another address."""

    def redirect_request(self, *_args: Any, **_kwargs: Any) -> None:
        return None


class Witness:
    def __init__(self, url: str, name: str, token: str) -> None:
        parts = urllib.parse.urlsplit(url)
        local = parts.hostname in ("localhost", "127.0.0.1", "::1")
        if parts.scheme != "https" and not (parts.scheme == "http" and local):
            raise ValueError("The address of the witness must start with https://.")
        if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", name):
            raise ValueError("The name may have a-z, 0-9, - and _.")
        if not token:
            raise ValueError("TAMPERLOG_WITNESS_TOKEN is not set.")
        self._url = f"{url.rstrip('/')}/logs/{name}"
        self._token = token
        self._opener = urllib.request.build_opener(_NoRedirect)

    def _call(self, path: str, body: dict[str, Any] | None = None) -> Any:
        request = urllib.request.Request(  # noqa: S310  (the scheme was checked)
            self._url + path,
            data=canonical(body) if body is not None else None,
            headers={"Authorization": f"Bearer {self._token}", "Content-Type": "application/json"},
        )
        try:
            with self._opener.open(request, timeout=TIMEOUT_SECONDS) as answer:
                return json.loads(answer.read(MAX_ANSWER_BYTES))
        except urllib.error.HTTPError as e:
            with e:
                text = e.read(1000).decode(errors="replace")
            if e.code == 409:
                raise AnchorRefused(f"The witness refused the head: {text}") from e
            raise OSError(f"The witness answered {e.code}: {text}") from e
        except ValueError as e:
            raise OSError("The answer of the witness is not JSON.") from e

    def anchor(self, log: TamperEvidentLog) -> Head:
        """Bring the witness up to date, with a proof for every step. Returns its new head."""
        log.refresh()
        answer = self._call("/head")
        if answer is None:
            # The witness starts with the oldest segment, so that no step is missing.
            number, known = log.oldest_segment, None
        else:
            known = Head.from_bytes(canonical(answer))
            number = log.segment_with(known.log_id)
            if number is None:
                raise AnchorRefused("The witness knows a log that is not here.")
        # Segments that a rotation adds from now on wait for the next time.
        last = log.segment
        head, proof = log.head_of(number), []
        if known and known.size:
            try:
                grown = log.consistency_proof(known.size, number)
            except ValueError as e:
                raise AnchorRefused(
                    f"The witness has seen {known.size} entries, but there are fewer here."
                ) from e
            head, proof = Head(**grown["head"]), grown["proof"]
        # Also when nothing is new, because the witness then compares the roots.
        self._call("/heads", {"head": head.to_dict(), "proof": proof})
        for following in range(number + 1, last + 1):
            first = log.inclusion_proof(0, following)
            head = Head(**first["head"])
            opening = log.entry(0, following).to_dict()
            self._call(
                "/heads", {"head": first["head"], "proof": first["proof"], "opening": opening}
            )
        return head


class Anchoring:
    """Anchors a log in the background. It never stops the log from being written."""

    def __init__(self, log: TamperEvidentLog, witness: Witness, seconds: float) -> None:
        if seconds <= 0:
            raise ValueError("The time between two anchors must be positive.")
        self._log, self._witness, self._seconds = log, witness, seconds
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, name="anchoring", daemon=True)
        self._last_success = time.monotonic()
        self.refused = False

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        """Anchor once more, so that a normal stop leaves nothing unprotected."""
        self._stop.set()
        self._thread.join(3 * TIMEOUT_SECONDS)

    def is_healthy(self) -> bool:
        """False after a refusal, or when several attempts in a row failed."""
        late = time.monotonic() - self._last_success > 3 * self._seconds + TIMEOUT_SECONDS
        return not self.refused and not late

    def _run(self) -> None:
        stopping = False
        while True:
            try:
                head = self._witness.anchor(self._log)
            except AnchorRefused as e:
                self.refused = True
                _logger.critical("the witness remembers another history", extra={"why": str(e)})
            except Exception as e:  # the thread must survive everything
                _logger.warning("anchoring failed", extra={"why": str(e)})
            else:
                self.refused = False
                self._last_success = time.monotonic()
                _logger.debug("anchored", extra={"size": head.size})
            if stopping:
                return
            stopping = self._stop.wait(self._seconds)
