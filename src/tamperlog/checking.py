"""Verifies the whole log again and again, so that tampering is noticed without a request."""

import logging
from typing import Any

from .background import Background
from .log import TamperEvidentLog

_logger = logging.getLogger("tamperlog.checking")


class Checking(Background):
    def __init__(self, log: TamperEvidentLog, seconds: float, **options: Any) -> None:
        super().__init__("checking", seconds)
        self._log, self._options = log, options
        self._valid = True

    def work(self) -> None:
        try:
            result = self._log.verify(**self._options)
        except Exception as e:  # an unreadable log is not a valid one
            self._valid = False
            _logger.critical("the log cannot be verified", extra={"why": str(e)})
            return
        self._valid = result.valid
        if result.valid:
            _logger.info("the log is valid", extra={"entries": result.size})
        else:
            _logger.critical("the log is not valid", extra={"errors": result.errors[:10]})

    def is_healthy(self) -> bool:
        return self._valid
