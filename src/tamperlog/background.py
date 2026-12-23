"""Work that a server repeats while it runs."""

import threading
from abc import ABC, abstractmethod


class Background(ABC):
    def __init__(self, name: str, seconds: float) -> None:
        if seconds <= 0:
            raise ValueError("The time between two runs must be positive.")
        self.name, self.seconds = name, seconds
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, name=name, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self, timeout: float) -> None:
        self._stop.set()
        self._thread.join(timeout)

    @abstractmethod
    def work(self) -> None:
        """Must not raise."""

    @abstractmethod
    def is_healthy(self) -> bool: ...

    def last_work(self) -> None:  # noqa: B027  (most kinds of work need none)
        """Runs once after ``stop`` was called."""

    def _run(self) -> None:
        self.work()
        while not self._stop.wait(self.seconds):
            self.work()
        self.last_work()
