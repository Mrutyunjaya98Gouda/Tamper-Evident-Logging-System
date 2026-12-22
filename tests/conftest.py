import pytest

from tamperlog import TamperEvidentLog

KEY = b"k" * 32


@pytest.fixture
def path(tmp_path):
    return tmp_path / "audit.log"


@pytest.fixture
def log(path):
    """A log with five entries."""
    log = TamperEvidentLog.create(path, KEY)
    for i in range(5):
        log.append("LOGIN", f"user-{i}", "Signed in", {"n": i})
    return log
