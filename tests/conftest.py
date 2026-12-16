import pytest

from advisor.constants import PLUGIN_ID

from openhop_fake import FakeOpenHop


@pytest.fixture
def openhop(tmp_path):
    """A fake plugin manager with this plugin registered; ``openhop.data`` is its data dir."""
    with FakeOpenHop(tmp_path / "state") as fake:
        fake.data = fake.add_plugin(PLUGIN_ID)
        yield fake


@pytest.fixture(autouse=True)
def hard_test_deadline():
    """Fail a test that runs past 90 s instead of hanging the suite. SIGALRM interrupts
    even a busy loop that never yields to the event loop (the slowest test takes ~3 s)."""
    import signal
    if not hasattr(signal, "SIGALRM"):
        yield
        return

    def boom(signum, frame):
        raise TimeoutError("test exceeded its 90 s hard deadline")

    old = signal.signal(signal.SIGALRM, boom)
    signal.alarm(90)
    try:
        yield
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, old)
