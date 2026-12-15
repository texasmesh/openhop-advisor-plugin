import pytest

from advisor.constants import PLUGIN_ID

from openhop_fake import FakeOpenHop


@pytest.fixture
def openhop(tmp_path):
    """A fake plugin manager with this plugin registered; ``openhop.data`` is its data dir."""
    with FakeOpenHop(tmp_path / "state") as fake:
        fake.data = fake.add_plugin(PLUGIN_ID)
        yield fake
