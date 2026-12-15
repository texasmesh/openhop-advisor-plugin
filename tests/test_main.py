import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

from advisor import main as main_module
from advisor.constants import PLUGIN_ID


def test_sigterm_exits_fast_with_a_hanging_manager(openhop):
    openhop.delay["status"] = 60  # the manager call will be blocked when SIGTERM arrives
    # PYTHONPATH: the child runs in the data dir and must still find the package.
    env = {**os.environ, "OPENHOP_PLUGIN_ID": PLUGIN_ID, "OPENHOP_PLUGIN_DATA": str(openhop.data),
           "OPENHOP_PLUGIN_SOCKET": str(openhop.socket_path),
           "PYTHONPATH": str(Path(main_module.__file__).parents[1])}
    proc = subprocess.Popen([sys.executable, "-m", main_module.__name__], env=env,
                            cwd=openhop.data, stderr=subprocess.PIPE)
    try:
        runtime = openhop.data / "runtime.json"
        deadline = time.monotonic() + 10
        while not (runtime.exists() and openhop.requests) and time.monotonic() < deadline:
            time.sleep(0.05)
        assert runtime.exists(), proc.poll()
        assert openhop.requests, "the service never called the manager"
        assert json.loads(runtime.read_text())["version"]

        started = time.monotonic()
        proc.send_signal(signal.SIGTERM)
        assert proc.wait(timeout=5) == 0
        assert time.monotonic() - started < 2
    finally:
        if proc.poll() is None:
            proc.kill()
        proc.wait()
        proc.stderr.close()
