"""Console entry point: ``openhop-advisor``."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import signal
import sys
import threading
from pathlib import Path

from .constants import DISPLAY_NAME

logger = logging.getLogger(__name__)

# openHop stops a plugin with SIGTERM to its process group and SIGKILLs it 5 s later
# (repeater/plugins/runtime.py). Leave well before that, even if shutdown stalls.
EXIT_DEADLINE_S = 0.9


async def _run(data_dir: Path) -> None:
    from .service import Service

    service = Service(data_dir)
    loop = asyncio.get_running_loop()
    watchdog: list[threading.Timer] = []

    def on_signal() -> None:
        service.stop()
        if not watchdog:  # backstop: force the exit if a clean stop takes too long
            timer = threading.Timer(EXIT_DEADLINE_S, _exit, args=(0,))
            timer.daemon = True
            watchdog.append(timer)
            timer.start()

    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, on_signal)
    await service.run()


def _exit(code: int) -> None:
    """Flush logs and leave now, without joining worker threads: one may be blocked in a
    manager call. State files were already written (atomically)."""
    for stream in (sys.stdout, sys.stderr):
        with contextlib.suppress(Exception):
            stream.flush()
    os._exit(code)


def main() -> None:
    """Log to stderr (openHop captures it), run the service, then exit at once. Not
    asyncio.run(): that waits for the default executor, i.e. for a blocked manager call."""
    logging.basicConfig(level=logging.INFO, stream=sys.stderr,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    code = 0
    loop = asyncio.new_event_loop()
    try:
        loop.run_until_complete(_run(Path(os.environ.get("OPENHOP_PLUGIN_DATA") or ".")))
    except BaseException:
        logger.exception("%s stopped on an error", DISPLAY_NAME)
        code = 1
    _exit(code)


if __name__ == "__main__":
    main()
