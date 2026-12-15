"""A faithful, trimmed fake of openHop's plugin manager (openHop 1.1.5, origin/main 633bced).

A real AF_UNIX server in a thread. Plugin processes are simulated: a plugin is just a
registered id with a state. Stdlib only. Every behaviour below mirrors
repeater/plugins/<file>:<line> in openHop:

Transport (ipc.py)
- one newline-terminated JSON request per connection, answered with
  ``{"id", "ok": true, "result"}`` or ``{"id", "ok": false, "error", "code"}``  ipc.py:227-279
- compact JSON, "\\n"-terminated                                     ipc.py:97-99
- request line capped at 8 MiB; an oversize/incomplete line closes the
  connection without an answer                                       ipc.py:25, 65-94, 216-222
- not an object -> 400 "request must be a JSON object"; unknown op ->
  400 "unknown op: 'x'"                                              ipc.py:233-240, 274-279
- 16 concurrent connections; the 17th gets (no id)
  ``{"ok": false, "error": "plugin IPC busy; retry later", "code": 503}``  ipc.py:22, 199-210
- plugin_id missing -> 400 "plugin_id is required"                   ipc.py:287-294
- socket path: ``<state>/plugin-manager.sock``, or when that is longer than 92 chars,
  ``<tempfile.gettempdir()>/openhop-plugin-<sha256(path)[:16]>.sock``  storage.py:372-394,
                                                                     ipc.py:26-38
- stale socket unlinked, chmod 0660, listen(16)                      ipc.py:138-159

Lifecycle and storage (manager.py, runtime.py, storage.py)
- layout ``<state>/plugins/<id>/data`` is the plugin's OPENHOP_PLUGIN_DATA
                                                       storage.py:27-70, 369; runtime.py:604
- status on an unknown id -> 404 "plugin not found: <id>"            manager.py:257-261
- status returns the status dict; ``state`` is UPPERCASE (DISABLED, STOPPED, STARTING,
  RUNNING, STOPPING, FAILED); a disabled plugin is DISABLED          runtime.py:35-41, 549-562,
                                                                     824-852

Not mirrored: install/enable/disable/restart/uninstall, catalogue ops, the crash supervisor.

Test hooks: ``delay[op] = seconds`` (a hanging manager); ``fail[op] = (message, code)``;
``requests`` records every request received.
"""

from __future__ import annotations

import hashlib
import json
import os
import socket
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Optional

MAX_CONNECTIONS = 16
MAX_LINE_BYTES = 8 * 1024 * 1024
DEFAULT_TIMEOUT = 30.0

DISABLED, STOPPED, STARTING, RUNNING, STOPPING, FAILED = (
    "DISABLED", "STOPPED", "STARTING", "RUNNING", "STOPPING", "FAILED")


class FakeError(Exception):
    """PluginManagerError / PluginIPCError: answered as {"ok": false, "error", "code"}."""

    def __init__(self, message: str, code: int = 400):
        super().__init__(message)
        self.code = code


def socket_path_for(state_dir: Path | str) -> Path:
    """storage.py:390-394: <state>/plugin-manager.sock, or the /tmp fallback past 92 chars."""
    candidate = Path(state_dir).expanduser().resolve() / "plugin-manager.sock"
    if len(str(candidate)) <= 92:
        return candidate
    digest = hashlib.sha256(candidate.as_posix().encode("utf-8")).hexdigest()[:16]
    return Path(tempfile.gettempdir()) / f"openhop-plugin-{digest}.sock"


class FakeOpenHop:
    """openHop's plugin manager (ipc.py + manager.py + runtime.py + storage.py), faked."""

    def __init__(self, state_dir: Path | str):
        self.state_dir = Path(state_dir).expanduser().resolve()
        self.root = self.state_dir / "plugins"  # storage.py:369
        self.socket_path = socket_path_for(self.state_dir)
        self.requests: list[dict[str, Any]] = []
        self.delay: dict[str, float] = {}
        self.fail: dict[str, tuple[str, int]] = {}
        self.plugins: dict[str, dict[str, Any]] = {}
        self._slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        self._sock: Optional[socket.socket] = None
        self._thread: Optional[threading.Thread] = None
        self._stop = threading.Event()

    def add_plugin(self, plugin_id: str, *, version: str = "0.1.0", enabled: bool = True,
                   state: str = RUNNING) -> Path:
        """Register a plugin and create its data dir; returns the data dir."""
        self.plugins[plugin_id] = {"version": version, "enabled": enabled, "state": state}
        data = self.data_dir(plugin_id)
        data.mkdir(parents=True, exist_ok=True)
        return data

    def data_dir(self, plugin_id: str) -> Path:
        """What openHop puts in the plugin's OPENHOP_PLUGIN_DATA (runtime.py:604)."""
        return self.root / plugin_id / "data"

    # ------------------------------------------------------------------ server

    def start(self) -> "FakeOpenHop":
        self.root.mkdir(parents=True, exist_ok=True)
        self.socket_path.parent.mkdir(parents=True, exist_ok=True)
        if self.socket_path.exists():
            self.socket_path.unlink()
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._sock.bind(str(self.socket_path))
        os.chmod(self.socket_path, 0o660)
        self._sock.listen(16)
        self._sock.settimeout(0.05)  # openHop polls every 1.0 s; shorter so tests stop fast
        self._stop.clear()
        self._thread = threading.Thread(target=self._serve_loop, name="fake-openhop",
                                        daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=3)
        if self._sock is not None:
            self._sock.close()
            self._sock = None
        if self.socket_path.exists():
            self.socket_path.unlink()

    def __enter__(self) -> "FakeOpenHop":
        return self.start()

    def __exit__(self, *exc: Any) -> None:
        self.stop()

    def _serve_loop(self) -> None:
        sock = self._sock
        assert sock is not None
        while not self._stop.is_set():
            try:
                conn, _ = sock.accept()
            except (socket.timeout, OSError):
                continue
            conn.setblocking(True)
            if not self._slots.acquire(blocking=False):
                try:
                    conn.settimeout(0.1)
                    _send(conn, {"ok": False, "error": "plugin IPC busy; retry later",
                                 "code": 503})
                except OSError:
                    pass
                finally:
                    conn.close()
                continue
            threading.Thread(target=self._worker, args=(conn,), daemon=True).start()

    def _worker(self, conn: socket.socket) -> None:
        try:
            self._handle(conn)
        except Exception:
            pass  # ipc.py:219-220: logged at debug, connection closed
        finally:
            conn.close()
            self._slots.release()

    def _handle(self, conn: socket.socket) -> None:
        conn.settimeout(DEFAULT_TIMEOUT)
        raw = _read_line(conn)
        if not raw:
            return
        req_id: Any = None
        try:
            request = json.loads(raw.decode("utf-8"))
            if not isinstance(request, dict):
                raise FakeError("request must be a JSON object", 400)
            self.requests.append(request)
            req_id = request.get("id")
            op = request.get("op")
            if op != "status":
                raise FakeError(f"unknown op: {op!r}", 400)
            if self.delay.get(op):
                self._stop.wait(self.delay[op])  # interrupted by stop(), so tests end fast
            if op in self.fail:
                message, code = self.fail[op]
                raise FakeError(message, code)
            _send(conn, {"id": req_id, "ok": True, "result": self.status(request)})
        except FakeError as exc:
            _send(conn, {"id": req_id, "ok": False, "error": str(exc), "code": int(exc.code)})

    def status(self, request: dict[str, Any]) -> dict[str, Any]:
        """ipc.py:287-294 and manager.py:257-261, then runtime.status_dict (runtime.py:824-852)."""
        plugin_id = request.get("plugin_id")
        if not isinstance(plugin_id, str) or not plugin_id.strip():
            raise FakeError("plugin_id is required", 400)
        info = self.plugins.get(plugin_id)
        if info is None:
            raise FakeError(f"plugin not found: {plugin_id}", 404)
        return {
            "id": plugin_id,
            "name": plugin_id,
            "version": info["version"],
            "enabled": info["enabled"],
            "state": info["state"] if info["enabled"] else DISABLED,  # runtime.py:549-562
            "pid": None,
            "last_exit_code": None,
            "data_dir": str(self.data_dir(plugin_id)),
        }


# ---------------------------------------------------------------------- helpers

def _send(conn: socket.socket, payload: dict[str, Any]) -> None:
    conn.sendall((json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8"))


def _read_line(conn: socket.socket) -> bytes:
    """ipc.py:65-94. Oversize or incomplete -> exception (connection closed, no answer)."""
    buf = bytearray()
    deadline = time.monotonic() + (conn.gettimeout() or DEFAULT_TIMEOUT)
    while True:
        end = buf.find(b"\n")
        if end >= 0:
            if end > MAX_LINE_BYTES:
                raise FakeError("IPC message too large", 413)
            return bytes(buf[:end])
        if len(buf) > MAX_LINE_BYTES:
            raise FakeError("IPC message too large", 413)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("IPC response deadline exceeded")
        conn.settimeout(remaining)
        chunk = conn.recv(min(4096, MAX_LINE_BYTES + 1 - len(buf)))
        if not chunk:
            if buf:
                raise FakeError("incomplete IPC message", 502)
            return b""
        buf.extend(chunk)
