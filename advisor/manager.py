"""A minimal client for openHop's plugin-manager socket.

openHop's IPC is newline-delimited JSON over an AF_UNIX socket: one request per
connection, ``{"id", "op", ...params}``, answered by ``{"id", "ok": true, "result"}`` or
``{"id", "ok": false, "error"}`` (repeater/plugins/ipc.py). Blocking: call it from a thread.
"""

from __future__ import annotations

import hashlib
import json
import os
import socket
import tempfile
from pathlib import Path
from typing import Any

IPC_TIMEOUT_S = 30.0
MAX_RESPONSE_BYTES = 8 * 1024 * 1024
_MAX_SOCKET_PATH_CHARS = 92  # the limit for an AF_UNIX path; openHop falls back past it


class ManagerError(Exception):
    """A short, path-free message that is safe to show in the UI."""


def manager_socket(data_dir: Path) -> Path:
    """Where openHop's plugin manager listens.

    $OPENHOP_PLUGIN_SOCKET wins when set. Otherwise it is <state>/plugin-manager.sock, where a
    plugin's data dir is <state>/plugins/<id>/data. When that path is over 92 characters
    openHop binds <tmpdir>/openhop-plugin-<sha256(path)[:16]>.sock instead
    (storage.py resolve_plugin_socket_path).
    """
    env = os.environ.get("OPENHOP_PLUGIN_SOCKET")
    if env:
        return Path(env)
    resolved = Path(data_dir).resolve()
    state = resolved.parents[2] if len(resolved.parents) > 2 else resolved.parent
    candidate = state / "plugin-manager.sock"
    if len(str(candidate)) <= _MAX_SOCKET_PATH_CHARS:
        return candidate
    digest = hashlib.sha256(candidate.as_posix().encode("utf-8")).hexdigest()[:16]
    return Path(tempfile.gettempdir()) / f"openhop-plugin-{digest}.sock"


class PluginManager:
    def __init__(self, socket_path: Path):
        self.socket_path = Path(socket_path)

    def call(self, op: str, **params: Any) -> Any:
        """Send one request, return the reply's "result". Raises ManagerError on any failure."""
        request = {"id": 1, "op": op, **params}
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.settimeout(IPC_TIMEOUT_S)
            try:
                sock.connect(str(self.socket_path))
                sock.sendall((json.dumps(request, separators=(",", ":")) + "\n").encode())
                line = self._read_line(sock)
            except socket.timeout:
                raise ManagerError("the plugin manager did not answer in time") from None
            except OSError as exc:
                # strerror only: an OSError's str() can carry the socket path.
                raise ManagerError("the plugin manager is not reachable (%s)"
                                   % (exc.strerror or type(exc).__name__)) from None
        finally:
            sock.close()
        try:
            reply = json.loads(line)
        except ValueError:
            raise ManagerError("unreadable answer from the plugin manager") from None
        if not isinstance(reply, dict):
            raise ManagerError("unexpected answer from the plugin manager")
        if not reply.get("ok"):
            raise ManagerError(_short_error(reply.get("error"), op))
        return reply.get("result")

    @staticmethod
    def _read_line(sock: socket.socket) -> bytes:
        buf = b""
        while b"\n" not in buf:  # a reply may arrive split across several recv() calls
            chunk = sock.recv(65536)
            if not chunk:
                raise ManagerError("the plugin manager closed the connection")
            buf += chunk
            if len(buf) > MAX_RESPONSE_BYTES:
                raise ManagerError("the plugin manager's answer is too large")
        return buf.split(b"\n", 1)[0]

    def status(self, plugin_id: str) -> dict[str, Any]:
        """The plugin's status dict: id, name, version, enabled, state (UPPERCASE), pid, ..."""
        result = self.call("status", plugin_id=plugin_id)
        if not isinstance(result, dict):
            raise ManagerError("unexpected status from the plugin manager")
        return result


def _short_error(error: Any, op: str) -> str:
    """openHop's error text if it is a short one-liner, else a generic one: its errors can
    carry absolute paths, which do not belong in a UI."""
    msg = str(error or "").strip()
    if not msg or "/" in msg or "\\" in msg or "\n" in msg:
        return "plugin manager: %s failed (see openHop's plugin logs)" % op
    return msg[:200]
