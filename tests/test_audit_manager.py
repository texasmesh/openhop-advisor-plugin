"""Audit additions (1.0.0 readiness): the plugin-manager client against hostile or broken
answers (nothing may leak a path, hang, or raise anything but ManagerError)."""

import json
import os
import shutil
import socket
import tempfile
import threading

import pytest

from advisor import manager as manager_mod
from advisor.manager import ManagerError, PluginManager, manager_socket


class Server:
    """A one-shot unix-socket server; ``handler(conn)`` decides what to send."""

    def __init__(self, handler):
        self.dir = tempfile.mkdtemp(prefix="advmgr", dir="/tmp")     # short: AF_UNIX path limit
        self.path = os.path.join(self.dir, "m.sock")
        self.requests = []
        self._srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._srv.bind(self.path)
        self._srv.listen(1)
        self._srv.settimeout(5)
        self._thread = threading.Thread(target=self._run, args=(handler,), daemon=True)
        self._thread.start()

    def _run(self, handler):
        try:
            conn, _ = self._srv.accept()
        except OSError:
            return
        with conn:
            conn.settimeout(5)
            buf = b""
            try:
                while b"\n" not in buf:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    buf += chunk
                self.requests.append(buf)
                handler(conn)
            except OSError:
                pass

    def close(self):
        self._srv.close()
        self._thread.join(2)
        shutil.rmtree(self.dir, ignore_errors=True)


def serve(handler):
    srv = Server(handler)
    return srv, PluginManager(srv.path)


def reply(obj):
    return lambda conn: conn.sendall((json.dumps(obj) + "\n").encode())


def test_a_good_answer_returns_its_result_and_the_request_is_one_json_line():
    srv, mgr = serve(reply({"ok": True, "result": {"id": "x", "state": "RUNNING"}}))
    try:
        assert mgr.status("advisor") == {"id": "x", "state": "RUNNING"}
        [req] = srv.requests
        assert req.endswith(b"\n") and json.loads(req) == {"id": 1, "op": "status",
                                                           "plugin_id": "advisor"}
    finally:
        srv.close()


def test_an_answer_split_over_several_writes_is_reassembled():
    def slow(conn):
        data = (json.dumps({"ok": True, "result": {"n": 1}}) + "\n").encode()
        for i in range(0, len(data), 3):
            conn.sendall(data[i:i + 3])
    srv, mgr = serve(slow)
    try:
        assert mgr.call("status", plugin_id="a") == {"n": 1}
    finally:
        srv.close()


@pytest.mark.parametrize("handler, text", [
    (lambda c: c.sendall(b"not json\n"), "unreadable"),
    (lambda c: c.sendall(b"[1, 2]\n"), "unexpected"),
    (lambda c: c.sendall(b"null\n"), "unexpected"),
    (lambda c: c.sendall(b'"ok"\n'), "unexpected"),
    (lambda c: c.sendall(b'{"ok": true'), "closed"),                    # no newline, then EOF
    (lambda c: None, "closed"),                                         # immediate EOF
    (lambda c: c.sendall(b"\xff\xfe\n"), "unreadable"),
])
def test_malformed_answers_are_manager_errors(handler, text):
    srv, mgr = serve(handler)
    try:
        with pytest.raises(ManagerError, match=text):
            mgr.call("status", plugin_id="a")
    finally:
        srv.close()


@pytest.mark.parametrize("error", ["/Users/me/.openhop/plugins/x/data failed",
                                   "C:\\Users\\me\\x", "line one\nline two", "", None, 0,
                                   {"path": "/etc/passwd"}])
def test_error_text_with_paths_or_newlines_never_reaches_the_ui(error):
    srv, mgr = serve(reply({"ok": False, "error": error}))
    try:
        with pytest.raises(ManagerError) as exc:
            mgr.call("status", plugin_id="a")
        msg = str(exc.value)
        assert "/" not in msg.replace("(see openHop's plugin logs)", "") and "\\" not in msg
        assert "\n" not in msg and "passwd" not in msg and "Users" not in msg
    finally:
        srv.close()


def test_a_short_plain_error_is_passed_through_and_capped():
    srv, mgr = serve(reply({"ok": False, "error": "plugin not found"}))
    try:
        with pytest.raises(ManagerError, match="^plugin not found$"):
            mgr.call("status", plugin_id="a")
    finally:
        srv.close()
    srv, mgr = serve(reply({"ok": False, "error": "x" * 5000}))
    try:
        with pytest.raises(ManagerError) as exc:
            mgr.call("status", plugin_id="a")
        assert len(str(exc.value)) == 200
    finally:
        srv.close()


def test_an_oversized_answer_is_refused_without_buffering_it_all():
    big = b"x" * (manager_mod.MAX_RESPONSE_BYTES + 70000)

    def flood(conn):
        conn.sendall(big)
    srv, mgr = serve(flood)
    try:
        with pytest.raises(ManagerError, match="too large"):
            mgr.call("status", plugin_id="a")
    finally:
        srv.close()


def test_a_manager_that_never_answers_times_out(monkeypatch):
    monkeypatch.setattr(manager_mod, "IPC_TIMEOUT_S", 0.2)
    gate = threading.Event()
    srv, mgr = serve(lambda conn: gate.wait(3))
    try:
        with pytest.raises(ManagerError, match="did not answer"):
            mgr.call("status", plugin_id="a")
    finally:
        gate.set()
        srv.close()


def test_status_needs_a_dict_result():
    srv, mgr = serve(reply({"ok": True, "result": [1]}))
    try:
        with pytest.raises(ManagerError, match="unexpected status"):
            mgr.status("a")
    finally:
        srv.close()


def test_a_missing_socket_is_not_reachable_and_names_no_path(tmp_path):
    with pytest.raises(ManagerError) as exc:
        PluginManager(tmp_path / "nope.sock").call("status", plugin_id="a")
    assert "not reachable" in str(exc.value) and str(tmp_path) not in str(exc.value)


def test_socket_path_is_hashed_when_openhops_would_be_too_long(tmp_path, monkeypatch):
    monkeypatch.delenv("OPENHOP_PLUGIN_SOCKET", raising=False)
    deep = tmp_path / ("d" * 60) / "state" / "plugins" / "advisor" / "data"
    deep.mkdir(parents=True)
    got = manager_socket(deep)
    assert got.name.startswith("openhop-plugin-") and got.name.endswith(".sock")
    assert len(got.name) == len("openhop-plugin-") + 16 + len(".sock")
    assert manager_socket(deep) == got                                     # stable
    root = tempfile.mkdtemp(prefix="adv", dir="/tmp")
    try:
        short = os.path.join(root, "plugins", "advisor", "data")
        os.makedirs(short)
        assert manager_socket(short).name == "plugin-manager.sock"
    finally:
        shutil.rmtree(root, ignore_errors=True)
    monkeypatch.setenv("OPENHOP_PLUGIN_SOCKET", "/somewhere/else.sock")
    assert str(manager_socket(deep)) == "/somewhere/else.sock"
