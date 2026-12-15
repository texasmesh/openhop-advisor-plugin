import asyncio
import json
import time

import pytest

from advisor import constants as C
from advisor.manager import PluginManager, manager_socket
from advisor.service import Service

NOW = 1_797_030_900.0


def cmd_id(offset_s: float = 0, suffix: str = "abc") -> str:
    return "c-%013d-%s" % (int((NOW + offset_s) * 1000), suffix)


def make(openhop, **kw) -> Service:
    kw.setdefault("manager", PluginManager(openhop.socket_path))
    return Service(openhop.data, clock=lambda: NOW, **kw)


def write_config(openhop, **config) -> None:
    (openhop.data / "config.json").write_text(json.dumps(config))


def test_defaults_without_config(openhop):
    service = make(openhop)
    service.reload_config()
    assert service.greeting == C.DEFAULT_GREETING
    assert service.status_every_s == C.STATUS_EVERY_S_DEFAULT
    assert service.problems == []


@pytest.mark.parametrize("config, problem", [
    ({"greeting": ""}, "greeting"),
    ({"greeting": "   "}, "greeting"),
    ({"greeting": "x" * 81}, "greeting"),
    ({"greeting": 7}, "greeting"),
    ({"status_every_s": 9}, "status_every_s"),
    ({"status_every_s": 3601}, "status_every_s"),
    ({"status_every_s": 30.5}, "status_every_s"),
    ({"status_every_s": True}, "status_every_s"),
])
def test_bad_config_values_fall_back_with_a_problem(openhop, config, problem):
    write_config(openhop, **config)
    service = make(openhop)
    service.reload_config()
    assert service.greeting == C.DEFAULT_GREETING
    assert service.status_every_s == C.STATUS_EVERY_S_DEFAULT
    assert [p for p in service.problems if p.startswith(problem)]


def test_good_config_is_applied_and_stripped(openhop):
    write_config(openhop, greeting="  hi  ", status_every_s=10, extra="kept and ignored")
    service = make(openhop)
    service.reload_config()
    assert (service.greeting, service.status_every_s, service.problems) == ("hi", 10, [])


def test_invalid_json_is_a_problem(openhop):
    (openhop.data / "config.json").write_text("{nope")
    service = make(openhop)
    service.reload_config()
    assert service.greeting == C.DEFAULT_GREETING
    assert any("not valid JSON" in p for p in service.problems)


def test_ping_through_the_config_file(openhop):
    cid = cmd_id()
    write_config(openhop, greeting="hi", _cmd={"id": cid, "action": "ping", "args": {}})
    service = make(openhop)
    service.reload_config()
    result = json.loads((openhop.data / "runtime.json").read_text())["mailbox"]["results"][cid]
    assert result == {"ok": True, "result": {"pong": True, "greeting": "hi", "pings": 1}}


def test_cmd_without_a_valid_id_is_a_problem(openhop):
    write_config(openhop, _cmd={"id": "nope", "action": "ping"})
    service = make(openhop)
    service.reload_config()
    assert any(p.startswith("_cmd ignored") for p in service.problems)
    assert service.results == {}


def test_each_id_runs_once_and_survives_a_restart(openhop):
    cmd = {"id": cmd_id(), "action": "ping"}
    first = make(openhop)
    assert first.handle_command(cmd)["ok"] is True
    assert first.handle_command(cmd) is None  # same service: replay
    assert first.pings == 1

    second = make(openhop)  # a restart: a new Service on the same directory
    assert second.handle_command(cmd) is None
    assert second.pings == 0
    assert second.results[cmd["id"]]["ok"] is True
    # a different id still runs
    assert second.handle_command({"id": cmd_id(suffix="def"), "action": "ping"})["ok"]


def test_expired_and_future_ids_are_recorded_as_expired(openhop):
    service = make(openhop)
    for offset in (-C.CMD_MAX_AGE_S - 1, C.CMD_MAX_FUTURE_S + 1):
        cmd = {"id": cmd_id(offset), "action": "ping"}
        assert service.handle_command(cmd) == {"ok": False, "error": "expired"}
    assert service.pings == 0
    # just inside both windows still runs
    for offset in (-C.CMD_MAX_AGE_S + 1, C.CMD_MAX_FUTURE_S - 1):
        assert service.handle_command({"id": cmd_id(offset, "in"), "action": "ping"})["ok"]


@pytest.mark.parametrize("extra, error", [
    ({"args": {"loud": True}}, "unknown args: loud"),
    ({"args": [1]}, "args must be an object"),
    ({"colour": "red"}, "unknown keys: colour"),
    ({"action": "reboot"}, "unknown action"),
])
def test_strict_command_schema(openhop, extra, error):
    service = make(openhop)
    cmd = {"id": cmd_id(), "action": "ping", **extra}
    assert service.handle_command(cmd) == {"ok": False, "error": error}
    assert service.pings == 0


def test_mailbox_keeps_the_last_200_ids_and_50_results(openhop):
    service = make(openhop)
    for n in range(C.MAILBOX_PROCESSED_KEPT + 5):
        service.handle_command({"id": cmd_id(suffix="x%d" % n), "action": "ping"})
    saved = json.loads((openhop.data / "mailbox.json").read_text())
    assert len(saved["processed"]) == C.MAILBOX_PROCESSED_KEPT
    assert len(saved["results"]) == C.MAILBOX_RESULTS_KEPT
    assert saved["processed"][-1] == cmd_id(suffix="x%d" % (C.MAILBOX_PROCESSED_KEPT + 4))


async def test_manager_state_is_lowercased(openhop):
    service = make(openhop)
    await service._check_manager()
    info = service.runtime_payload()["manager"]
    assert (info["reachable"], info["error"], info["state"]) == (True, None, "running")
    assert info["checked_at"] == NOW
    assert openhop.requests[-1]["op"] == "status"
    assert openhop.requests[-1]["plugin_id"] == C.PLUGIN_ID


async def test_manager_errors_are_short_and_have_no_paths(openhop):
    openhop.fail["status"] = ("boom at /srv/secret/venv", 500)
    service = make(openhop)
    await service._check_manager()
    info = service.manager_info
    assert info["reachable"] is False and "/" not in info["error"]

    openhop.stop()  # nobody listening any more
    await service._check_manager()
    assert service.manager_info["reachable"] is False
    assert "/" not in service.manager_info["error"]


def test_manager_socket_follows_openhops_layout(openhop, monkeypatch):
    monkeypatch.delenv("OPENHOP_PLUGIN_SOCKET", raising=False)
    assert manager_socket(openhop.data) == openhop.socket_path
    monkeypatch.setenv("OPENHOP_PLUGIN_SOCKET", "/somewhere/else.sock")
    assert str(manager_socket(openhop.data)) == "/somewhere/else.sock"


async def test_heartbeat_continues_while_the_manager_hangs(openhop, monkeypatch):
    monkeypatch.setattr(C, "RUNTIME_HEARTBEAT_S", 0.05)
    openhop.delay["status"] = 30  # the manager never answers
    service = Service(openhop.data, manager=PluginManager(openhop.socket_path))
    task = asyncio.create_task(service.run())
    runtime = openhop.data / "runtime.json"
    seen = set()
    deadline = time.monotonic() + 3
    while len(seen) < 4 and time.monotonic() < deadline:
        await asyncio.sleep(0.05)
        if runtime.exists():
            seen.add(json.loads(runtime.read_text())["updated_at"])
    assert len(seen) >= 4, "runtime.json stopped being rewritten"
    started = time.monotonic()
    service.stop()
    await asyncio.wait_for(task, 2)  # stop() does not wait for the blocked manager call
    assert time.monotonic() - started < 1
    openhop.stop()  # frees the blocked manager thread so the test loop can close
