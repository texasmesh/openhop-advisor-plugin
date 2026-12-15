"""The service: config, the `_cmd` mailbox, reviews end to end against the fake companion, the
self-revoke (A1), the revocation ledger (A2), loopback (A4), limits (A12), storage (A14),
strict commands (A15) and log hygiene (A18). pytest-asyncio isn't a dependency, so async
tests drive their own loop with ``asyncio.run``."""

import asyncio
import json
import logging
import os
import re
import stat
import time

import pytest

from advisor import collect as collect_mod
from advisor import constants as C
from advisor import contracts
from advisor import service as service_mod
from advisor.companion import AdvisorCompanion
from advisor.ledger import Ledger
from advisor.manager import PluginManager, manager_socket
from advisor.service import HIJACKED, Service

import fake_companion as fc
from fake_companion import OWN_KEY, TARGET, FakeCompanion, Repeater

NOW = 1_797_030_900.0
T = TARGET.hex()
OWN = OWN_KEY.hex()
HEX64 = re.compile(r"[0-9a-f]{64}")


class Clock:
    def __init__(self, now=NOW):
        self.now = now

    def __call__(self):
        return self.now


@pytest.fixture(autouse=True)
def fast(monkeypatch):
    monkeypatch.setattr(C, "REPLY_TIMEOUT_S", 0.2)
    monkeypatch.setattr(C, "LEDGER_START_DELAY_S", 0.0)
    monkeypatch.setattr(AdvisorCompanion, "LOGIN_GRACE_S", 0.05)
    monkeypatch.setattr(collect_mod, "SAMPLE_SPACING_SCALE", 0.2 / 300)


def cmd_id(offset_s: float = 0, suffix: str = "abc", now: float = NOW) -> str:
    return "c-%013d-%s" % (int((now + offset_s) * 1000), suffix)


def make(openhop, **kw) -> Service:
    kw.setdefault("manager", PluginManager(openhop.socket_path))
    kw.setdefault("clock", lambda: NOW)
    return Service(openhop.data, **kw)


def write_config(openhop, **config) -> None:
    (openhop.data / "config.json").write_text(json.dumps(config))


def runtime(openhop) -> dict:
    return json.loads((openhop.data / "runtime.json").read_text())


_n = [0]


async def cmd(service, action, args=None, *, timeout=10.0):
    """Send one `_cmd` and wait for its recorded result."""
    _n[0] += 1
    cid = cmd_id(suffix="t%d" % _n[0], now=service._clock())
    service.handle_command({"id": cid, "action": action, "args": args or {}})
    deadline = time.monotonic() + timeout
    while cid not in service.results:
        assert time.monotonic() < deadline, "no result for " + action
        await asyncio.sleep(0.01)
    return service.results[cid]


async def ok(service, action, args=None):
    result = await cmd(service, action, args)
    assert result["ok"], result
    return result["result"]


async def wait_review(service, timeout=15.0):
    deadline = time.monotonic() + timeout
    while service.review["state"] in ("preparing", "running"):
        assert time.monotonic() < deadline, "review did not finish"
        await asyncio.sleep(0.01)
    await service.drain()
    return service.review


def with_fake(test, openhop, *, clock=None, config=None, **repeater):
    """Run ``test(service, fake, rep)`` with a fake companion configured in config.json."""
    async def main():
        fake = await FakeCompanion().start()
        fake.timeout_ms = 50
        rep = Repeater(fake, **repeater)
        write_config(openhop, companion={"name": "Advisor", "host": "127.0.0.1",
                                         "port": fake.port, **(config or {})})
        service = make(openhop, clock=clock or Clock())
        service.reload_config()
        try:
            return await test(service, fake, rep)
        finally:
            service.stop()
            await service.drain()
            await fake.stop()
    return asyncio.run(main())


async def review(service, *, admin=False, role=None, window_s=60, name="Hilltop"):
    prep = await ok(service, "prepare", {"pubkey": T, "name": name, "admin": admin})
    assert prep == {"ready": True, "pubkey": T, "name": name, "advisor_key": OWN}
    started = await ok(service, "review", {"pubkey": T, "window_s": window_s,
                                           "role": role or ("admin" if admin else "guest"),
                                           "fw_level": 1})
    assert started["started"] is True
    assert contracts.REVIEW_ID_RE.fullmatch(started["review_id"])
    return started["review_id"]


def last_two_mesh(fake):
    frames = fake.mesh_frames()[-2:]
    return [(p[0], p[13:].decode("ascii") if p[0] == fc.SEND_TXT else len(p)) for p in frames]


REVOKED = [(fc.SEND_TXT, "setperm %s 0" % OWN), (fc.LOGIN, 33)]


# --------------------------------------------------------------------------------------
# config
# --------------------------------------------------------------------------------------

def test_defaults_without_config(openhop):
    service = make(openhop)
    service.reload_config()
    assert service.problems == []
    rt = runtime(openhop)
    assert rt["companion"] == {"state": "unset", "error": None, "name": "", "port": 0}
    assert rt["advisor_key"] is None and rt["ledger"] == {"pending": []}
    assert rt["pins"] == {} and rt["review"]["state"] == "idle"
    assert rt["limits"] == {"reviews_last_hour": 0, "max_per_hour": 6, "next_allowed": {}}
    assert {"version", "updated_at", "problems", "manager", "mailbox"} <= set(rt)


def test_shipped_defaults_match(openhop):
    from pathlib import Path
    repo = Path(service_mod.__file__).parents[1]
    default = json.loads((repo / "config.default.json").read_text())
    manifest = json.loads((repo / "openhop-plugin.json").read_text())
    assert default == manifest["config"]["defaults"] == {
        "schema_version": 1, "companion": {"name": "", "host": "127.0.0.1", "port": 0},
        "setup": {"retired": [], "remove_failed": []}}


@pytest.mark.parametrize("config, problem", [
    ({"companion": []}, "companion must be"),
    ({"companion": {"name": 7}}, "companion.name"),
    ({"companion": {"host": 7}}, "companion.host"),
    ({"companion": {"port": "5003"}}, "companion.port"),
    ({"companion": {"port": 70000}}, "companion.port"),
    ({"companion": {"port": True}}, "companion.port"),
])
def test_bad_config_values_fall_back_with_a_problem(openhop, config, problem):
    write_config(openhop, **config)
    service = make(openhop)
    service.reload_config()
    assert [p for p in service.problems if p.startswith(problem)]
    assert runtime(openhop)["companion"]["state"] == "unset"


def test_good_config_is_applied(openhop):
    write_config(openhop, companion={"name": "Advisor", "host": "127.0.0.1", "port": 5003},
                 setup={"retired": [5001]}, extra="kept and ignored")
    service = make(openhop)
    service.reload_config()
    assert service.problems == []
    assert runtime(openhop)["companion"] == {"state": "idle", "error": None, "name": "Advisor",
                                             "port": 5003}


def test_invalid_json_is_a_problem(openhop):
    (openhop.data / "config.json").write_text("{nope")
    service = make(openhop)
    service.reload_config()
    assert any("not valid JSON" in p for p in service.problems)


def test_a4_non_loopback_host_is_an_error_and_prepare_is_refused(openhop):
    write_config(openhop, companion={"name": "Advisor", "host": "0.0.0.0", "port": 5003})

    async def main():
        service = make(openhop)
        service.reload_config()
        assert any("127.0.0.1" in p for p in service.problems)
        comp = runtime(openhop)["companion"]
        assert comp["state"] == "error" and comp["error"]
        result = await cmd(service, "prepare", {"pubkey": T, "name": "x", "admin": False})
        assert result["ok"] is False and "127.0.0.1" in result["error"]
        await service.drain()
    asyncio.run(main())


def test_prepare_without_a_companion_is_refused(openhop):
    async def main():
        service = make(openhop)
        service.reload_config()
        result = await cmd(service, "prepare", {"pubkey": T, "name": "x", "admin": False})
        assert result["ok"] is False and "Companion tab" in result["error"]
    asyncio.run(main())


# --------------------------------------------------------------------------------------
# the mailbox (starter guarantees)
# --------------------------------------------------------------------------------------

def test_ping_through_the_config_file(openhop):
    cid = cmd_id()
    write_config(openhop, _cmd={"id": cid, "action": "ping", "args": {}})
    service = make(openhop)
    service.reload_config()
    result = runtime(openhop)["mailbox"]["results"][cid]
    assert result == {"ok": True, "result": {"pong": True, "pings": 1}}


def test_cmd_without_a_valid_id_is_a_problem(openhop):
    write_config(openhop, _cmd={"id": "nope", "action": "ping"})
    service = make(openhop)
    service.reload_config()
    assert any(p.startswith("_cmd ignored") for p in service.problems)
    assert service.results == {}


def test_each_id_runs_once_and_survives_a_restart(openhop):
    cmd_ = {"id": cmd_id(), "action": "ping"}
    first = make(openhop)
    assert first.handle_command(cmd_)["ok"] is True
    assert first.handle_command(cmd_) is None  # same service: replay
    assert first.pings == 1

    second = make(openhop)  # a restart: a new Service on the same directory
    assert second.handle_command(cmd_) is None
    assert second.pings == 0
    assert second.results[cmd_["id"]]["ok"] is True
    assert second.handle_command({"id": cmd_id(suffix="def"), "action": "ping"})["ok"]


def test_expired_and_future_ids_are_recorded_as_expired(openhop):
    service = make(openhop)
    for offset in (-C.CMD_MAX_AGE_S - 1, C.CMD_MAX_FUTURE_S + 1):
        assert service.handle_command({"id": cmd_id(offset), "action": "ping"}) == {
            "ok": False, "error": "expired"}
    assert service.pings == 0
    for offset in (-C.CMD_MAX_AGE_S + 1, C.CMD_MAX_FUTURE_S - 1):
        assert service.handle_command({"id": cmd_id(offset, "in"), "action": "ping"})["ok"]


@pytest.mark.parametrize("extra, error", [
    ({"args": {"loud": True}}, "unknown args: loud"),
    ({"args": [1]}, "args must be an object"),
    ({"colour": "red"}, "unknown keys: colour"),
    ({"action": "reboot"}, "unknown action"),
    ({"action": 7}, "unknown action"),
])
def test_strict_command_schema(openhop, extra, error):
    service = make(openhop)
    cmd_ = {"id": cmd_id(), "action": "ping", **extra}
    assert service.handle_command(cmd_) == {"ok": False, "error": error}
    assert service.pings == 0


GOOD_ARGS = {
    "ping": {}, "prepare": {"pubkey": T, "name": "Hilltop", "admin": False},
    "review": {"pubkey": T, "window_s": 300, "role": "guest", "fw_level": None},
    "cancel": {}, "history": {"pubkey": T}, "report": {"review_id": "r-1797030900000-abc123"},
    "forget": {"pubkey": T}, "forget_all": {}, "revoke_retry": {},
}


@pytest.mark.parametrize("action", sorted(GOOD_ARGS))
def test_a15_every_action_has_a_strict_arg_set(openhop, action):
    service = make(openhop)
    args = {**GOOD_ARGS[action], "extra": 1}
    assert service.handle_command({"id": cmd_id(suffix="x"), "action": action,
                                   "args": args}) == {"ok": False,
                                                      "error": "unknown args: extra"}
    for key in GOOD_ARGS[action]:
        args = {k: v for k, v in GOOD_ARGS[action].items() if k != key}
        result = service.handle_command({"id": cmd_id(suffix="m" + key.replace("_", "")),
                                         "action": action, "args": args})
        assert result == {"ok": False, "error": "missing args: " + key}


@pytest.mark.parametrize("action, args, error", [
    ("prepare", {"pubkey": T.upper(), "name": "x", "admin": False}, "pubkey"),
    ("prepare", {"pubkey": T[:-1], "name": "x", "admin": False}, "pubkey"),
    ("prepare", {"pubkey": T, "name": "x" * 33, "admin": False}, "name"),
    ("prepare", {"pubkey": T, "name": 7, "admin": False}, "name"),
    ("prepare", {"pubkey": T, "name": "x", "admin": 1}, "admin"),
    ("review", {"pubkey": T, "window_s": 61, "role": "guest", "fw_level": None}, "window_s"),
    ("review", {"pubkey": T, "window_s": True, "role": "guest", "fw_level": None}, "window_s"),
    ("review", {"pubkey": T, "window_s": 60, "role": "root", "fw_level": None}, "role"),
    ("review", {"pubkey": T, "window_s": 60, "role": "guest", "fw_level": True}, "fw_level"),
    ("review", {"pubkey": T, "window_s": 60, "role": "guest", "fw_level": "1"}, "fw_level"),
    ("history", {"pubkey": "zz"}, "pubkey"),
    ("report", {"review_id": "r-1-abc"}, "review_id"),
    ("forget", {"pubkey": None}, "pubkey"),
])
def test_bad_arg_values_are_refused(openhop, action, args, error):
    service = make(openhop)
    result = service.handle_command({"id": cmd_id(), "action": action, "args": args})
    assert result["ok"] is False and result["error"].startswith(error)


def test_mailbox_keeps_the_last_200_ids_and_50_results(openhop):
    service = make(openhop)
    for n in range(C.MAILBOX_PROCESSED_KEPT + 5):
        service.handle_command({"id": cmd_id(suffix="x%d" % n), "action": "ping"})
    saved = json.loads((openhop.data / "mailbox.json").read_text())
    assert len(saved["processed"]) == C.MAILBOX_PROCESSED_KEPT
    assert len(saved["results"]) == C.MAILBOX_RESULTS_KEPT
    assert saved["processed"][-1] == cmd_id(suffix="x%d" % (C.MAILBOX_PROCESSED_KEPT + 4))


# --------------------------------------------------------------------------------------
# reviews
# --------------------------------------------------------------------------------------

def test_full_guest_review(openhop):
    async def t(service, fake, rep):
        rid = await review(service)
        r = await wait_review(service)
        assert r["state"] == "done" and r["error"] is None and r["review_id"] == rid
        report = r["report"]
        assert set(report) == {"review_id", "pubkey", "name", "finished_at", "findings",
                               "start_here", "summary", "previous"}
        assert report["review_id"] == rid and report["findings"] and report["previous"] is None
        assert fc.SEND_TXT not in [p[0] for p in fake.mesh_frames()]  # guest: no CLI at all
        rt = runtime(openhop)
        assert rt["review"]["state"] == "done" and rt["review"]["report"]["review_id"] == rid
        assert rt["pins"] == {"Hilltop": T} and rt["advisor_key"] == OWN
        assert rt["companion"]["state"] == "idle"
        assert rt["limits"]["reviews_last_hour"] == 1
        assert rt["limits"]["next_allowed"] == {T: NOW + 600}
        hist = await ok(service, "history", {"pubkey": T})
        assert [h["review_id"] for h in hist["reviews"]] == [rid]
        saved = await ok(service, "report", {"review_id": rid})
        assert saved["report"]["review_id"] == rid
        snap = json.loads(service.store._db.execute(
            "SELECT snapshot_json FROM reviews").fetchone()[0])
        assert set(snap) == set(contracts.Snapshot.__annotations__)
        assert snap["role"] == "guest"
    with_fake(t, openhop)


def test_second_review_links_the_previous_one(openhop):
    clock = Clock()

    async def t(service, fake, rep):
        first = await review(service)
        await wait_review(service)
        clock.now += 601
        await review(service)
        r = await wait_review(service)
        assert r["report"]["previous"]["review_id"] == first
        assert set(r["report"]["previous"]) == {"review_id", "finished_at", "counts"}
    with_fake(t, openhop, clock=clock)


def test_a1_admin_review_revokes_last_and_clears_the_ledger(openhop):
    async def t(service, fake, rep):
        await ok(service, "prepare", {"pubkey": T, "name": "Hilltop", "admin": True})
        # A2: on the ledger before the page logs in
        assert [e["pubkey"] for e in Ledger(openhop.data / "revoke.json").pending()] == [T]
        assert [e["pubkey"] for e in runtime(openhop)["ledger"]["pending"]] == [T]
        await ok(service, "review", {"pubkey": T, "window_s": 60, "role": "admin",
                                     "fw_level": 1})
        r = await wait_review(service)
        assert r["state"] == "done"
        assert last_two_mesh(fake) == REVOKED
        assert rep.cli_seen[-1] == "setperm %s 0" % OWN
        # the target itself is not retried before its own review: one setperm, at the end
        assert sum(t.startswith("setperm") for t in rep.cli_seen) == 1
        assert fake.mesh_frames()[0][0] == fc.LOGIN
        assert r["report"]["summary"]["role"] == "admin"
        assert Ledger(openhop.data / "revoke.json").pending() == []
        assert runtime(openhop)["ledger"]["pending"] == []
        # the whole review stayed within the A12 budget
        assert len(fake.mesh_frames()) <= contracts.MAX_MESH_REQUESTS_PER_REVIEW
    with_fake(t, openhop, admin=True)


def test_a1_ledger_kept_with_an_error_when_still_admin(openhop):
    async def t(service, fake, rep):
        await review(service, admin=True)
        r = await wait_review(service)
        assert r["state"] == "done" and last_two_mesh(fake) == REVOKED
        pending = Ledger(openhop.data / "revoke.json").pending()
        assert [(e["pubkey"], e["last_error"]) for e in pending] == [
            (T, "still admin after setperm")]
    with_fake(t, openhop, admin=True, setperm_works=False)


def test_a1_no_reply_to_the_confirming_login_keeps_the_ledger(openhop):
    async def t(service, fake, rep):
        await review(service, admin=True)
        orig = rep._answer

        def answer(p):          # after setperm the repeater stops answering logins
            if p[0] == fc.LOGIN and any(t.startswith("setperm") for t in rep.cli_seen):
                rep.silent.add(fc.LOGIN)
            return orig(p)
        fake.script[fc.LOGIN] = answer
        await wait_review(service)
        assert last_two_mesh(fake) == REVOKED
        [entry] = Ledger(openhop.data / "revoke.json").pending()
        assert entry["last_error"].startswith("no reply")
    with_fake(t, openhop, admin=True)


def test_a1_cancel_still_revokes(openhop):
    async def t(service, fake, rep):
        await review(service, admin=True, window_s=300)
        while service.review.get("step") != "samples":
            await asyncio.sleep(0.005)
        assert (await ok(service, "cancel"))["cancelled"] is True
        r = await wait_review(service)
        assert r["state"] == "cancelled"
        assert last_two_mesh(fake) == REVOKED
        assert Ledger(openhop.data / "revoke.json").pending() == []
        assert (await ok(service, "cancel"))["cancelled"] is False
    with_fake(t, openhop, admin=True)


def test_a1_cancel_before_the_session_still_revokes(openhop):
    async def t(service, fake, rep):
        await ok(service, "prepare", {"pubkey": T, "name": "Hilltop", "admin": True})
        service.handle_command({"id": cmd_id(suffix="rv"), "action": "review", "args": {
            "pubkey": T, "window_s": 60, "role": "admin", "fw_level": 1}})
        service.handle_command({"id": cmd_id(suffix="cx"), "action": "cancel", "args": {}})
        r = await wait_review(service)
        assert r["state"] == "cancelled"
        assert [p[0] for p in fake.mesh_frames()] == [fc.SEND_TXT, fc.LOGIN]
        assert last_two_mesh(fake) == REVOKED
    with_fake(t, openhop, admin=True)


def test_a1_injected_failure_still_revokes(openhop, monkeypatch):
    def boom(data):
        raise RuntimeError("injected")
    monkeypatch.setattr(collect_mod, "parse_owner_info", boom)

    async def t(service, fake, rep):
        await review(service, admin=True)
        r = await wait_review(service)
        assert r["state"] == "failed" and r["error"] == "unexpected error"
        assert last_two_mesh(fake) == REVOKED
        assert Ledger(openhop.data / "revoke.json").pending() == []
    with_fake(t, openhop, admin=True)


def test_a12_budget_exceeded_mid_review_still_revokes(openhop, monkeypatch):
    monkeypatch.setattr(contracts, "MAX_MESH_REQUESTS_PER_REVIEW", 10)

    async def t(service, fake, rep):
        await review(service, admin=True)
        r = await wait_review(service)
        assert r["state"] == "done"
        snap = json.loads(service.store._db.execute(
            "SELECT snapshot_json FROM reviews").fetchone()[0])
        assert {"settings", "samples"} <= set(snap["missing"])
        assert len(fake.mesh_frames()) == 10
        assert last_two_mesh(fake) == REVOKED
        assert Ledger(openhop.data / "revoke.json").pending() == []
    with_fake(t, openhop, admin=True)


def test_a4_hijack_fails_the_review_and_keeps_the_ledger(openhop):
    async def t(service, fake, rep):
        await review(service, admin=True)
        r = await wait_review(service)
        assert r["state"] == "failed" and r["error"] == HIJACKED
        # the revoke was tried again on a new connection; the repeater didn't confirm
        assert last_two_mesh(fake) == REVOKED
        [entry] = Ledger(openhop.data / "revoke.json").pending()
        assert entry["pubkey"] == T and entry["last_error"]
        assert runtime(openhop)["ledger"]["pending"][0]["pubkey"] == T

    async def wrapped(service, fake, rep):
        orig = rep._answer

        def answer(p):
            # the 4th mesh request finds the companion taken; afterwards nothing answers
            if rep.mesh_seen == 3:
                rep.mesh_seen += 1
                rep.silent.update({fc.LOGIN, fc.SEND_TXT})
                return [fc.CLOSE]
            return orig(p)
        for code in fc.MESH:
            fake.script[code] = answer
        return await t(service, fake, rep)
    with_fake(wrapped, openhop, admin=True)


def test_a2_restart_with_a_pending_entry_retries_it(openhop):
    Ledger(openhop.data / "revoke.json").add(T, "Hilltop")

    async def t(service, fake, rep):
        task = asyncio.create_task(service.run())
        deadline = time.monotonic() + 10
        while Ledger(openhop.data / "revoke.json").pending():
            assert time.monotonic() < deadline, "the ledger was not retried"
            await asyncio.sleep(0.02)
        assert [p[0] for p in fake.mesh_frames()] == [fc.LOGIN, fc.SEND_TXT, fc.LOGIN]
        assert last_two_mesh(fake) == REVOKED
        service.stop()
        await asyncio.wait_for(task, 3)
        assert runtime(openhop)["ledger"]["pending"] == []
    with_fake(t, openhop, admin=True)


def test_a2_retry_clears_without_setperm_when_not_admin(openhop):
    Ledger(openhop.data / "revoke.json").add(T, "Hilltop")

    async def t(service, fake, rep):
        await service.retry_ledger(set())
        assert [p[0] for p in fake.mesh_frames()] == [fc.LOGIN]
        assert Ledger(openhop.data / "revoke.json").pending() == []
    with_fake(t, openhop, guest_ok=False)


def test_a2_retry_keeps_an_unreachable_repeater(openhop):
    Ledger(openhop.data / "revoke.json").add(T, "Hilltop")

    async def t(service, fake, rep):
        rep.silent.add(fc.LOGIN)
        await service.retry_ledger(set())
        [entry] = Ledger(openhop.data / "revoke.json").pending()
        assert entry["last_error"].startswith("no reply")
    with_fake(t, openhop, admin=True)


def test_a2_retry_skips_a_recently_prepared_repeater(openhop):
    async def t(service, fake, rep):
        await ok(service, "prepare", {"pubkey": T, "name": "Hilltop", "admin": True})
        await service.retry_ledger(set())
        assert fake.mesh_frames() == []         # its owner may be logging in right now
        assert [e["pubkey"] for e in Ledger(openhop.data / "revoke.json").pending()] == [T]
    with_fake(t, openhop, admin=True)


def test_a2_review_retries_other_pending_entries_first(openhop):
    other = fc.OTHER.hex()
    Ledger(openhop.data / "revoke.json").add(other, "Elsewhere")

    async def t(service, fake, rep):
        await review(service)
        await wait_review(service)
        first, *rest = fake.mesh_frames()
        assert first[0] == fc.LOGIN and first[1:33] == fc.OTHER
        assert rest[0][0] == fc.LOGIN and rest[0][1:33] == TARGET   # then the review itself
        [entry] = Ledger(openhop.data / "revoke.json").pending()
        assert entry["pubkey"] == other and entry["last_error"].startswith("no reply")
    with_fake(t, openhop)


def test_revoke_retry_command_returns_pending_and_throttles(openhop):
    Ledger(openhop.data / "revoke.json").add(T, "Hilltop")

    async def t(service, fake, rep):
        rep.silent.add(fc.LOGIN)
        result = await ok(service, "revoke_retry")
        assert [e["pubkey"] for e in result["pending"]] == [T]
        await service.drain()
        n = len(fake.mesh_frames())
        assert n == 1
        await ok(service, "revoke_retry")       # within 60 s: no second retry
        await service.drain()
        assert len(fake.mesh_frames()) == n
    with_fake(t, openhop)


def test_a15_review_needs_a_recent_prepare(openhop):
    clock = Clock()

    async def t(service, fake, rep):
        args = {"pubkey": T, "window_s": 60, "role": "guest", "fw_level": None}
        result = await cmd(service, "review", args)
        assert result["ok"] is False and "ready" in result["error"]
        await ok(service, "prepare", {"pubkey": T, "name": "Hilltop", "admin": False})
        clock.now += contracts.PREPARE_VALID_S + 1
        result = await cmd(service, "review", args)
        assert result["ok"] is False and "10 minutes" in result["error"]
        assert service.review["state"] == "idle" and fake.mesh_frames() == []
    with_fake(t, openhop, clock=clock)


def test_a12_second_review_of_a_target_within_10_minutes_is_refused(openhop):
    clock = Clock()

    async def t(service, fake, rep):
        await review(service)
        await wait_review(service)
        clock.now += 300
        result = await cmd(service, "prepare", {"pubkey": T, "name": "Hilltop", "admin": False})
        assert result["ok"] is False and "10 minutes" in result["error"]
        clock.now += 301
        await review(service)
        assert (await wait_review(service))["state"] == "done"
    with_fake(t, openhop, clock=clock)


def test_a12_seventh_review_in_an_hour_is_refused(openhop):
    (openhop.data / "state.json").write_text(json.dumps({
        "schema": 1, "advisor_key": None,
        "review_starts": [NOW - 3000 + i * 60 for i in range(6)], "last_start": {}}))

    async def t(service, fake, rep):
        assert runtime(openhop)["limits"]["reviews_last_hour"] == 6
        result = await cmd(service, "prepare", {"pubkey": T, "name": "Hilltop", "admin": False})
        assert result["ok"] is False and "6 reviews" in result["error"]
        # prepared earlier, the review itself is refused too
        service._prepared[T] = (NOW, "Hilltop")
        result = await cmd(service, "review", {"pubkey": T, "window_s": 60, "role": "guest",
                                               "fw_level": None})
        assert result["ok"] is False and "6 reviews" in result["error"]
        assert fake.mesh_frames() == []
    with_fake(t, openhop)


def test_one_review_at_a_time(openhop):
    async def t(service, fake, rep):
        await review(service, window_s=300)
        result = await cmd(service, "prepare", {"pubkey": fc.OTHER.hex(), "name": "x",
                                                "admin": False})
        assert result["ok"] is False and "running" in result["error"]
        await ok(service, "cancel")
        await wait_review(service)
    with_fake(t, openhop)


def test_forget_and_forget_all(openhop):
    async def t(service, fake, rep):
        await review(service)
        await wait_review(service)
        assert (await ok(service, "forget", {"pubkey": T})) == {"forgotten": 1}
        assert runtime(openhop)["pins"] == {} and service.review["report"] is None
        assert (await ok(service, "history", {"pubkey": T})) == {"reviews": []}
        assert (await ok(service, "forget_all")) == {"forgotten": 0}
        result = await cmd(service, "report", {"review_id": "r-1797030900000-abc123"})
        assert result == {"ok": False, "error": "No saved report with that id."}
    with_fake(t, openhop)


def test_report_larger_than_the_cap_is_refused(openhop, monkeypatch):
    async def t(service, fake, rep):
        rid = await review(service)
        await wait_review(service)
        monkeypatch.setattr(C, "REPORT_MAX_BYTES", 100)
        result = await cmd(service, "report", {"review_id": rid})
        assert result["ok"] is False and "too large" in result["error"]
    with_fake(t, openhop)


def test_advisor_key_survives_a_restart_in_a_private_file(openhop):
    async def t(service, fake, rep):
        await ok(service, "prepare", {"pubkey": T, "name": "Hilltop", "admin": False})
    with_fake(t, openhop)
    path = openhop.data / "state.json"
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    restarted = make(openhop)
    restarted.write_runtime()
    assert runtime(openhop)["advisor_key"] == OWN


def test_a18_no_setperm_or_keys_in_logs(openhop, caplog):
    caplog.set_level(logging.DEBUG)

    async def t(service, fake, rep):
        await review(service, admin=True)
        await wait_review(service)
        assert last_two_mesh(fake) == REVOKED
    with_fake(t, openhop, admin=True, setperm_works=False)
    loud = [r for r in caplog.records if r.levelno >= logging.INFO]
    assert loud, "expected some INFO logs"
    for record in loud:
        text = record.getMessage()
        assert "setperm" not in text and not HEX64.search(text), text


# --------------------------------------------------------------------------------------
# manager and heartbeat (starter guarantees)
# --------------------------------------------------------------------------------------

def test_manager_state_is_lowercased(openhop):
    service = make(openhop)
    asyncio.run(service._check_manager())
    info = service.runtime_payload()["manager"]
    assert (info["reachable"], info["error"], info["state"]) == (True, None, "running")
    assert info["checked_at"] == NOW
    assert openhop.requests[-1]["op"] == "status"
    assert openhop.requests[-1]["plugin_id"] == C.PLUGIN_ID


def test_manager_errors_are_short_and_have_no_paths(openhop):
    openhop.fail["status"] = ("boom at /srv/secret/venv", 500)
    service = make(openhop)
    asyncio.run(service._check_manager())
    info = service.manager_info
    assert info["reachable"] is False and "/" not in info["error"]

    openhop.stop()  # nobody listening any more
    asyncio.run(service._check_manager())
    assert service.manager_info["reachable"] is False
    assert "/" not in service.manager_info["error"]


def test_manager_socket_follows_openhops_layout(openhop, monkeypatch):
    monkeypatch.delenv("OPENHOP_PLUGIN_SOCKET", raising=False)
    assert manager_socket(openhop.data) == openhop.socket_path
    monkeypatch.setenv("OPENHOP_PLUGIN_SOCKET", "/somewhere/else.sock")
    assert str(manager_socket(openhop.data)) == "/somewhere/else.sock"


def test_heartbeat_continues_while_the_manager_hangs(openhop, monkeypatch):
    monkeypatch.setattr(C, "RUNTIME_HEARTBEAT_S", 0.05)
    openhop.delay["status"] = 30  # the manager never answers

    async def main():
        service = Service(openhop.data, manager=PluginManager(openhop.socket_path))
        task = asyncio.create_task(service.run())
        rt = openhop.data / "runtime.json"
        seen = set()
        deadline = time.monotonic() + 3
        while len(seen) < 4 and time.monotonic() < deadline:
            await asyncio.sleep(0.05)
            if rt.exists():
                seen.add(json.loads(rt.read_text())["updated_at"])
        assert len(seen) >= 4, "runtime.json stopped being rewritten"
        started = time.monotonic()
        service.stop()
        try:
            await asyncio.wait_for(task, 2)  # stop() does not wait for the blocked manager call
            assert time.monotonic() - started < 1
        finally:
            openhop.stop()  # frees the blocked manager thread before the loop's executor joins
    asyncio.run(main())


def test_ledger_dismiss_clears_an_entry_the_operator_removed_by_hand(openhop):
    Ledger(openhop.data / "revoke.json").add(T, "Hilltop")

    async def t(service, fake, rep):
        result = await ok(service, "ledger_dismiss", {"pubkey": T})
        assert result["pending"] == []
        assert Ledger(openhop.data / "revoke.json").pending() == []
        assert fake.mesh_frames() == []         # local only: nothing goes over the mesh
        bad = await cmd(service, "ledger_dismiss", {"pubkey": "zz"})
        assert bad["ok"] is False
    with_fake(t, openhop)
