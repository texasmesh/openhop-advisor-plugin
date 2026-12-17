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
    # The quiet wait and the setperm delay have their own tests; elsewhere they'd only slow.
    monkeypatch.setattr(C, "CONFIRM_QUIET_S", 0.0)
    monkeypatch.setattr(C, "CONFIRM_DELAY_S", 0.0)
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


async def until(predicate, what, timeout=15.0):
    """Poll until predicate() is true; fail (never hang) after ``timeout`` seconds."""
    deadline = time.monotonic() + timeout
    while not predicate():
        assert time.monotonic() < deadline, "timed out waiting for " + what
        await asyncio.sleep(0.005)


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


def with_fake(test, openhop, *, clock=None, config=None, context=None, **repeater):
    """Run ``test(service, fake, rep)`` with a fake companion configured in config.json."""
    async def main():
        fake = await FakeCompanion().start()
        fake.timeout_ms = 50
        rep = Repeater(fake, **repeater)
        write_config(openhop, companion={"name": "Advisor", "host": "127.0.0.1",
                                         "port": fake.port, **(config or {})},
                     **({"context": context} if context is not None else {}))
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
    assert rt["limits"] == {"reviews_last_hour": 0, "max_per_hour": 6,
                            "zero_hop_reviews_last_hour": 0, "zero_hop_max_per_hour": 20,
                            "next_allowed": {}, "zero_hop": {}}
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

    def plain(result):          # report / history results also carry their expiry
        return {k: v for k, v in result.items() if k != "expires_at"}
    assert plain(service.handle_command({"id": cmd_id(suffix="x"), "action": action,
                                         "args": args})) == {"ok": False,
                                                             "error": "unknown args: extra"}
    for key in GOOD_ARGS[action]:
        args = {k: v for k, v in GOOD_ARGS[action].items() if k != key}
        result = service.handle_command({"id": cmd_id(suffix="m" + key.replace("_", "")),
                                         "action": action, "args": args})
        assert plain(result) == {"ok": False, "error": "missing args: " + key}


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
        assert set(snap) == set(contracts.Snapshot.__annotations__) | {"settings_missing",
                                                                       "context"}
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
        assert [(e["pubkey"], e["status"], e["last_error"]) for e in pending] == [
            (T, "still_admin", service_mod.STILL_ADMIN_ERROR)]
        assert runtime(openhop)["ledger"]["pending"][0]["status"] == "still_admin"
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
        assert (entry["status"], entry["last_error"]) == ("unconfirmed",
                                                          service_mod.NO_REPLY_ERROR)
    with_fake(t, openhop, admin=True)


def test_a1_cancel_still_revokes(openhop):
    async def t(service, fake, rep):
        await review(service, admin=True, window_s=300)
        await until(lambda: service.review.get("step") == "samples", "the review reaching samples")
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
        # 10 - REVOKE_RESERVE for the session, then setperm and the confirming login
        assert len(fake.mesh_frames()) == 10 - C.REVOKE_RESERVE + 2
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
    Ledger(openhop.data / "revoke.json").add(T, "Hilltop", OWN)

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
    Ledger(openhop.data / "revoke.json").add(T, "Hilltop", OWN)

    async def t(service, fake, rep):
        await service.retry_ledger(set())
        assert [p[0] for p in fake.mesh_frames()] == [fc.LOGIN]
        assert Ledger(openhop.data / "revoke.json").pending() == []
    with_fake(t, openhop, guest_ok=True)     # no guest password: a blank login answers guest


def test_a2_retry_keeps_an_unreachable_repeater(openhop):
    Ledger(openhop.data / "revoke.json").add(T, "Hilltop", OWN)

    async def t(service, fake, rep):
        rep.silent.add(fc.LOGIN)
        await service.retry_ledger(set())
        [entry] = Ledger(openhop.data / "revoke.json").pending()
        assert (entry["status"], entry["tries"]) == ("unconfirmed", 1)
        assert entry["last_error"] == service_mod.NO_REPLY_ERROR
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
    Ledger(openhop.data / "revoke.json").add(other, "Elsewhere", OWN)

    async def t(service, fake, rep):
        await review(service)
        await wait_review(service)
        first, *rest = fake.mesh_frames()
        assert first[0] == fc.LOGIN and first[1:33] == fc.OTHER
        assert rest[0][0] == fc.LOGIN and rest[0][1:33] == TARGET   # then the review itself
        [entry] = Ledger(openhop.data / "revoke.json").pending()
        assert entry["pubkey"] == other and entry["status"] == "unconfirmed"
    with_fake(t, openhop)


def test_revoke_retry_command_returns_pending_and_throttles(openhop):
    Ledger(openhop.data / "revoke.json").add(T, "Hilltop", OWN)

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
        service._prepared[T] = (NOW, "Hilltop", False)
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
        assert result == {"ok": False, "error": "No saved report with that id.",
                          "expires_at": NOW + C.RESULT_TTL_S}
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
    Ledger(openhop.data / "revoke.json").add(T, "Hilltop", OWN)

    async def t(service, fake, rep):
        result = await ok(service, "ledger_dismiss", {"pubkey": T})
        assert result["pending"] == []
        assert Ledger(openhop.data / "revoke.json").pending() == []
        assert fake.mesh_frames() == []         # local only: nothing goes over the mesh
        bad = await cmd(service, "ledger_dismiss", {"pubkey": "zz"})
        assert bad["ok"] is False
    with_fake(t, openhop)


# --------------------------------------------------------------------------------------
# Revision 2: security review fixes (ledger confirmation, tracking, races, budgets)
# --------------------------------------------------------------------------------------

def ledger(openhop) -> list[dict]:
    return Ledger(openhop.data / "revoke.json").pending()


def mesh_kinds(fake):
    return [p[0] for p in fake.mesh_frames()]


def test_r2_login_fail_never_clears_on_a_retry(openhop):
    Ledger(openhop.data / "revoke.json").add(T, "Hilltop", OWN)

    async def t(service, fake, rep):
        await service.retry_ledger(set())
        assert mesh_kinds(fake) == [fc.LOGIN]
        [entry] = ledger(openhop)
        assert (entry["status"], entry["last_error"]) == ("unconfirmed",
                                                          service_mod.NO_REPLY_ERROR)
    with_fake(t, openhop, guest_ok=False, spurious_login_fail=True)


def test_r2_login_fail_never_clears_after_setperm(openhop):
    async def t(service, fake, rep):
        await review(service, admin=True)
        await wait_review(service)
        assert last_two_mesh(fake) == REVOKED
        [entry] = ledger(openhop)
        assert entry["status"] == "unconfirmed"
    with_fake(t, openhop, admin=True, guest_ok=False, spurious_login_fail=True)


def test_r2_silent_repeater_with_a_guest_password_is_unconfirmed_and_kept(openhop):
    async def t(service, fake, rep):
        await review(service, admin=True)
        await wait_review(service)
        assert last_two_mesh(fake) == REVOKED and rep.admin is False   # setperm did work
        [entry] = ledger(openhop)
        assert (entry["status"], entry["last_error"]) == ("unconfirmed",
                                                          service_mod.NO_REPLY_ERROR)
        assert entry["advisor_key"] == OWN and entry["tries"] == 1
        assert entry["next_try"] == NOW + C.RETRY_BACKOFF_FIRST_S
        assert runtime(openhop)["ledger"]["pending"] == [entry]
    with_fake(t, openhop, admin=True, guest_ok=False)


def test_r2_confirm_waits_after_setperm(openhop, monkeypatch):
    monkeypatch.setattr(C, "CONFIRM_DELAY_S", 0.4)

    async def t(service, fake, rep):
        await review(service, admin=True)
        await wait_review(service)
        assert last_two_mesh(fake) == REVOKED
        stamps = [at for p, at in zip(fake.received, fake.received_at) if p[0] in fc.MESH]
        assert stamps[-1] - stamps[-2] >= 0.4
        assert ledger(openhop) == []            # guest-blank repeater: confirmed, cleared
    with_fake(t, openhop, admin=True, guest_ok=True)


def _misread_review(openhop, monkeypatch, quiet_s, **late):
    """An admin review whose status replies all come late (after the client gave up);
    setperm doesn't take. The late reply to the last status lands while the confirming
    login would be pending, and openHop would read it as "logged in, not admin"."""
    monkeypatch.setattr(C, "CONFIRM_QUIET_S", quiet_s)
    late = late or {"late_status_s": 0.5}
    out = {}

    async def t(service, fake, rep):
        fake.timeout_ms = 600                   # the login waits long enough for its answer
        await review(service, admin=True)
        await wait_review(service, timeout=30)
        assert last_two_mesh(fake) == REVOKED
        out.update(misparsed=rep.misparsed, pending=ledger(openhop))
    with_fake(t, openhop, admin=True, setperm_works=False, login_delay_s=0.4, **late)
    return out


def test_r2_a_late_status_reply_during_the_confirm_does_not_clear(openhop, monkeypatch):
    out = _misread_review(openhop, monkeypatch, quiet_s=0.8)
    assert out["misparsed"] == 0                # the confirm waited the late reply out
    [entry] = out["pending"]
    assert entry["status"] == "still_admin"


def test_r2_the_misread_is_real_without_the_quiet_wait(openhop, monkeypatch):
    """Control for the test above: the fake does reproduce openHop's misread, and without
    CONFIRM_QUIET_S it would clear an entry whose key is still admin."""
    # Event-driven, not timed: the held late reply is delivered once the confirming login
    # is sent, so this holds however slowly the machine runs.
    out = _misread_review(openhop, monkeypatch, quiet_s=0.0, hold_status=True)
    assert out["misparsed"] >= 1 and out["pending"] == []


def test_r2_key_rotated_marks_key_changed_and_sends_no_login(openhop):
    old = "77" * 32
    Ledger(openhop.data / "revoke.json").add(T, "Hilltop", old)
    # plus an entry from before Revision 2 (no key)
    doc = json.loads((openhop.data / "revoke.json").read_text())
    doc["pending"].append({"pubkey": fc.OTHER.hex(), "name": "Old", "since": NOW - 5})
    (openhop.data / "revoke.json").write_text(json.dumps(doc))

    async def t(service, fake, rep):
        service.advisor_key = None              # not known yet: the session's SELF_INFO says
        await ok(service, "revoke_retry")
        await service.drain()
        assert fake.mesh_frames() == []
        entries = {e["pubkey"]: e for e in ledger(openhop)}
        for pk in (T, fc.OTHER.hex()):
            assert entries[pk]["status"] == "key_changed"
            assert entries[pk]["last_error"] == service_mod.KEY_CHANGED_ERROR
        assert entries[T]["advisor_key"] == old
        # and a new review of that repeater is refused until the old key is dealt with
        result = await cmd(service, "prepare", {"pubkey": T, "name": "Hilltop", "admin": False})
        assert result["ok"] is False and "older Advisor key" in result["error"]
    with_fake(t, openhop, admin=True)


def test_r2_prepare_without_admin_still_tracks_and_a_guest_review_clears_it(openhop):
    async def t(service, fake, rep):
        await ok(service, "prepare", {"pubkey": T, "name": "Hilltop", "admin": False})
        [entry] = ledger(openhop)
        assert (entry["pubkey"], entry["advisor_key"], entry["status"]) == (T, OWN, "pending")
        await ok(service, "review", {"pubkey": T, "window_s": 60, "role": "guest",
                                     "fw_level": 1})
        await until(lambda: service.review.get("step") in (
            "owner", "telemetry", "neighbours", "status", "samples", "analyse", None),
            "the review reaching a step")
        r = await wait_review(service)
        assert r["state"] == "done" and ledger(openhop) == []
        assert fc.SEND_TXT not in mesh_kinds(fake)          # cleared by the start login
        assert mesh_kinds(fake).count(fc.LOGIN) == 1
    with_fake(t, openhop)


def test_r2_untrustworthy_start_login_is_checked_again_at_the_end(openhop, monkeypatch):
    monkeypatch.setattr(C, "CONFIRM_QUIET_S", 0.3)

    async def t(service, fake, rep):
        await ok(service, "prepare", {"pubkey": T, "name": "Hilltop", "admin": False})
        service._unanswered[T] = time.monotonic()   # an earlier request may still answer
        await ok(service, "review", {"pubkey": T, "window_s": 60, "role": "guest",
                                     "fw_level": 1})
        await wait_review(service)
        kinds = mesh_kinds(fake)
        assert kinds[0] == fc.LOGIN and kinds[-1] == fc.LOGIN and fc.SEND_TXT not in kinds
        assert ledger(openhop) == []            # the quiet check at the end cleared it
    with_fake(t, openhop)


def test_r2_admin_login_without_a_review_is_kept_until_a_retry(openhop):
    clock = Clock()

    async def t(service, fake, rep):
        await ok(service, "prepare", {"pubkey": T, "name": "Hilltop", "admin": False})
        rep.admin = True                        # the page logged in with the admin password
        await service.retry_ledger(set())       # ... and never sent `review`
        assert fake.mesh_frames() == []         # just prepared: not touched
        assert [e["pubkey"] for e in ledger(openhop)] == [T]
        clock.now += contracts.PREPARE_VALID_S + 1
        await service.retry_ledger(set())
        assert mesh_kinds(fake) == [fc.LOGIN, fc.SEND_TXT, fc.LOGIN]
        assert rep.admin is False and ledger(openhop) == []
    with_fake(t, openhop, clock=clock)


def test_r2_admin_login_without_a_review_and_a_guest_password_stays(openhop):
    clock = Clock()

    async def t(service, fake, rep):
        await ok(service, "prepare", {"pubkey": T, "name": "Hilltop", "admin": False})
        rep.admin = True
        clock.now += contracts.PREPARE_VALID_S + 1
        await service.retry_ledger(set())
        assert mesh_kinds(fake) == [fc.LOGIN, fc.SEND_TXT, fc.LOGIN]
        [entry] = ledger(openhop)
        assert entry["status"] == "unconfirmed"
    with_fake(t, openhop, clock=clock, guest_ok=False)


def test_r2_retry_waiting_on_the_lock_while_prepare_readds_leaves_the_entry(openhop):
    Ledger(openhop.data / "revoke.json").add(T, "Hilltop", OWN)

    async def t(service, fake, rep):
        await service._companion_lock.acquire()     # something else holds the companion
        prep = asyncio.ensure_future(cmd(service, "prepare",
                                         {"pubkey": T, "name": "Hilltop", "admin": False}))
        await asyncio.sleep(0.05)                   # prepare queues on the lock first
        retry = asyncio.ensure_future(service.retry_ledger(set()))
        await asyncio.sleep(0.05)                   # the retry checked T was due, and waits
        rep.admin = True                            # the page will log in as admin
        service._companion_lock.release()
        assert (await prep)["ok"] is True
        await retry
        assert fake.mesh_frames() == []             # never checked behind prepare's back
        [entry] = ledger(openhop)
        assert entry["pubkey"] == T and entry["status"] == "pending"
    with_fake(t, openhop)


def test_r2_ledger_cap_refuses_prepare(openhop):
    led = Ledger(openhop.data / "revoke.json")
    others = ["%064x" % (i + 1) for i in range(C.LEDGER_MAX)]
    for pk in others:
        led.add(pk, "x", OWN)

    async def t(service, fake, rep):
        result = await cmd(service, "prepare", {"pubkey": T, "name": "Hilltop", "admin": False})
        assert result["ok"] is False and "already tracking 10" in result["error"]
        assert [e["pubkey"] for e in ledger(openhop)] == others
        assert T not in service._prepared
        result = await cmd(service, "review", {"pubkey": T, "window_s": 60, "role": "guest",
                                               "fw_level": None})
        assert result["ok"] is False and fake.mesh_frames() == []
    with_fake(t, openhop)


def test_r2_corrupt_ledger_fails_closed(openhop):
    path = openhop.data / "revoke.json"
    path.write_text("{oops")

    async def t(service, fake, rep):
        assert service_mod.LEDGER_FAULT in runtime(openhop)["problems"]
        result = await cmd(service, "prepare", {"pubkey": T, "name": "Hilltop", "admin": True})
        assert result["ok"] is False and "revoke.json" in result["error"]
        service._prepared[T] = (NOW, "Hilltop")     # even if it had been prepared before
        result = await cmd(service, "review", {"pubkey": T, "window_s": 60, "role": "guest",
                                               "fw_level": None})
        assert result["ok"] is False and "revoke.json" in result["error"]
        await service.retry_ledger(set(), force=True)
        assert fake.mesh_frames() == []
        assert path.read_text() == "{oops"
        assert sorted(f.name for f in openhop.data.iterdir() if "revoke" in f.name) == [
            "revoke.json"]
    with_fake(t, openhop)


def test_r2_retry_backoff(openhop):
    Ledger(openhop.data / "revoke.json").add(T, "Hilltop", OWN)
    clock = Clock()

    async def t(service, fake, rep):
        rep.silent.add(fc.LOGIN)
        await service.retry_ledger(set())
        assert len(fake.mesh_frames()) == 1
        [e] = ledger(openhop)
        assert (e["tries"], e["last_try"], e["next_try"]) == (1, NOW, NOW + 60)
        clock.now += 59
        await service.retry_ledger(set())       # not due yet
        assert len(fake.mesh_frames()) == 1
        clock.now += 2
        await service.retry_ledger(set())
        [e] = ledger(openhop)
        assert len(fake.mesh_frames()) == 2 and e["tries"] == 2
        assert e["next_try"] == clock.now + 240
        clock.now += 61                         # revoke_retry ignores the backoff
        await ok(service, "revoke_retry")
        await service.drain()
        assert len(fake.mesh_frames()) == 3 and ledger(openhop)[0]["tries"] == 3
        assert ledger(openhop)[0]["next_try"] == clock.now + 960
        for _ in range(10):
            await service._record_check(T, "no_reply", ledger(openhop)[0])
        e = ledger(openhop)[0]
        assert e["next_try"] == clock.now + C.RETRY_BACKOFF_MAX_S
    with_fake(t, openhop, clock=clock)


def test_r2_hourly_retry_budget(openhop, monkeypatch):
    monkeypatch.setattr(C, "RETRY_MESH_PER_HOUR", 4)
    led = Ledger(openhop.data / "revoke.json")
    keys = ["%064x" % (i + 1) for i in range(4)]
    for pk in keys:
        led.add(pk, "x", OWN)
    clock = Clock()

    async def t(service, fake, rep):
        await service.retry_ledger(set(), force=True)
        # each check is one (unanswered) login; an entry starts only with 3 requests left
        assert mesh_kinds(fake) == [fc.LOGIN, fc.LOGIN]
        problems = runtime(openhop)["problems"]
        assert any("paused its access checks" in p for p in problems)
        assert json.loads((openhop.data / "state.json").read_text())["retry_mesh"] == [NOW] * 2
        await service.retry_ledger(set(), force=True)
        assert len(fake.mesh_frames()) == 2
        clock.now += 3601                       # an hour later the budget is back
        await service.retry_ledger(set(), force=True)
        assert len(fake.mesh_frames()) == 4
    with_fake(t, openhop, clock=clock)


def test_r2_dismiss_refused_for_a_just_prepared_repeater(openhop):
    clock = Clock()

    async def t(service, fake, rep):
        await ok(service, "prepare", {"pubkey": T, "name": "Hilltop", "admin": False})
        result = await cmd(service, "ledger_dismiss", {"pubkey": T})
        assert result["ok"] is False and "just made ready" in result["error"]
        assert [e["pubkey"] for e in ledger(openhop)] == [T]
        clock.now += contracts.PREPARE_VALID_S + 1
        assert (await ok(service, "ledger_dismiss", {"pubkey": T})) == {"pending": []}
        assert fake.mesh_frames() == []
    with_fake(t, openhop, clock=clock)


def test_r2_report_and_history_results_expire_and_are_never_persisted(openhop):
    clock = Clock()

    async def t(service, fake, rep):
        rid = await review(service)
        await wait_review(service)
        hist = await cmd(service, "history", {"pubkey": T})
        rep_ = await cmd(service, "report", {"review_id": rid})
        assert rep_["result"]["report"]["review_id"] == rid
        assert rep_["expires_at"] == NOW + C.RESULT_TTL_S and hist["ok"]
        ids = [c for c, r in service.results.items() if "expires_at" in r]
        assert len(ids) == 2
        rt = runtime(openhop)["mailbox"]["results"]
        assert all(c in rt for c in ids)
        saved = json.loads((openhop.data / "mailbox.json").read_text())["results"]
        assert not set(ids) & set(saved)
        assert not any({"report", "reviews"} & set(r.get("result") or {})
                       for r in saved.values())
        clock.now += C.RESULT_TTL_S
        service.write_runtime()
        assert not any(c in runtime(openhop)["mailbox"]["results"] for c in ids)
        # forget purges what is still there before it expires
        await cmd(service, "report", {"review_id": rid})
        await cmd(service, "history", {"pubkey": T})
        assert sum("expires_at" in r for r in service.results.values()) == 2
        await ok(service, "forget", {"pubkey": T})
        assert not any(T in json.dumps(r) for r in runtime(openhop)["mailbox"]["results"]
                       .values())
        assert sum("expires_at" in r for r in service.results.values()) == 0
    with_fake(t, openhop, clock=clock)


def test_r2_forget_all_purges_every_report_and_history_result(openhop):
    async def t(service, fake, rep):
        rid = await review(service)
        await wait_review(service)
        await cmd(service, "report", {"review_id": rid})
        await cmd(service, "history", {"pubkey": fc.OTHER.hex()})
        await ok(service, "forget_all")
        assert not any("expires_at" in r for r in runtime(openhop)["mailbox"]["results"]
                       .values())
    with_fake(t, openhop)


def test_r2_oversized_result_is_an_error(openhop, monkeypatch):
    service = make(openhop)
    monkeypatch.setattr(C, "REPORT_MAX_BYTES", 40)
    out = service._record("c-1797030900000-big", {"ok": True, "result": {"x": "y" * 100}})
    assert out == {"ok": False, "error": service_mod.TOO_LARGE}


def test_r2_old_mailbox_review_results_are_dropped_on_load(openhop):
    (openhop.data / "mailbox.json").write_text(json.dumps({
        "processed": ["c-1797030900000-a", "c-1797030900000-b"],
        "results": {"c-1797030900000-a": {"ok": True, "result": {"report": {"x": 1}}},
                    "c-1797030900000-b": {"ok": True, "result": {"pong": True}}}}))
    service = make(openhop)
    assert list(service.results) == ["c-1797030900000-b"]


def test_r2_pre_review_retry_failure_still_revokes_the_target(openhop, monkeypatch):
    async def boom(*a, **kw):
        raise RuntimeError("injected")

    async def t(service, fake, rep):
        monkeypatch.setattr(service, "retry_ledger", boom)
        await review(service, admin=True)
        r = await wait_review(service)
        assert r["state"] == "done"
        assert last_two_mesh(fake) == REVOKED and ledger(openhop) == []
    with_fake(t, openhop, admin=True)


def test_r2_shutdown_during_the_quiet_wait_keeps_the_entry(openhop, monkeypatch):
    monkeypatch.setattr(C, "CONFIRM_QUIET_S", 30.0)
    Ledger(openhop.data / "revoke.json").add(T, "Hilltop", OWN)

    async def t(service, fake, rep):
        task = asyncio.ensure_future(service.retry_ledger(set()))
        await asyncio.sleep(0.2)
        service.stop()
        await asyncio.wait_for(task, 3)
        assert fake.mesh_frames() == []         # no login sent before the quiet time
        [entry] = ledger(openhop)
        assert entry["last_error"] == service_mod.DEFERRED_ERROR
    with_fake(t, openhop, admin=True)


# --------------------------------------------------------------------------------------
# Revision 3: the live review, context sources (Mesh Lens, CoreScope), C5, C12
# --------------------------------------------------------------------------------------

import socket  # noqa: E402
import threading  # noqa: E402
from pathlib import Path  # noqa: E402

from advisor.corescope import CoreScope, CoreScopeError  # noqa: E402

CS_FIXTURES = Path(__file__).parent / "fixtures" / "corescope"
CS_URL = "https://scope.txme.sh"
CS_ON = {"meshlens": True, "corescope": {"enabled": True, "url": CS_URL}}
OTHER_SAME_BYTE = T[:2] + "77" * 31
HEX64_RUN = re.compile(r"[0-9a-fA-F]{64}")


class FixtureScope(CoreScope):
    """CoreScope answering from the recorded fixtures, with the real budgets and cache."""
    calls: list = []
    missing: set = set()            # kinds answered with a 404
    failing: dict = {}              # kind -> category (every call) or [category] (one per call)

    async def fetch(self, kind, key, *, bucket):
        self._charge(bucket)
        FixtureScope.calls.append(kind)
        await asyncio.sleep(0.01)
        fail = FixtureScope.failing.get(kind)
        if isinstance(fail, list):
            fail = fail.pop(0) if fail else None
        if fail:
            raise CoreScopeError(fail)
        if kind in FixtureScope.missing:
            return None
        return json.loads((CS_FIXTURES / (kind + ".json")).read_text())

    async def test(self):
        self._charge("test")
        return {"ok": True, "nodes": 1234}


@pytest.fixture
def fixture_scope(monkeypatch):
    # Retries wait 0.5 s, then 1 s; the tests that check those numbers set them back.
    monkeypatch.setattr(contracts, "CORESCOPE_RETRY_BASE_S", 0.01)
    FixtureScope.calls = []
    FixtureScope.missing = set()
    FixtureScope.failing = {}
    monkeypatch.setattr(service_mod, "CoreScope", FixtureScope)
    return FixtureScope


def meshlens_file(openhop, **over):
    doc = {
        "version": "1.0.0", "updated_at": time.time() - 5,
        "collisions": {"1": [{"prefix": T[:2], "nodes": [
            {"pubkey": T, "name": "Hilltop", "active": True},
            {"pubkey": OTHER_SAME_BYTE, "name": "Hill Two", "active": True}]}],
            "2": [], "3": []},
        "map": {"nodes": [
            {"pubkey": T, "name": "Hilltop", "type": "Repeater", "lat": 30.5, "lon": -97.7,
             "last_seen": time.time() - 100, "first_seen": time.time() - 9e5,
             "advert_count": 40},
            {"pubkey": OTHER_SAME_BYTE, "name": "Hill Two", "type": "Repeater", "lat": 30.6,
             "lon": -97.6, "last_seen": time.time() - 100, "first_seen": time.time() - 9e5,
             "advert_count": 12}]},
    }
    doc.update(over)
    path = openhop.data.parent.parent / "meshlens" / "data" / "runtime.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc))
    return path


def check_event_log(j):
    """The stored / published event log keeps the contract (Revision 3, C9, C11)."""
    assert list(j["phases"]) == list(contracts.PHASES)
    assert len(j["events"]) <= contracts.MAX_EVENTS
    for e in j["events"]:
        assert e["phase"] in contracts.PHASES and e["source"] in contracts.SOURCES
        assert e["state"] in contracts.EVENT_STATES
        assert e["topic"] is None or e["topic"] in contracts.TOPICS
        assert e["title"] and len(e["title"]) <= contracts.EVENT_TITLE_MAX
        assert e["why"] is None or len(e["why"]) <= contracts.EVENT_WHY_MAX
        for k in ("request", "reply", "takeaway", "remote", "instance"):
            assert e[k] is None or len(e[k]) <= contracts.EVENT_TEXT_MAX
        assert (e["instance"] == "scope.txme.sh") == (e["source"] == "corescope")
        blob = json.dumps(e)
        assert not HEX64_RUN.search(blob), blob
        assert '"lat"' not in blob and '"lon"' not in blob
        for remote in ("Hilltop", "Hill Two", "North Obs", "ops@example"):
            assert remote not in e["title"] + (e["takeaway"] or "") + (e["why"] or "")
    for topic, items in j["learned"].items():
        assert topic in contracts.TOPICS and len(items) <= contracts.LEARNED_PER_TOPIC_MAX
        for i in items:
            assert set(i["sources"]) <= set(contracts.SOURCES)
            for remote in ("Hilltop", "Hill Two", "North Obs"):
                assert remote not in i["text"]


def event_lines(j):
    return ["%-10s %-28s %-9s %s" % (e["phase"], e["step"], e["source"], e["state"])
            for e in j["events"]]


def test_full_admin_review_with_meshlens_and_corescope(openhop, fixture_scope, capsys):
    meshlens_file(openhop)
    seen = {}

    async def t(service, fake, rep):
        orig = service.write_runtime

        def spy():
            orig()
            rv = runtime(openhop)["review"]
            if rv["state"] == "running" and "running" not in seen:
                seen["running"] = rv
        service.write_runtime = spy
        rid = await review(service, admin=True)
        r = await wait_review(service)
        assert r["state"] == "done" and last_two_mesh(fake) == REVOKED
        rt = runtime(openhop)["review"]
        # what the page draws from, while running and after
        live = seen["running"]
        assert {"events", "phases", "learned", "sources", "mesh_requests", "window_s",
                "started_at", "role"} <= set(live)
        assert live["window_s"] == 60 and live["started_at"] == NOW
        assert live["role"] in ("admin", "guest")
        assert rt["role"] == "admin" and rt["mesh_requests"] == len(fake.mesh_frames())
        check_event_log(rt)
        assert [rt["phases"][p]["state"] for p in contracts.PHASES] == ["done"] * 7
        assert rt["phases"]["cleanup"]["result"] == "access removed and confirmed"
        assert rt["sources"]["meshlens"]["state"] == "used"
        cs = rt["sources"]["corescope"]
        order = contracts.CORESCOPE_REVIEW_ORDER
        asked = min(len(order), contracts.CORESCOPE_PER_REVIEW)
        skipped = 1 if asked < len(order) else 0
        assert (cs["state"], cs["instance"], cs["detail"]) == (
            "used", "scope.txme.sh", "%d answers" % asked)
        by_source = {}
        for e in rt["events"]:
            by_source.setdefault(e["source"], []).append(e)
        # in priority order until the per-review budget says no (if it does)
        assert [e["step"] for e in by_source["corescope"]] == [
            "corescope." + k for k in order[:asked + skipped]]
        assert [e["state"] for e in by_source["corescope"]] == (
            ["answered"] * asked + ["skipped"] * skipped)
        assert fixture_scope.calls == list(order[:asked])
        health = by_source["corescope"][0]
        assert health["request"] == "GET /api/nodes/a0a1a2…/health"
        assert [e["step"] for e in by_source["meshlens"]] == ["meshlens"]
        assert by_source["meshlens"][0]["state"] == "answered"
        steps = [e["step"] for e in rt["events"] if e["phase"] == "cleanup"]
        assert steps == ["setperm", "confirm"]
        assert {i["text"] for i in rt["learned"]["path_ids"]} == {
            "1 other repeater shares its first 1 byte (1 active)"}
        assert by_source["meshlens"][0]["takeaway"] == (
            "It has its position; 1 other repeater shares its first byte")
        assert all(not i["provisional"] for items in rt["learned"].values() for i in items)
        # the snapshot carries the context, and the report and its events are stored
        snap = json.loads(service.store._db.execute(
            "SELECT snapshot_json FROM reviews").fetchone()[0])
        ctx = snap["context"]
        assert ctx["sources"]["meshlens"]["state"] == "used"
        assert ctx["meshlens"]["collisions"]["1"][0]["pubkey"] == OTHER_SAME_BYTE
        assert ctx["corescope"]["instance"] == "scope.txme.sh"
        assert ctx["corescope"]["observers"]
        saved = (await ok(service, "report", {"review_id": rid}))["report"]
        assert saved["events"]["events"] == rt["events"]
        assert saved["sources"]["corescope"]["state"] == "used"
        assert set(saved["events"]) == {"events", "phases", "learned", "sources"}
        with capsys.disabled():
            print("\n" + "\n".join(event_lines(rt)))
    with_fake(t, openhop, admin=True, context=CS_ON)


def test_guest_review_without_context_skips_history_and_cleanup(openhop):
    async def t(service, fake, rep):
        await review(service)
        await wait_review(service)
        rt = runtime(openhop)["review"]
        check_event_log(rt)
        assert rt["phases"]["history"] == {"state": "skipped", "result": None,
                                           "reason": "CoreScope is off"}
        assert rt["phases"]["settings"]["reason"] == "guest login: settings need admin"
        assert rt["phases"]["cleanup"]["state"] == "skipped"
        assert rt["sources"]["meshlens"]["state"] == "not_installed"
        assert rt["sources"]["corescope"]["state"] == "off"
        assert rt["role"] == "guest"
    with_fake(t, openhop)


def test_meshlens_off_is_not_read(openhop):
    meshlens_file(openhop)

    async def t(service, fake, rep):
        await review(service)
        await wait_review(service)
        rt = runtime(openhop)["review"]
        assert rt["sources"]["meshlens"]["state"] == "off"
        assert not [e for e in rt["events"] if e["source"] == "meshlens"]
        snap = json.loads(service.store._db.execute(
            "SELECT snapshot_json FROM reviews").fetchone()[0])
        assert snap["context"]["meshlens"] is None
    with_fake(t, openhop, context={"meshlens": False})


def test_corescope_404_is_not_found(openhop, fixture_scope):
    fixture_scope.missing = set(contracts.CORESCOPE_REVIEW_ORDER)

    async def t(service, fake, rep):
        await review(service)
        await wait_review(service)
        rt = runtime(openhop)["review"]
        assert rt["sources"]["corescope"]["state"] == "not_found"
        assert fixture_scope.calls == ["health"]
        assert rt["phases"]["history"]["state"] == "skipped"
        assert rt["phases"]["history"]["reason"] == "CoreScope doesn't know this repeater"
        snap = json.loads(service.store._db.execute(
            "SELECT snapshot_json FROM reviews").fetchone()[0])
        assert snap["context"]["corescope"] is None
    with_fake(t, openhop, context=CS_ON)


def test_invalid_corescope_url_is_a_problem_and_an_invalid_source(openhop, fixture_scope):
    async def t(service, fake, rep):
        assert [p for p in service.problems if p.startswith("context.corescope.url")]
        assert runtime(openhop)["context_status"]["corescope"] == {
            "state": "invalid", "instance": None, "changed_at": None}
        await review(service)
        await wait_review(service)
        rt = runtime(openhop)["review"]
        assert rt["sources"]["corescope"]["state"] == "invalid"
        assert fixture_scope.calls == []
    with_fake(t, openhop, context={"corescope": {"enabled": True,
                                                 "url": "https://127.0.0.1"}})


def blocking_scope(release: threading.Event):
    """A real CoreScope whose connect never completes (until ``release``)."""
    def resolver(host, port, type=0):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.1.1.1", 443))]

    def connector(family, sockaddr, timeout):
        release.wait(timeout)
        raise TimeoutError()

    class Hanging(CoreScope):
        def __init__(self, instance, **kw):
            super().__init__(instance, resolver=resolver, connector=connector, **kw)
    return Hanging


def _time_to_setperm(openhop, monkeypatch, *, hang, clock):
    out = {}

    async def t(service, fake, rep):
        started = time.monotonic()
        await review(service, admin=True)
        await wait_review(service, timeout=30)
        setperm = next(at for p, at in zip(fake.received, fake.received_at)
                       if p[0] == fc.SEND_TXT and p[13:].startswith(b"setperm"))
        out.update(setperm=setperm - started, total=time.monotonic() - started,
                   review=runtime(openhop)["review"])
    with_fake(t, openhop, admin=True, clock=clock, context=CS_ON if hang else None)
    return out


def test_c5_a_hanging_corescope_never_delays_the_self_revoke(openhop, monkeypatch, capsys):
    monkeypatch.setattr(contracts, "CORESCOPE_REVIEW_BUDGET_S", 2.0)
    release = threading.Event()
    monkeypatch.setattr(service_mod, "CoreScope", blocking_scope(release))
    try:
        off = _time_to_setperm(openhop, monkeypatch, hang=False, clock=Clock())
        (openhop.data / C.STATE_FILE).unlink()      # the 10-minute limit, for the 2nd run
        hung = _time_to_setperm(openhop, monkeypatch, hang=True, clock=Clock(NOW + 3600))
    finally:
        release.set()
    with capsys.disabled():
        print("\nC5: time to setperm: CoreScope off %.3f s, hanging %.3f s; review %.2f s"
              % (off["setperm"], hung["setperm"], hung["total"]))
    assert abs(hung["setperm"] - off["setperm"]) < 1.0
    rv = hung["review"]
    assert rv["state"] == "done"
    assert rv["sources"]["corescope"]["state"] == "unreachable"
    assert rv["sources"]["corescope"]["detail"] == "timeout"
    assert rv["phases"]["history"]["state"] == "skipped"
    assert rv["phases"]["cleanup"]["state"] == "done"
    [health] = [e for e in rv["events"] if e["source"] == "corescope"]
    assert (health["step"], health["state"], health["reply"]) == (
        "corescope.health", "failed", "timeout")
    assert hung["total"] < 2.0 + 3.0           # bounded by the wall budget, not by the hang


def test_c12_ok_after_this_sessions_login_clears_without_a_check(openhop):
    async def t(service, fake, rep):
        await review(service, admin=True)
        r = await wait_review(service)
        assert r["state"] == "done"
        kinds = mesh_kinds(fake)
        assert kinds[-1] == fc.SEND_TXT and kinds.count(fc.LOGIN) == 1   # no confirm login
        assert ledger(openhop) == []
        rt = runtime(openhop)["review"]
        assert rt["phases"]["cleanup"]["result"] == "access removed: the repeater said OK"
        [ev] = [e for e in rt["events"] if e["phase"] == "cleanup"]
        assert (ev["request"], ev["reply"]) == ("setperm 101112… 0", "OK")
    with_fake(t, openhop, admin=True, reply_ts=1_797_000_000)


def test_c12_ok_older_than_the_login_is_not_proof(openhop):
    async def t(service, fake, rep):
        await review(service, admin=True)
        await wait_review(service)
        assert last_two_mesh(fake) == REVOKED          # the blank-login check ran
        assert ledger(openhop) == []                   # and it cleared
    with_fake(t, openhop, admin=True, reply_ts=1_796_999_999)


def test_c12_ok_not_exactly_ok_is_not_proof(openhop):
    async def t(service, fake, rep):
        orig = rep._answer

        def answer(p):
            if p[0] == fc.SEND_TXT and p[13:].startswith(b"setperm"):
                rep.admin = False
                tag = fake.take_tag()
                fake.inbox.append(fc.msg_v3("OK ", pk=rep.key, ts=1_797_000_000))
                return [fc.sent(tag, fake.timeout_ms), fc.MSG_WAITING]
            return orig(p)
        fake.script[fc.SEND_TXT] = answer
        await review(service, admin=True)
        await wait_review(service)
        assert last_two_mesh(fake)[-1] == (fc.LOGIN, 33)
    with_fake(t, openhop, admin=True)


def test_c12_a_reply_for_another_key_is_not_proof(openhop):
    async def t(service, fake, rep):
        comp = AdvisorCompanion("127.0.0.1", fake.port, request_budget=10,
                                reply_timeout_s=0.2)
        try:
            await comp.open()
            await comp.ensure_contact(T, "Hilltop")
            await comp.login_blank(T)
            assert await service._setperm(comp, T, "77" * 32, None) is False
            assert await service._setperm(comp, T, OWN, None) is True
            assert await service._setperm(comp, T, None, None) is False
        finally:
            await comp.close()
    with_fake(t, openhop, admin=True, reply_ts=1_797_000_000)


def test_c12_no_session_login_means_no_proof(openhop):
    async def t(service, fake, rep):
        comp = AdvisorCompanion("127.0.0.1", fake.port, request_budget=10,
                                reply_timeout_s=0.2)
        try:
            await comp.open()
            await comp.ensure_contact(T, "Hilltop")
            assert await service._setperm(comp, T, OWN, None) is False
        finally:
            await comp.close()
    with_fake(t, openhop, admin=True, reply_ts=1_797_000_000)


def test_fix6_setperm_without_a_reply_is_resent_once_then_checked(openhop):
    async def t(service, fake, rep):
        rep.silent.add("cli:setperm %s 0" % OWN)
        orig = rep._answer

        def answer(p):          # setperm takes effect; only its reply is lost
            if p[0] == fc.SEND_TXT and p[13:].startswith(b"setperm"):
                rep.admin = False
            return orig(p)
        fake.script[fc.SEND_TXT] = answer
        await review(service, admin=True)
        await wait_review(service)
        assert rep.cli_seen[-2:] == ["setperm %s 0" % OWN] * 2
        assert mesh_kinds(fake)[-1] == fc.LOGIN
        assert ledger(openhop) == []            # setperm worked; the check confirmed it
        rt = runtime(openhop)["review"]
        cleanup = [(e["step"], e["state"]) for e in rt["events"] if e["phase"] == "cleanup"]
        assert cleanup == [("setperm", "no_answer"), ("setperm", "no_answer"),
                           ("confirm", "answered")]
        assert len(fake.mesh_frames()) <= contracts.MAX_MESH_REQUESTS_PER_REVIEW
    with_fake(t, openhop, admin=True)


def test_corescope_test_command(openhop, fixture_scope):
    async def t(service, fake, rep):
        assert await ok(service, "corescope_test") == {"ok": True, "instance": "scope.txme.sh",
                                                       "nodes": 1234}
        # the Test bucket: one per 10 s
        assert await ok(service, "corescope_test") == {"ok": False, "error": "budget"}
        result = await cmd(service, "corescope_test", {"x": 1})
        assert result == {"ok": False, "error": "unknown args: x"}
    with_fake(t, openhop, context=CS_ON)


def test_corescope_test_refused_when_off(openhop, fixture_scope):
    async def t(service, fake, rep):
        result = await cmd(service, "corescope_test")
        assert result["ok"] is False and "CoreScope is off" in result["error"]
    with_fake(t, openhop)


def test_corescope_test_reports_a_category(openhop, monkeypatch):
    class Failing(CoreScope):
        async def test(self):
            raise CoreScopeError("tls")
    monkeypatch.setattr(service_mod, "CoreScope", Failing)

    async def t(service, fake, rep):
        assert await ok(service, "corescope_test") == {"ok": False, "error": "tls"}
    with_fake(t, openhop, context=CS_ON)


def test_corescope_client_is_kept_per_instance_and_dropped_when_off(openhop, fixture_scope):
    async def t(service, fake, rep):
        await ok(service, "corescope_test")
        first = service._corescope
        assert first is not None and first.budget_left("test") == 0
        first._cache[("scope.txme.sh", "/x")] = (0.0, {})
        service.reload_config()
        assert service._corescope is first                  # same instance: kept
        write_config(openhop, companion={"name": "Advisor", "host": "127.0.0.1",
                                         "port": fake.port},
                     context={"corescope": {"enabled": True,
                                            "url": "https://analyzer.meshtexas.org"}})
        service.reload_config()
        assert service._corescope is None and first._cache == {}
        assert runtime(openhop)["context_status"]["corescope"] == {
            "state": "configured", "instance": "analyzer.meshtexas.org", "changed_at": NOW}
        await ok(service, "corescope_test")
        second = service._corescope
        second._cache[("analyzer.meshtexas.org", "/x")] = (0.0, {})
        write_config(openhop, companion={"name": "Advisor", "host": "127.0.0.1",
                                         "port": fake.port}, context={"meshlens": True})
        service.reload_config()
        assert service._corescope is None and second._cache == {}
        assert runtime(openhop)["context_status"]["corescope"] == {
            "state": "off", "instance": None, "changed_at": None}
    with_fake(t, openhop, context=CS_ON)


def _set_instance(openhop, fake, url, enabled=True):
    write_config(openhop, companion={"name": "Advisor", "host": "127.0.0.1", "port": fake.port},
                 context={"corescope": {"enabled": enabled, "url": url}})


def test_corescope_budget_survives_instance_changes_and_toggles(openhop, fixture_scope):
    """C6: switching the instance A -> B -> A, or off and on, between Tests never resets the
    hourly budget: the 11th Test in the hour is `budget`."""
    clock = Clock()
    urls = [CS_URL, "https://analyzer.meshtexas.org"]

    async def t(service, fake, rep):
        for i in range(10):
            _set_instance(openhop, fake, urls[i % 2])
            service.reload_config()
            if i == 4:                                  # and once off and on again
                _set_instance(openhop, fake, urls[0], enabled=False)
                service.reload_config()
                assert service._corescope is None
                _set_instance(openhop, fake, urls[i % 2])
                service.reload_config()
            assert (await ok(service, "corescope_test"))["ok"] is True, i
            assert service._corescope.budget is service._cs_budget
            clock.now += 10
        _set_instance(openhop, fake, urls[0])
        service.reload_config()
        assert await ok(service, "corescope_test") == {"ok": False, "error": "budget"}
        clock.now += 3600
        assert (await ok(service, "corescope_test"))["ok"] is True
    with_fake(t, openhop, clock=clock, context=CS_ON)


def test_corescope_budget_survives_a_restart(openhop, fixture_scope):
    clock = Clock()

    async def t(service, fake, rep):
        for _ in range(10):
            assert (await ok(service, "corescope_test"))["ok"] is True
            clock.now += 10
    with_fake(t, openhop, clock=clock, context=CS_ON)
    saved = json.loads((openhop.data / C.STATE_FILE).read_text())
    assert saved["corescope_calls"] == {"review": [],
                                        "test": [NOW + 10 * i for i in range(10)]}

    async def again(service, fake, rep):            # a new Service on the same data dir
        assert await ok(service, "corescope_test") == {"ok": False, "error": "budget"}
        clock.now += 3600
        assert (await ok(service, "corescope_test"))["ok"] is True
        assert json.loads((openhop.data / C.STATE_FILE).read_text())["corescope_calls"] == {
            "review": [], "test": [clock.now]}
    with_fake(again, openhop, clock=clock, context=CS_ON)


def test_corescope_review_calls_count_against_the_shared_budget(openhop, fixture_scope):
    async def t(service, fake, rep):
        await review(service, admin=True)
        assert (await wait_review(service))["state"] == "done"
        saved = json.loads((openhop.data / C.STATE_FILE).read_text())
        per_review = contracts.CORESCOPE_PER_REVIEW
        asked = min(len(contracts.CORESCOPE_REVIEW_ORDER), per_review)
        assert len(saved["corescope_calls"]["review"]) == len(fixture_scope.calls) == asked
        # a new review may make its full per-review count, within what is left of the hour
        hour_left = contracts.CORESCOPE_PER_HOUR - asked
        assert service._cs_budget.left("review") == min(per_review, hour_left)
        assert service._cs_budget.left("review", per_review) == 0
    with_fake(t, openhop, admin=True, context=CS_ON)


def test_corescope_instance_changed_at(openhop, fixture_scope):
    """C8: when the instance changes or CoreScope is turned on, the time is recorded, kept in
    state.json and published for the Settings card; an unchanged config leaves it alone."""
    clock = Clock()

    def published():
        return runtime(openhop)["context_status"]["corescope"]

    def saved():
        return json.loads((openhop.data / C.STATE_FILE).read_text())["corescope_instance"]

    async def t(service, fake, rep):
        assert published() == {"state": "configured", "instance": "scope.txme.sh",
                               "changed_at": NOW}
        assert saved() == {"instance": "scope.txme.sh", "changed_at": NOW}
        clock.now += 100
        service._raw_config = None                      # re-read the same config: no change
        service.reload_config()
        assert published()["changed_at"] == NOW
        _set_instance(openhop, fake, "https://analyzer.meshtexas.org")
        service.reload_config()
        assert published() == {"state": "configured", "instance": "analyzer.meshtexas.org",
                               "changed_at": NOW + 100}
        clock.now += 100
        _set_instance(openhop, fake, "https://analyzer.meshtexas.org", enabled=False)
        service.reload_config()
        assert published() == {"state": "off", "instance": None, "changed_at": None}
        assert saved() == {"instance": None, "changed_at": NOW + 200}
        clock.now += 100
        _set_instance(openhop, fake, "https://analyzer.meshtexas.org")    # on again
        service.reload_config()
        assert published()["changed_at"] == NOW + 300
        clock.now += 100
        _set_instance(openhop, fake, "https://127.0.0.1")                 # invalid: not set
        service.reload_config()
        assert published() == {"state": "invalid", "instance": None, "changed_at": None}
        _set_instance(openhop, fake, "https://Analyzer.meshtexas.org/")   # same A-label
        service.reload_config()
        assert published()["changed_at"] == NOW + 400
    with_fake(t, openhop, clock=clock, context=CS_ON)

    async def restarted(service, fake, rep):            # kept across a restart
        clock.now += 1000
        _set_instance(openhop, fake, "https://analyzer.meshtexas.org")
        service.reload_config()
        assert published()["changed_at"] == NOW + 400
    with_fake(restarted, openhop, clock=clock,
              context={"corescope": {"enabled": True, "url": "https://analyzer.meshtexas.org"}})


@pytest.mark.parametrize("bad", [
    {"instance": "127.0.0.1", "changed_at": NOW}, {"instance": 7, "changed_at": NOW},
    {"instance": "scope.txme.sh", "changed_at": 10**400}, "x", None])
def test_corescope_instance_state_is_vetted(openhop, bad):
    (openhop.data / C.STATE_FILE).write_text(json.dumps({"corescope_instance": bad}))
    service = make(openhop)
    assert service._cs_instance in (None, "scope.txme.sh")
    assert service._cs_changed_at is None


def test_cancel_does_not_wait_out_a_hanging_corescope(openhop, monkeypatch):
    """After a cancel the review stops CoreScope at once (source unreachable, "review
    cancelled") instead of waiting out the rest of its 20 s wall budget."""
    release = threading.Event()
    monkeypatch.setattr(service_mod, "CoreScope", blocking_scope(release))

    async def t(service, fake, rep):
        await review(service, admin=True, window_s=300)
        await until(lambda: service.review.get("step") == "samples", "the review reaching samples")
        cancelled = time.monotonic()
        assert (await ok(service, "cancel"))["cancelled"] is True
        r = await wait_review(service, timeout=30)
        took = time.monotonic() - cancelled
        assert r["state"] == "cancelled", r
        assert took < 2.0, took
        rv = runtime(openhop)["review"]
        assert rv["sources"]["corescope"] == {"state": "unreachable",
                                              "detail": "review cancelled", "updated_at": None,
                                              "instance": "scope.txme.sh"}
        assert rv["phases"]["history"] == {"state": "skipped", "result": None,
                                           "reason": "the review was cancelled"}
        [health] = [e for e in rv["events"] if e["source"] == "corescope"]
        assert (health["state"], health["reply"]) == ("failed", "review cancelled")
        assert last_two_mesh(fake) == REVOKED
    try:
        with_fake(t, openhop, admin=True, context=CS_ON)
    finally:
        release.set()


def test_forget_clears_the_corescope_cache(openhop, fixture_scope):
    async def t(service, fake, rep):
        await ok(service, "corescope_test")
        service._corescope._cache[("scope.txme.sh", "/x")] = (0.0, {})
        await ok(service, "forget", {"pubkey": T})
        assert service._corescope._cache == {}
        service._corescope._cache[("scope.txme.sh", "/x")] = (0.0, {})
        await ok(service, "forget_all")
        assert service._corescope._cache == {}
    with_fake(t, openhop, context=CS_ON)


def test_context_status_meshlens(openhop):
    async def t(service, fake, rep):
        await service.refresh_context_status()
        st = runtime(openhop)["context_status"]
        assert st["meshlens"]["state"] == "not_installed"
        assert st["corescope"] == {"state": "off", "instance": None, "changed_at": None}
        meshlens_file(openhop)
        await service.refresh_context_status()
        assert runtime(openhop)["context_status"]["meshlens"]["state"] == "used"
        meshlens_file(openhop, updated_at=time.time() - 7200)
        await service.refresh_context_status()
        assert runtime(openhop)["context_status"]["meshlens"]["state"] == "stale"
        write_config(openhop, companion={"name": "Advisor", "host": "127.0.0.1",
                                         "port": fake.port}, context={"meshlens": False})
        service.reload_config()
        await service.drain()
        assert runtime(openhop)["context_status"]["meshlens"]["state"] == "off"
    with_fake(t, openhop)


@pytest.mark.parametrize("context, problem", [
    ([], "context must be"),
    ({"meshlens": "yes"}, "context.meshlens"),
    ({"corescope": []}, "context.corescope must be"),
    ({"corescope": {"enabled": "on"}}, "context.corescope.enabled"),
    ({"corescope": {"enabled": True, "url": 7}}, "context.corescope.url"),
    ({"corescope": {"enabled": True, "url": "http://scope.txme.sh"}}, "context.corescope.url"),
])
def test_bad_context_values_fall_back_with_a_problem(openhop, context, problem):
    write_config(openhop, context=context)
    service = make(openhop)
    service.reload_config()
    assert [p for p in service.problems if p.startswith(problem)]
    assert runtime(openhop)["context_status"]["corescope"]["state"] in ("off", "invalid")


def test_review_runtime_writes_are_throttled(openhop, monkeypatch):
    async def t():
        service = make(openhop)
        writes = []
        monkeypatch.setattr(service, "write_runtime", lambda: writes.append(time.monotonic()))
        service._last_progress_write = 0.0
        for _ in range(50):
            service._publish()
        assert len(writes) == 1                 # the first at once, the rest held back
        await asyncio.sleep(C.REVIEW_WRITE_MIN_S + 0.2)
        assert len(writes) == 2                 # one more, when the second is up
        assert writes[1] - writes[0] >= C.REVIEW_WRITE_MIN_S - 0.01
    asyncio.run(t())


def test_stored_snapshot_keeps_only_the_mesh_lens_nodes_rules_use():
    from advisor.service import _stored_snapshot
    nb = {"total": 1, "rows": [{"prefix": "aaaaaaaaaaaa", "heard_secs_ago": 5, "snr_db": 3.0}]}
    nodes = {("%012x" % i): {"name": str(i)} for i in range(2000)}
    nodes["aaaaaaaaaaaa"] = {"name": "neighbour"}
    nodes["bbbbbbbbbbbb"] = {"name": "collider"}
    ml = {"target": None, "nodes": nodes,
          "collisions": {"1": [{"pubkey": "bb" * 32, "name": "c", "active": True}]}}
    snap = {"neighbours": nb, "context": {"sources": {}, "meshlens": ml, "corescope": None}}
    kept = _stored_snapshot(snap)["context"]["meshlens"]["nodes"]
    assert set(kept) == {"aaaaaaaaaaaa", "bbbbbbbbbbbb"}
    assert len(snap["context"]["meshlens"]["nodes"]) == 2002      # the live snapshot is untouched



def test_one_slow_corescope_endpoint_doesnt_stop_the_rest(openhop, fixture_scope):
    """Live test 2026-12-16: scope.txme.sh's /reach timed out and every later lookup was
    skipped. A timeout on one endpoint moves on; only server-wide failures stop."""
    fixture_scope.failing = {"health": "timeout"}
    tries = 1 + contracts.CORESCOPE_RETRIES

    async def t(service, fake, rep):
        await review(service)
        await wait_review(service)
        rt = runtime(openhop)["review"]
        assert fixture_scope.calls[:tries + 3] == ["health"] * tries + [
            "neighbors", "analytics", "observer_metrics"]
        assert rt["sources"]["corescope"]["state"] == "used"
        assert rt["phases"]["history"]["state"] == "done"
    with_fake(t, openhop, context=CS_ON)


def test_a_server_wide_corescope_failure_stops_asking(openhop, fixture_scope):
    fixture_scope.failing = {"health": "connect"}

    async def t(service, fake, rep):
        await review(service)
        await wait_review(service)
        rt = runtime(openhop)["review"]
        # retried (a refused connection may be a blip), then the server is given up on
        assert fixture_scope.calls == ["health"] * (1 + contracts.CORESCOPE_RETRIES)
        assert rt["sources"]["corescope"]["state"] == "unreachable"
        assert rt["phases"]["history"]["state"] == "skipped"
    with_fake(t, openhop, context=CS_ON)


# --------------------------------------------------------------------------------------
# 0.0.4-beta: zero-hop exemption (A12), CoreScope retries, neutral wording
# --------------------------------------------------------------------------------------

ZERO_HOP, ONE_HOP, UNKNOWN = 0x00, 0x01, 0xFF      # out_path_len as the companion stores it


def full_hour(openhop, n=contracts.MAX_REVIEWS_PER_HOUR):
    (openhop.data / "state.json").write_text(json.dumps({
        "schema": 1, "advisor_key": None,
        "review_starts": [NOW - 3000 + i * 60 for i in range(n)], "last_start": {}}))


def test_zero_hop_target_is_exempt_from_the_wait_and_the_hourly_cap(openhop):
    full_hour(openhop)          # the hourly cap is already reached
    clock = Clock()

    async def t(service, fake, rep):
        fake.set_route(TARGET, ZERO_HOP)
        before = runtime(openhop)["limits"]
        assert before["reviews_last_hour"] == contracts.MAX_REVIEWS_PER_HOUR
        await review(service)
        assert (await wait_review(service))["state"] == "done"
        limits = runtime(openhop)["limits"]
        assert limits["reviews_last_hour"] == contracts.MAX_REVIEWS_PER_HOUR
        assert limits["next_allowed"] == {} and limits["zero_hop"] == {T: True}
        clock.now += 60                 # well inside the 10-minute wait
        await review(service)
        assert (await wait_review(service))["state"] == "done"
        limits = runtime(openhop)["limits"]
        assert limits["reviews_last_hour"] == contracts.MAX_REVIEWS_PER_HOUR
        assert limits["next_allowed"] == {} and limits["zero_hop"] == {T: True}
        assert limits["zero_hop_reviews_last_hour"] == 2       # their own cap instead
        saved = json.loads((openhop.data / C.STATE_FILE).read_text())
        assert saved["last_start"] == {}
        assert saved["review_starts"] == [NOW - 3000 + i * 60 for i in range(6)]
        assert saved["zero_hop_starts"] == [NOW, NOW + 60]
        # limits.zero_hop only covers a recent read
        clock.now += contracts.PREPARE_VALID_S + 1
        assert service.limits_payload()["zero_hop"] == {}
    with_fake(t, openhop, clock=clock)


@pytest.mark.parametrize("route", [UNKNOWN, ONE_HOP])
def test_a_target_not_zero_hop_is_limited_as_before(openhop, route):
    clock = Clock()

    async def t(service, fake, rep):
        fake.set_route(TARGET, route)
        await review(service)
        assert (await wait_review(service))["state"] == "done"
        limits = runtime(openhop)["limits"]
        assert limits["reviews_last_hour"] == 1 and list(limits["next_allowed"]) == [T]
        assert limits["zero_hop"] == {}
        clock.now += 60
        result = await cmd(service, "prepare", {"pubkey": T, "name": "Hilltop", "admin": False})
        assert result["ok"] is False and "10 minutes" in result["error"]
    with_fake(t, openhop, clock=clock)


def test_an_unknown_route_in_a_full_hour_is_refused_before_the_contact_is_added(openhop):
    full_hour(openhop)

    async def t(service, fake, rep):
        result = await cmd(service, "prepare", {"pubkey": T, "name": "Hilltop", "admin": False})
        assert result["ok"] is False and "6 reviews" in result["error"]
        assert fake.mesh_frames() == []
        assert fc.ADD_CONTACT not in fake.codes()       # a refused prepare changes nothing
    with_fake(t, openhop)


def test_a_route_that_stops_being_zero_hop_before_the_review_counts(openhop):
    async def t(service, fake, rep):
        fake.set_route(TARGET, ZERO_HOP)
        await ok(service, "prepare", {"pubkey": T, "name": "Hilltop", "admin": False})
        assert runtime(openhop)["limits"]["zero_hop"] == {T: True}
        fake.set_route(TARGET, ONE_HOP)         # openHop learned a relayed path meanwhile
        await ok(service, "review", {"pubkey": T, "window_s": 60, "role": "guest",
                                     "fw_level": 1})
        assert (await wait_review(service))["state"] == "done"
        limits = runtime(openhop)["limits"]
        assert limits["reviews_last_hour"] == 1 and limits["next_allowed"] == {
            T: NOW + contracts.MIN_SECONDS_BETWEEN_SAME_TARGET}
        assert limits["zero_hop"] == {}
    with_fake(t, openhop)


def test_a_zero_hop_review_whose_session_fails_still_counts(openhop, monkeypatch):
    async def t(service, fake, rep):
        fake.set_route(TARGET, ZERO_HOP)
        await ok(service, "prepare", {"pubkey": T, "name": "Hilltop", "admin": False})

        async def broken(self):
            raise service_mod.CompanionError("could not connect to the companion")
        monkeypatch.setattr(AdvisorCompanion, "open", broken)
        await ok(service, "review", {"pubkey": T, "window_s": 60, "role": "guest",
                                     "fw_level": 1})
        assert (await wait_review(service))["state"] == "failed"
        assert runtime(openhop)["limits"]["reviews_last_hour"] == 1
    with_fake(t, openhop)


def test_the_route_is_read_through_on_contact_not_a_patched_companion(openhop, monkeypatch):
    seen = []
    inner = service_mod.collect

    async def recording(comp, **kw):
        seen.append(("ensure_contact" in vars(comp), kw.get("on_contact")))
        return await inner(comp, **kw)
    monkeypatch.setattr(service_mod, "collect", recording)

    async def t(service, fake, rep):
        fake.set_route(TARGET, ZERO_HOP)
        await review(service)
        assert (await wait_review(service))["state"] == "done"
        [(patched, on_contact)] = seen
        assert patched is False and callable(on_contact)
        assert runtime(openhop)["limits"]["zero_hop_reviews_last_hour"] == 1
    with_fake(t, openhop)


def test_a_route_no_longer_zero_hop_over_the_limit_stops_before_the_login(openhop):
    full_hour(openhop)          # oldest start 50 min ago: free again in 10 min

    async def t(service, fake, rep):
        fake.set_route(TARGET, ZERO_HOP)
        await ok(service, "prepare", {"pubkey": T, "name": "Hilltop", "admin": False})
        fake.set_route(TARGET, ONE_HOP)         # openHop learned a relayed path meanwhile
        await ok(service, "review", {"pubkey": T, "window_s": 60, "role": "guest",
                                     "fw_level": 1})
        rv = await wait_review(service)
        assert rv["state"] == "failed"
        assert rv["error"] == ("This repeater is no longer a direct neighbour, and the review"
                               " limit is reached: try again in 10 min")
        assert fake.mesh_frames() == []         # nothing at all went on the air
        assert runtime(openhop)["review"]["phases"]["cleanup"]["state"] == "skipped"
        limits = runtime(openhop)["limits"]     # and nothing was counted
        assert limits["reviews_last_hour"] == contracts.MAX_REVIEWS_PER_HOUR
        assert limits["zero_hop_reviews_last_hour"] == 0 and limits["next_allowed"] == {}
        saved = json.loads((openhop.data / C.STATE_FILE).read_text())
        assert saved["review_starts"] == [NOW - 3000 + i * 60 for i in range(6)]
        assert saved["zero_hop_starts"] == []
        # the page may have logged in: the entry stays for the ledger's own check
        assert [e["pubkey"] for e in runtime(openhop)["ledger"]["pending"]] == [T]
    with_fake(t, openhop)


def test_a_route_no_longer_zero_hop_still_removes_an_admin_login(openhop):
    full_hour(openhop)

    async def t(service, fake, rep):
        fake.set_route(TARGET, ZERO_HOP)
        await ok(service, "prepare", {"pubkey": T, "name": "Hilltop", "admin": True})
        fake.set_route(TARGET, ONE_HOP)
        await ok(service, "review", {"pubkey": T, "window_s": 60, "role": "admin",
                                     "fw_level": 1})
        rv = await wait_review(service)
        assert rv["state"] == "failed" and "no longer a direct neighbour" in rv["error"]
        assert last_two_mesh(fake) == REVOKED        # A1: the page logged in as admin
        assert fc.LOGIN not in [p[0] for p in fake.mesh_frames()[:-2]]  # no review login
    with_fake(t, openhop, admin=True)


@pytest.mark.parametrize("window_s", [60, 1800])
def test_a_direct_neighbour_shows_as_zero_hop_after_its_first_review(openhop, window_s):
    clock = Clock()

    async def t(service, fake, rep):
        assert runtime(openhop)["limits"]["zero_hop"] == {}
        await review(service, window_s=window_s)    # route unknown: counted as before
        assert (await wait_review(service))["state"] == "done"
        limits = runtime(openhop)["limits"]
        assert limits["reviews_last_hour"] == 1 and limits["zero_hop"] == {T: True}
        # valid for PREPARE_VALID_S, or the review's window if longer
        clock.now += max(contracts.PREPARE_VALID_S, window_s) - 1
        assert service.limits_payload()["zero_hop"] == {T: True}
        clock.now += 2
        assert service.limits_payload()["zero_hop"] == {}
    with_fake(t, openhop, clock=clock, route_after_login=ZERO_HOP)


def test_the_zero_hop_cap_refuses_the_21st_local_review_in_an_hour(openhop):
    n = contracts.ZERO_HOP_REVIEWS_PER_HOUR
    (openhop.data / "state.json").write_text(json.dumps({
        "schema": 1, "advisor_key": None, "review_starts": [], "last_start": {},
        "zero_hop_starts": [NOW - 3000 + i * 60 for i in range(n - 1)]}))

    async def t(service, fake, rep):
        fake.set_route(TARGET, ZERO_HOP)
        assert runtime(openhop)["limits"]["zero_hop_reviews_last_hour"] == n - 1
        await review(service)                   # the 20th
        assert (await wait_review(service))["state"] == "done"
        limits = runtime(openhop)["limits"]
        assert (limits["zero_hop_reviews_last_hour"], limits["zero_hop_max_per_hour"]) == (n, n)
        assert limits["reviews_last_hour"] == 0     # not the general cap
        before = len(fake.received)
        result = await cmd(service, "prepare", {"pubkey": T, "name": "Hilltop", "admin": False})
        assert result["ok"] is False
        assert result["error"] == ("Local reviews are limited to 20 an hour (a repeater may"
                                   " flood its replies): try again in 10 min")
        assert fc.ADD_CONTACT not in [p[0] for p in fake.received[before:]]
    with_fake(t, openhop)


def test_the_zero_hop_cap_is_checked_again_at_review_start(openhop):
    n = contracts.ZERO_HOP_REVIEWS_PER_HOUR

    async def t(service, fake, rep):
        fake.set_route(TARGET, ZERO_HOP)
        await ok(service, "prepare", {"pubkey": T, "name": "Hilltop", "admin": False})
        service._zero_hop_starts = [NOW - 3000] * n     # filled in the meantime
        result = await cmd(service, "review", {"pubkey": T, "window_s": 60, "role": "guest",
                                               "fw_level": 1})
        assert result["ok"] is False and "Local reviews are limited" in result["error"]
        assert fake.mesh_frames() == []
    with_fake(t, openhop)


@pytest.mark.parametrize("action, args", [
    ("prepare", {"pubkey": T, "name": "Hilltop", "admin": False, "zero_hop": True}),
    ("review", {"pubkey": T, "window_s": 60, "role": "guest", "fw_level": 1,
                "zero_hop": True}),
    ("review", {"pubkey": T, "window_s": 60, "role": "guest", "fw_level": 1, "hops": 0}),
])
def test_the_page_cannot_claim_zero_hop(openhop, action, args):
    assert "zero_hop" not in service_mod._ACTION_ARGS[action]
    full_hour(openhop)

    async def t(service, fake, rep):
        result = await cmd(service, action, args)
        assert result["ok"] is False and "unknown args" in result["error"]
        assert runtime(openhop)["limits"]["zero_hop"] == {}
    with_fake(t, openhop)


def cs_events(rt, kind=None):
    return [e for e in rt["events"] if e["source"] == "corescope"
            and (kind is None or e["step"] == "corescope." + kind)]


def test_corescope_timeout_is_retried_then_answered(openhop, fixture_scope, monkeypatch):
    monkeypatch.setattr(contracts, "CORESCOPE_RETRY_BASE_S", 0.5)     # the real waits
    fixture_scope.failing = {"analytics": ["timeout", "timeout"]}

    async def t(service, fake, rep):
        await review(service)
        await wait_review(service)
        rt = runtime(openhop)["review"]
        check_event_log(rt)
        title = collect_mod.step_text("corescope.analytics", "title")
        got = [(e["title"], e["state"], e["reply"]) for e in cs_events(rt, "analytics")]
        assert got[:2] == [
            (title, "retrying", "no answer (timeout), retrying in 0.5 s"),
            (title + " (retry 1 of 2)", "retrying", "no answer (timeout), retrying in 1 s")]
        assert got[2][:2] == (title + " (retry 2 of 2)", "answered")
        assert fixture_scope.calls.count("analytics") == 3
        assert rt["sources"]["corescope"]["state"] == "used"
        snap = json.loads(service.store._db.execute(
            "SELECT snapshot_json FROM reviews").fetchone()[0])
        assert snap["context"]["corescope"]["heard_by"]        # the data is used
    with_fake(t, openhop, context=CS_ON)


def test_corescope_server_error_is_retried_then_moves_on(openhop, fixture_scope):
    fixture_scope.failing = {"health": "server_error"}

    async def t(service, fake, rep):
        await review(service)
        await wait_review(service)
        rt = runtime(openhop)["review"]
        check_event_log(rt)
        assert [e["state"] for e in cs_events(rt, "health")] == [
            "retrying"] * contracts.CORESCOPE_RETRIES + ["failed"]
        assert cs_events(rt, "health")[-1]["reply"] == "server_error"
        assert fixture_scope.calls[:4] == ["health"] * 3 + ["neighbors"]
        assert rt["sources"]["corescope"]["state"] == "used"
    with_fake(t, openhop, context=CS_ON)


@pytest.mark.parametrize("category", ["tls", "not_public", "invalid_url"])
def test_corescope_fatal_categories_are_not_retried(openhop, fixture_scope, category):
    fixture_scope.failing = {"health": category}

    async def t(service, fake, rep):
        await review(service)
        await wait_review(service)
        rt = runtime(openhop)["review"]
        assert fixture_scope.calls == ["health"]
        assert [e["state"] for e in cs_events(rt)] == ["failed"]
        assert rt["sources"]["corescope"] == {**rt["sources"]["corescope"],
                                              "state": "unreachable", "detail": category}
    with_fake(t, openhop, context=CS_ON)


def test_corescope_connect_failing_every_retry_stops_asking(openhop, fixture_scope):
    fixture_scope.failing = {"health": "connect"}

    async def t(service, fake, rep):
        await review(service)
        await wait_review(service)
        rt = runtime(openhop)["review"]
        assert [e["state"] for e in cs_events(rt)] == ["retrying", "retrying", "failed"]
        assert fixture_scope.calls == ["health"] * 3
        assert rt["sources"]["corescope"]["detail"] == "connect"
    with_fake(t, openhop, context=CS_ON)


def test_corescope_retries_stay_inside_the_wall_budget(openhop, fixture_scope, monkeypatch):
    # budget 1 s; a call may take 0.4 s: after the first failure (~0.01 s) a 0.3 s wait fits,
    # after the second (~0.32 s) a 0.6 s wait plus a call doesn't.
    monkeypatch.setattr(contracts, "CORESCOPE_REVIEW_BUDGET_S", 1.0)
    monkeypatch.setattr(contracts, "CORESCOPE_TIMEOUT_S", 0.4)
    monkeypatch.setattr(contracts, "CORESCOPE_RETRY_BASE_S", 0.3)
    fixture_scope.failing = {"health": "connect"}

    async def t(service, fake, rep):
        started = time.monotonic()
        await review(service)
        await wait_review(service)
        rt = runtime(openhop)["review"]
        assert fixture_scope.calls == ["health"] * 2
        assert [e["state"] for e in cs_events(rt)] == ["retrying", "failed"]
        assert time.monotonic() - started < 1.0 + 3.0
    with_fake(t, openhop, context=CS_ON)


def test_corescope_retries_charge_the_budget_and_stop_when_it_is_spent(openhop, fixture_scope,
                                                                       monkeypatch):
    import advisor.corescope as cs_mod
    monkeypatch.setattr(cs_mod, "CORESCOPE_PER_REVIEW", 2)
    fixture_scope.failing = {"health": "timeout"}

    async def t(service, fake, rep):
        await review(service)
        await wait_review(service)
        rt = runtime(openhop)["review"]
        # attempt 1 fails, the retry is charged, then no budget is left for a second retry
        assert fixture_scope.calls == ["health"] * 2
        assert [e["state"] for e in cs_events(rt)] == ["retrying", "failed", "skipped"]
        skipped = cs_events(rt)[-1]
        # the budget went on a failed lookup: "used up", not "not needed" (and not a failure)
        assert (skipped["step"], skipped["reply"], skipped["takeaway"]) == (
            "corescope.neighbors", "call budget used up", None)
    with_fake(t, openhop, context=CS_ON)


def test_corescope_budget_skip_is_not_needed_when_everything_asked_was_answered(
        openhop, fixture_scope, monkeypatch):
    import advisor.corescope as cs_mod
    monkeypatch.setattr(cs_mod, "CORESCOPE_PER_REVIEW", 2)

    async def t(service, fake, rep):
        await review(service)
        await wait_review(service)
        rt = runtime(openhop)["review"]
        assert fixture_scope.calls == ["health", "neighbors"]
        assert [e["state"] for e in cs_events(rt)] == ["answered", "answered", "skipped"]
        skipped = cs_events(rt)[-1]
        assert (skipped["step"], skipped["reply"]) == ("corescope.analytics", "not needed")
    with_fake(t, openhop, context=CS_ON)


def test_c5_holds_with_retries(openhop, monkeypatch, capsys):
    """Every CoreScope call times out quickly, so the lookups retry until the wall budget is
    gone; the self-revoke is as fast as with CoreScope off."""
    import advisor.corescope as cs_mod
    monkeypatch.setattr(contracts, "CORESCOPE_REVIEW_BUDGET_S", 3.0)
    monkeypatch.setattr(contracts, "CORESCOPE_TIMEOUT_S", 0.3)
    monkeypatch.setattr(cs_mod, "CORESCOPE_TIMEOUT_S", 0.3)
    release = threading.Event()
    monkeypatch.setattr(service_mod, "CoreScope", blocking_scope(release))
    try:
        off = _time_to_setperm(openhop, monkeypatch, hang=False, clock=Clock())
        (openhop.data / C.STATE_FILE).unlink()
        hung = _time_to_setperm(openhop, monkeypatch, hang=True, clock=Clock(NOW + 3600))
    finally:
        release.set()
    rv = hung["review"]
    states = [e["state"] for e in cs_events(rv, "health")]
    with capsys.disabled():
        print("\nC5 with retries: time to setperm: CoreScope off %.3f s, timing out %.3f s;"
              " review %.2f s; health %s" % (off["setperm"], hung["setperm"], hung["total"],
                                              states))
    assert abs(hung["setperm"] - off["setperm"]) < 1.0
    assert states == ["retrying", "retrying", "failed"]
    assert rv["state"] == "done" and rv["phases"]["cleanup"]["state"] == "done"
    assert hung["total"] < 3.0 + 3.0


def _summary(kind, **ctx):
    return service_mod._corescope_summary(kind, ctx)


@pytest.mark.parametrize("kind, ctx, takeaway", [
    ("observer_metrics", {"noise_history": []},
     "CoreScope has no noise history for it (it doesn't report as an observer)"),
    ("battery", {"battery": []}, "CoreScope has no battery history for it"),
    ("analytics", {"heard_by": [], "heard_trend": None},
     "CoreScope has no heard-by record for it (no observer has logged it)"),
    ("health", {"observers": None}, "CoreScope has no observer record for it"),
    ("clock_skew", {"clock": None}, "CoreScope has no clock record for it"),
])
def test_corescope_nothing_on_record_is_neutral(kind, ctx, takeaway):
    assert _summary(kind, **ctx) == ("nothing on record", takeaway, [])


def test_corescope_heard_by_summary():
    rows = [{"prefix": "a9cded6a7826", "name": "x", "count": 6009, "median_snr_db": 12.0},
            {"prefix": "ab12cd34ef56", "name": "y", "count": 30, "median_snr_db": 6.0}]
    reply, takeaway, learned = _summary("analytics", heard_by=rows, heard_trend=None)
    assert reply == "heard by 2 observers, median +9 dB, 6039 packets"
    assert takeaway == "Heard by 2 observers, median +9 dB, 6039 packets"
    assert learned == [("links", "cs.heard_by", "CoreScope: " + reply)]
    trend = {"recent_median_snr_db": 4.0, "earlier_median_snr_db": 8.0, "count": 30}
    reply, takeaway, learned = _summary("analytics", heard_by=rows, heard_trend=trend)
    assert takeaway == ("Heard by 2 observers, median +9 dB, 6039 packets;"
                        " heard at +4.0 dB lately, +8.0 dB before")
    assert [k for _, k, _ in learned] == ["cs.heard_by", "cs.trend"]


def test_corescope_neutral_events_in_a_review(openhop, fixture_scope):
    fixture_scope.missing = {"battery"}

    async def t(service, fake, rep):
        await review(service)
        await wait_review(service)
        rt = runtime(openhop)["review"]
        check_event_log(rt)
        [battery] = cs_events(rt, "battery")
        assert (battery["state"], battery["reply"], battery["takeaway"]) == (
            "answered", "nothing on record", "CoreScope has nothing on record for this")
        [analytics] = cs_events(rt, "analytics")
        assert analytics["state"] == "answered" and analytics["reply"].startswith("heard by ")
        assert analytics["topic"] == "links"
        links = [i["text"] for i in rt["learned"]["links"]]
        assert any(x.startswith("CoreScope: heard by ") for x in links)
        assert all(e["state"] != "failed" for e in cs_events(rt))
    with_fake(t, openhop, context=CS_ON)


def test_running_out_of_corescope_time_keeps_what_was_answered(openhop, fixture_scope, monkeypatch):
    """Live test 2026-12-16: /reach timed out, its retry ran out the 20 s budget after six
    answers, and the whole source read "unreachable". What was answered stays used."""
    monkeypatch.setattr(contracts, "CORESCOPE_REVIEW_BUDGET_S", 1.0)
    orig = FixtureScope.fetch

    async def slow_reach(self, kind, key, *, bucket):
        if kind == "reach":
            await asyncio.sleep(5)
        return await orig(self, kind, key, bucket=bucket)
    monkeypatch.setattr(FixtureScope, "fetch", slow_reach)

    async def t(service, fake, rep):
        await review(service)
        await wait_review(service)
        rt = runtime(openhop)["review"]
        assert rt["sources"]["corescope"]["state"] == "used"
        assert "ran out of time" in rt["sources"]["corescope"]["detail"]
        assert rt["phases"]["history"]["state"] == "done"
    with_fake(t, openhop, context=CS_ON)


def test_reach_timeouts_are_not_retried(openhop, fixture_scope):
    fixture_scope.failing = {"reach": "timeout"}

    async def t(service, fake, rep):
        await review(service)
        await wait_review(service)
        assert fixture_scope.calls.count("reach") == 1
    with_fake(t, openhop, context=CS_ON)


# --------------------------------------------------------------------------------------
# a missing own key fails closed (explicit checks, not asserts: python -O drops those)
# --------------------------------------------------------------------------------------

def test_prepare_refuses_when_the_companion_gave_no_own_key(openhop, monkeypatch):
    real_open = AdvisorCompanion.open

    async def open_without_key(self):
        info = await real_open(self)
        self.own_pubkey_hex = None
        return info
    monkeypatch.setattr(AdvisorCompanion, "open", open_without_key)

    async def t(service, fake, rep):
        result = await cmd(service, "prepare", {"pubkey": T, "name": "Hilltop", "admin": True})
        assert result["ok"] is False and "own key" in result["error"]
        assert ledger(openhop) == []
        assert T not in service._prepared
        assert fake.mesh_frames() == []
    with_fake(t, openhop)


def test_setperm_without_an_own_key_sends_nothing(openhop):
    async def main():
        service = make(openhop)
        comp = service._companion("127.0.0.1", 1, C.REVOKE_BUDGET)    # never opened: no key
        with pytest.raises(service_mod.CompanionError):
            await service._setperm(comp, T, None, None)
        assert comp.mesh_requests == 0
    asyncio.run(main())
