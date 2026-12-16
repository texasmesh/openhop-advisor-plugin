"""Audit additions (1.0.0 readiness): the service's error and fail-safe paths that update the
runtime (A1 self-revoke when things go wrong around the review, A2 ledger faults, A15 command
isolation, mailbox robustness). The older test_service.py covers the main flows."""

import asyncio
import json
import logging

import pytest

from advisor.ledger import Ledger
from advisor.service import Service

import fake_companion as fc
from test_service import (Clock, NOW, OWN, T, cmd, fast, make, ok, review, runtime, until,  # noqa: F401
                          wait_review, with_fake, write_config)

SETPERM = "setperm %s 0" % OWN


def setperms(fake):
    return [p for p in fake.mesh_frames() if p[0] == fc.SEND_TXT and p[13:].decode() == SETPERM]


def revoke_file(openhop) -> Ledger:
    return Ledger(openhop.data / "revoke.json")


# --------------------------------------------------------------------------------------
# A1/A2: failures around the review never lose track of an admin login
# --------------------------------------------------------------------------------------

def test_admin_review_when_the_companion_vanishes_keeps_the_ledger_entry(openhop):
    async def t(service, fake, rep):
        await ok(service, "prepare", {"pubkey": T, "name": "Hilltop", "admin": True})
        fake.server.close()                                      # nothing can connect any more
        await fake.server.wait_closed()
        started = await ok(service, "review", {"pubkey": T, "window_s": 60, "role": "admin",
                                               "fw_level": 1})
        r = await wait_review(service)
        assert r["state"] == "failed" and r["error"]
        assert "Traceback" not in r["error"] and "127.0.0.1" not in r["error"]
        assert started["started"] is True
        assert fake.mesh_frames() == []
        [entry] = revoke_file(openhop).pending()
        assert entry["pubkey"] == T and entry["advisor_key"] == OWN
        assert runtime(openhop)["ledger"]["pending"][0]["pubkey"] == T
        assert runtime(openhop)["review"]["state"] == "failed"
    with_fake(t, openhop, admin=True)


def test_a_failure_while_working_out_the_findings_still_removes_admin_access(openhop, monkeypatch):
    async def boom(self, *a, **kw):
        raise RuntimeError("secret detail /private/path")
    monkeypatch.setattr(Service, "_analyse", boom)

    async def t(service, fake, rep):
        await review(service, admin=True)
        r = await wait_review(service)
        assert r["state"] == "failed" and r["error"] == "could not work out the findings"
        assert "secret" not in json.dumps(runtime(openhop))
        assert len(setperms(fake)) == 1
        assert revoke_file(openhop).pending() == []
        assert service.store.history(T) == []                    # nothing half-saved
    with_fake(t, openhop, admin=True)


def test_an_unreadable_ledger_during_a_guest_review_assumes_the_worst_and_revokes(openhop):
    async def t(service, fake, rep):
        await ok(service, "prepare", {"pubkey": T, "name": "Hilltop", "admin": False})
        path = openhop.data / "revoke.json"
        junk = b"{this is not json"
        # corrupted behind the service's back
        path.write_bytes(junk)
        await ok(service, "review", {"pubkey": T, "window_s": 60, "role": "guest", "fw_level": 1})
        await wait_review(service)
        # fail closed: never rewritten
        assert path.read_bytes() == junk
        # the end action could not rule admin out
        assert len(setperms(fake)) == 1
        assert any("revoke.json" in p for p in runtime(openhop)["problems"])
        # and nothing new can start while the file is unusable
        result = await cmd(service, "prepare", {"pubkey": T, "name": "x", "admin": False})
        assert result["ok"] is False
        assert path.read_bytes() == junk
    with_fake(t, openhop)


def test_a_review_whose_ledger_entry_vanished_is_tracked_again_before_it_logs_in(openhop):
    async def t(service, fake, rep):
        await ok(service, "prepare", {"pubkey": T, "name": "Hilltop", "admin": True})
        revoke_file(openhop).clear(T)                            # removed behind the service's back
        await ok(service, "review", {"pubkey": T, "window_s": 60, "role": "admin", "fw_level": 1})
        r = await wait_review(service)
        assert r["state"] == "done"
        assert revoke_file(openhop).pending() == []              # re-added, revoked and cleared
        assert len(setperms(fake)) == 1
    with_fake(t, openhop, admin=True)


def test_cancel_when_nothing_runs_and_a_second_cancel_are_harmless(openhop):
    async def t(service, fake, rep):
        assert await ok(service, "cancel") == {"cancelled": False}
        await review(service, window_s=300)
        assert await ok(service, "cancel") == {"cancelled": True}
        assert await ok(service, "cancel") == {"cancelled": False}
        r = await wait_review(service)
        assert r["state"] == "cancelled"
        assert await ok(service, "cancel") == {"cancelled": False}
    with_fake(t, openhop)


def test_forget_is_refused_for_the_repeater_under_review_but_not_for_others(openhop):
    other = fc.OTHER.hex()

    async def t(service, fake, rep):
        await review(service, window_s=300)
        for args in ({"pubkey": T}, {}):
            action = "forget" if args else "forget_all"
            result = await cmd(service, action, args)
            assert result["ok"] is False and "running" in result["error"]
        assert (await ok(service, "forget", {"pubkey": other})) == {"forgotten": 0}
        assert service.review["state"] in ("preparing", "running")
        await ok(service, "cancel")
        await wait_review(service)
    with_fake(t, openhop)


def test_dismiss_is_refused_during_a_review_of_that_repeater(openhop):
    Ledger(openhop.data / "revoke.json").add(fc.OTHER.hex(), "Other", OWN)

    async def t(service, fake, rep):
        await review(service, window_s=300)
        result = await cmd(service, "ledger_dismiss", {"pubkey": T})
        assert result["ok"] is False and "running" in result["error"]
        await ok(service, "cancel")
        await wait_review(service)
    with_fake(t, openhop)


def test_a_lookup_failure_at_prepare_refuses_and_adds_nothing(openhop):
    async def t(service, fake, rep):
        fake.script[fc.GET_CONTACT] = lambda p: [b"\x01\x05"]
        result = await cmd(service, "prepare", {"pubkey": T, "name": "Hilltop", "admin": True})
        assert result["ok"] is False and "companion" in result["error"]
        assert revoke_file(openhop).pending() == [] and service._prepared == {}
        assert fake.mesh_frames() == []
        assert service.limits_payload()["reviews_last_hour"] == 0
    with_fake(t, openhop)


# --------------------------------------------------------------------------------------
# A15: a command that blows up is contained
# --------------------------------------------------------------------------------------

def test_an_unexpected_exception_in_a_command_is_an_opaque_error_and_runs_once(
        openhop, monkeypatch, caplog):
    calls = []

    async def boom(self, pubkey, name, admin):
        calls.append(pubkey)
        raise RuntimeError("secret /path/to/thing 127.0.0.1")
    monkeypatch.setattr(Service, "_prepare", boom)

    async def t(service, fake, rep):
        with caplog.at_level(logging.INFO):
            result = await cmd(service, "prepare", {"pubkey": T, "name": "x", "admin": False})
        assert result == {"ok": False, "error": "internal error"}
        assert "secret" not in json.dumps(service.results)
        assert service.review["state"] == "idle"
        # replaying the same id (the config file keeps its _cmd) does not run it again
        cid = next(iter(service.results))
        service.handle_command({"id": cid, "action": "prepare",
                                "args": {"pubkey": T, "name": "x", "admin": False}})
        await asyncio.sleep(0.05)
        assert calls == [T]
    with_fake(t, openhop)


@pytest.mark.parametrize("content", [
    "not json", "[]", "null", '{"processed": 5, "results": {}}',
    '{"processed": [], "results": []}', '{"processed": [1, null, {}], "results": {"c": 5}}',
    '{"processed": [], "results": {"c-1": "x", "c-2": null}}', '{"processed": []}', "",
])
def test_a_damaged_mailbox_never_stops_the_service(openhop, content):
    (openhop.data / "mailbox.json").write_text(content)

    async def t(service, fake, rep):
        assert (await ok(service, "ping")) is not None
        assert isinstance(runtime(openhop)["mailbox"], dict)
        await ok(service, "history", {"pubkey": T})
    with_fake(t, openhop)


# --------------------------------------------------------------------------------------
# Config problems show up and never crash the service (runtime keeps being written)
# --------------------------------------------------------------------------------------

def test_config_changes_while_running_are_picked_up_and_a_bad_one_reports_a_problem(openhop):
    async def t(service, fake, rep):
        before = runtime(openhop)["companion"]
        assert before["state"] == "idle" and before["port"] == fake.port
        (openhop.data / "config.json").write_text("{broken")
        service.reload_config()
        assert any("config" in p.lower() for p in runtime(openhop)["problems"])
        write_config(openhop, companion={"name": "Advisor", "host": "10.0.0.5", "port": fake.port})
        service.reload_config()
        rt = runtime(openhop)
        assert rt["companion"]["state"] == "error"                 # A4: only loopback
        result = await cmd(service, "prepare", {"pubkey": T, "name": "x", "admin": False})
        assert result["ok"] is False and "127.0.0.1" in result["error"]
        assert fake.received == []
    with_fake(t, openhop)
