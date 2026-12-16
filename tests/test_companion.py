"""The companion client over a real socket, against the scriptable fake in fake_companion.

Covers the chokepoint (A7, A8), reply correlation (A11), the request budget (A12), loopback
and hijack handling (A4), log hygiene (A18) and the happy paths. pytest-asyncio isn't a
dependency, so each test drives its own loop with ``asyncio.run``.
"""

import asyncio
import logging
import struct
import time

import pytest

from advisor import companion as comp
from advisor import contracts
from advisor.companion import (
    AdvisorCompanion,
    BudgetExceeded,
    CompanionError,
    Hijacked,
    NotAllowed,
    NotLoopback,
)

import fake_companion as fc
from fake_companion import CLOSE, OTHER, OWN_KEY, TARGET, FakeCompanion

T = TARGET.hex()
OWN = OWN_KEY.hex()
REPLY_S = 0.3


def run(test, **kw):
    """Start a fake and an opened client, run ``test(fake, client)``, tear both down."""
    kw.setdefault("reply_timeout_s", REPLY_S)

    async def main():
        fake = await FakeCompanion().start()
        client = AdvisorCompanion("127.0.0.1", fake.port, **kw)
        try:
            await client.open()
            return await test(fake, client)
        finally:
            await client.close()
            await fake.stop()

    return asyncio.run(main())


def cli_replies(fake, reply=lambda text: "> " + text, **msg):
    """Script SEND_TXT_MSG: SENT, then the target's CLI reply arrives (MSG_WAITING)."""
    def answer(p):
        text = p[13:].decode("ascii")
        out = [fc.sent(fake.take_tag())]
        r = reply(text)
        if r is not None:
            fake.inbox.append(fc.msg_v3(r, **msg))
            out.append(fc.MSG_WAITING)
        return out
    fake.script[fc.SEND_TXT] = answer


async def settle():
    await asyncio.sleep(0.05)


# --------------------------------------------------------------------------------------
# A7: the frame allowlist
# --------------------------------------------------------------------------------------

def test_a7_every_disallowed_code_is_refused_and_nothing_is_sent():
    async def t(fake, c):
        before = len(fake.received)
        refused = 0
        for code in range(256):
            if code in contracts.ALLOWED_COMMANDS:
                continue
            with pytest.raises(NotAllowed):
                await c._send_frame(bytes([code]) + bytes(40))
            refused += 1
        await settle()
        assert refused == 256 - len(contracts.ALLOWED_COMMANDS)
        assert len(fake.received) == before
        assert c.mesh_requests == 0
    run(t)


def test_a7_refuses_password_login_bad_binary_type_and_non_cli_text():
    async def t(fake, c):
        before = len(fake.received)
        ts = struct.pack("<I", 0)
        for payload in (
            bytes([26]) + TARGET + b"hunter2",                      # login with a password
            bytes([26]) + TARGET + b"\x00",                         # even one NUL byte
            bytes([50]) + TARGET + bytes([5]),                      # binary type 5
            bytes([50]) + TARGET,                                   # binary without a type
            bytes([2, 0, 0]) + ts + TARGET[:6] + b"ver",            # txt_type 0 (plain)
            bytes([2, 2, 0]) + ts + TARGET[:6] + b"ver",            # txt_type 2
            bytes([2, 1, 0]) + ts + TARGET[:6] + b"reboot",         # CLI, not allowlisted
            bytes([2, 1, 0]) + ts + TARGET[:6] + "veré".encode(),
        ):
            with pytest.raises(NotAllowed):
                await c._send_frame(payload)
        await settle()
        assert len(fake.received) == before
        assert c.mesh_requests == 0
    run(t)


# --------------------------------------------------------------------------------------
# A8: the CLI allowlist
# --------------------------------------------------------------------------------------

REFUSED_CLI = (
    "set txdelay 1", "reboot", "erase", "clear stats", "get guest.password", "get prv.key",
    "get acl", "password x", f"setperm {OTHER.hex()} 3", f"setperm {OWN} 3",
    f"setperm {OTHER.hex()} 0", "ver|x", "ver\nreboot", "ver\r", "ver ", " ver", "VER",
    "get radio\x00", "get radiö",
)


def test_a8_cli_refuses_everything_off_the_list():
    async def t(fake, c):
        cli_replies(fake)
        for cmd in REFUSED_CLI:
            with pytest.raises(NotAllowed):
                await c.cli(T, cmd)
        await settle()
        assert fake.mesh_frames() == []
        assert c.mesh_requests == 0
    run(t)


def test_a8_cli_accepts_every_read_command_and_own_revoke():
    async def t(fake, c):
        cli_replies(fake)
        allowed = sorted(contracts.CLI_READ_COMMANDS) + [f"setperm {OWN} 0"]
        for cmd in allowed:
            assert await c.cli(T, cmd) == "> " + cmd
        sent = fake.mesh_frames()
        assert [p[13:].decode() for p in sent] == allowed
        assert all(p[1] == contracts.TXT_TYPE_CLI_DATA and p[7:13] == TARGET[:6] for p in sent)
        assert c.mesh_requests == len(allowed)
    run(t)


def test_a8_revoke_not_allowed_before_own_key_known():
    c = AdvisorCompanion("127.0.0.1", 1)
    assert not c._cli_allowed(f"setperm {OWN} 0")
    assert c._cli_allowed("ver")


# --------------------------------------------------------------------------------------
# A11: reply correlation
# --------------------------------------------------------------------------------------

def test_a11_late_reply_is_not_given_to_the_next_command():
    async def t(fake, c):
        cli_replies(fake, reply=lambda text: None)          # command 1: no reply in time
        assert await c.cli(T, "get tx") is None
        timed_out_at = time.monotonic()
        fake.deliver(fc.msg_v3("> 22"))                     # the late reply to command 1
        assert await c.cli(T, "get repeat") is None         # command 2 never answered
        # Command 2 went out only after the late-reply window had passed.
        sends = [at for p, at in zip(fake.received, fake.received_at) if p[0] == fc.SEND_TXT]
        assert sends[1] - timed_out_at >= REPLY_S * 0.9
        assert c.consecutive_timeouts == 2
    run(t)


def test_a11_after_a_late_reply_the_next_command_gets_its_own_answer():
    async def t(fake, c):
        cli_replies(fake, reply=lambda text: None)
        assert await c.cli(T, "get tx") is None
        await asyncio.sleep(REPLY_S / 3)
        fake.deliver(fc.msg_v3("> late"))
        cli_replies(fake)
        assert await c.cli(T, "get repeat") == "> get repeat"
        assert c.consecutive_timeouts == 0
    run(t)


def test_a11_reply_from_another_key_is_ignored():
    async def t(fake, c):
        cli_replies(fake, pk=OTHER)
        assert await c.cli(T, "ver") is None

        def both(p):
            fake.inbox.append(fc.msg_v3("> spoof", pk=OTHER))
            fake.inbox.append(fc.msg_v3("> real"))
            return [fc.sent(), fc.MSG_WAITING]
        fake.script[fc.SEND_TXT] = both
        assert await c.cli(T, "ver") == "> real"
    run(t)


def test_a11_non_cli_txt_type_is_ignored():
    async def t(fake, c):
        cli_replies(fake, txt_type=0)
        assert await c.cli(T, "ver") is None
    run(t)


def test_a11_messages_queued_before_the_send_are_discarded():
    async def t(fake, c):
        fake.inbox.append(fc.msg_v3("> stale"))             # waiting before we ask
        cli_replies(fake, reply=lambda text: None)
        assert await c.cli(T, "ver") is None
    run(t)


def test_a11_late_status_push_may_answer_an_identical_status_retry():
    """0.0.4: a status retry asks the same question, so the late reply to the timed-out
    request is an acceptable answer (it arrives within seconds); whichever comes first wins.
    Different questions still can't take each other's replies (CLI test below)."""
    async def t(fake, c):
        fake.script[fc.STATUS] = lambda p: [fc.sent()]
        assert await c.status(T) is None
        fake.push(fc.status_push(b"late"))
        fake.script[fc.STATUS] = lambda p: [fc.sent(), fc.status_push(b"fresh")]
        assert await c.status(T) in (b"late", b"fresh")
    run(t)


# --------------------------------------------------------------------------------------
# A12: the request budget
# --------------------------------------------------------------------------------------

def test_a12_budget_exceeded_is_not_sent_and_local_calls_are_free(monkeypatch):
    monkeypatch.setattr(contracts, "KEEPALIVE_S", 0.02)

    async def t(fake, c):
        fake.script[fc.STATUS] = lambda p: [fc.sent(), fc.status_push(b"s")]
        await c.ensure_contact(T, "Hilltop")
        await c.ensure_contact(T, "Hilltop")
        await asyncio.sleep(0.1)
        assert fc.GET_TIME in fake.codes()
        assert c.mesh_requests == 0
        for _ in range(3):
            assert await c.status(T) == b"s"
        with pytest.raises(BudgetExceeded):
            await c.status(T)
        with pytest.raises(BudgetExceeded):
            await c.cli(T, "ver")
        await settle()
        assert len(fake.mesh_frames()) == 3
        assert c.mesh_requests == 3
    run(t, request_budget=3)


# --------------------------------------------------------------------------------------
# A4: loopback only; another client taking the companion
# --------------------------------------------------------------------------------------

@pytest.mark.parametrize("host", ["0.0.0.0", "10.0.0.5", "example.com", "127.0.0.2"])
def test_a4_non_loopback_host_refused(host):
    with pytest.raises(NotLoopback):
        AdvisorCompanion(host, 5000)


@pytest.mark.parametrize("host", ["127.0.0.1", "::1", "localhost"])
def test_a4_loopback_hosts_accepted(host):
    AdvisorCompanion(host, 5000)


def test_a4_connection_closed_mid_status_raises_hijacked():
    async def t(fake, c):
        fake.script[fc.STATUS] = lambda p: [fc.sent(), CLOSE]
        started = time.monotonic()
        with pytest.raises(Hijacked):
            await c.status(T)
        assert time.monotonic() - started < REPLY_S         # failed fast, didn't time out
        with pytest.raises(Hijacked):
            await c.cli(T, "ver")
        with pytest.raises(Hijacked):
            await c.ensure_contact(T, "x")
    run(t)


def test_a4_connection_closed_mid_cli_wait_raises_hijacked():
    async def t(fake, c):
        cli_replies(fake, reply=lambda text: None)
        task = asyncio.ensure_future(c.cli(T, "ver"))
        await asyncio.sleep(0.05)
        fake.drop()
        with pytest.raises(Hijacked):
            await task
    run(t, reply_timeout_s=2.0)


# --------------------------------------------------------------------------------------
# Happy paths
# --------------------------------------------------------------------------------------

def test_open_parses_self_info_and_starts_v3_session():
    async def main():
        fake = await FakeCompanion().start()
        c = AdvisorCompanion("127.0.0.1", fake.port)
        try:
            info = await c.open()
            assert info == {
                "pubkey": OWN, "name": "advisor",
                "radio": {"freq_mhz": 910.525, "bw_khz": 62.5, "sf": 7, "cr": 5},
            }
            assert c.own_pubkey_hex == OWN
            assert fake.received[:2] == [bytes([1, 3, 0, 0, 0, 0, 0, 0]), bytes([22, 3])]
            with pytest.raises(CompanionError):
                await c.open()
        finally:
            await c.close()
            await c.close()                                  # idempotent
            await fake.stop()
        with pytest.raises(CompanionError):
            await c.status(T)
    asyncio.run(main())


def test_ensure_contact_adds_when_missing_and_reports_table_full():
    async def t(fake, c):
        await c.ensure_contact(T, "Hilltop")
        get, add = fake.received[-2:]
        assert get == bytes([30]) + TARGET
        assert len(add) == 1 + 32 + 3 + 64 + 32 + 16
        assert add[:33] == bytes([9]) + TARGET
        assert add[33:36] == bytes([2, 0, 0xFF])
        assert add[36:100] == bytes(64)
        assert add[100:132] == b"Hilltop".ljust(32, b"\x00")
        n = len(fake.received)
        await c.ensure_contact(T, "Hilltop")                 # now present: lookup only
        assert len(fake.received) == n + 1
        fake.script[fc.ADD_CONTACT] = lambda p: [fc.ERR_TABLE_FULL]
        with pytest.raises(CompanionError, match="contact table full"):
            await c.ensure_contact(OTHER.hex(), "Other")
        assert c.mesh_requests == 0
    run(t)


@pytest.mark.parametrize("value,want", [
    (0xFF, {"known": False, "hops": None, "hash_size": None}),
    (0x00, {"known": True, "hops": 0, "hash_size": 1}),
    (0x42, {"known": True, "hops": 2, "hash_size": 2}),
    (0xC1, {"known": False, "hops": None, "hash_size": None}),
])
def test_contact_route_parses_out_path_len(value, want):
    async def t(fake, c):
        fake.set_route(TARGET, value)
        assert await c.contact_route(T) == want
        assert c.mesh_requests == 0 and fake.mesh_frames() == []
    run(t)


def test_contact_route_unknown_by_default_and_none_when_not_found():
    async def t(fake, c):
        assert await c.contact_route(T) is None
        await c.ensure_contact(T, "Hilltop")
        assert await c.contact_route(T) == {"known": False, "hops": None, "hash_size": None}
        assert contracts.route_is_zero_hop(await c.contact_route(T)) is False
        with pytest.raises(ValueError):
            await c.contact_route("zz")
        assert c.mesh_requests == 0 and fake.mesh_frames() == []
    run(t)


def test_contact_route_learned_after_login():
    async def t(fake, c):
        fc.Repeater(fake, route_after_login=0)
        await c.ensure_contact(T, "Hilltop")
        assert (await c.contact_route(T))["known"] is False
        assert (await c.login_blank(T))["outcome"] == "not_admin"
        route = await c.contact_route(T)
        assert route == {"known": True, "hops": 0, "hash_size": 1}
        assert contracts.route_is_zero_hop(route)
    run(t)


def test_login_blank_success():
    async def t(fake, c):
        fake.script[fc.LOGIN] = lambda p: [fc.sent(timeout_ms=100), fc.login_fail(pk=OTHER),
                                           fc.login_ok(admin_code=0, acl=0x83, fw_level=2)]
        res = await c.login_blank(T)
        # ACL role 3 is admin even when the admin code says otherwise
        assert res == {"outcome": "admin", "is_admin": True, "acl_role": 3, "fw_level": 2,
                       "server_time": 1_797_000_000}
        assert fake.mesh_frames() == [bytes([26]) + TARGET]
        assert c.mesh_requests == 1
        fake.script[fc.LOGIN] = lambda p: [fc.sent(), fc.login_ok(admin_code=0, acl=1)]
        res = await c.login_blank(T)
        assert res["outcome"] == "not_admin" and res["is_admin"] is False
        assert res["acl_role"] == 1
        fake.script[fc.LOGIN] = lambda p: [fc.sent(), fc.login_ok(admin_code=1, acl=0)]
        assert (await c.login_blank(T))["outcome"] == "admin"
        assert c.last_unanswered_at is None and c.unanswered_at == {}
    run(t)


NO_REPLY = {"outcome": "no_reply", "is_admin": False, "acl_role": None, "fw_level": None,
            "server_time": None}


def test_login_fail_is_no_reply_and_counts_as_unanswered(monkeypatch):
    """The firmware never answers a refused login: a LOGIN_FAIL is a misread late reply."""
    monkeypatch.setattr(AdvisorCompanion, "LOGIN_GRACE_S", 0.2)

    async def t(fake, c):
        fake.script[fc.LOGIN] = lambda p: [fc.sent(timeout_ms=0), fc.login_fail()]
        before = time.monotonic()
        assert await c.login_blank(T) == NO_REPLY
        assert c.last_unanswered_at >= before and c.unanswered_at[T] == c.last_unanswered_at
        assert c.consecutive_timeouts == 1
    run(t)


def test_login_timeout_is_no_reply(monkeypatch):
    monkeypatch.setattr(AdvisorCompanion, "LOGIN_GRACE_S", 0.2)

    async def t(fake, c):
        fake.script[fc.LOGIN] = lambda p: [fc.sent(timeout_ms=0)]
        started = time.monotonic()
        assert await c.login_blank(T) == NO_REPLY
        assert 0.15 < time.monotonic() - started < 1.0
        assert c.consecutive_timeouts == 1 and c.unanswered_at[T] >= started
    run(t)


def test_unanswered_is_tracked_per_target_for_every_kind_of_request():
    async def t(fake, c):
        assert await c.status(OTHER.hex()) is None
        assert set(c.unanswered_at) == {OTHER.hex()}
        assert await c.binary(T, bytes([7])) is None
        assert await c.cli(T, "ver") is None
        assert set(c.unanswered_at) == {OTHER.hex(), T}
        assert c.last_unanswered_at == max(c.unanswered_at.values())
    run(t)


def test_a_cancelled_request_counts_as_unanswered():
    async def t(fake, c):
        task = asyncio.ensure_future(c.telemetry(T))
        await asyncio.sleep(0.05)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert T in c.unanswered_at
    run(t)


def test_login_refused_by_companion_raises():
    async def t(fake, c):
        fake.script[fc.LOGIN] = lambda p: [fc.ERR_NOT_FOUND]
        with pytest.raises(CompanionError):
            await c.login_blank(T)
    run(t)


def test_status_and_telemetry():
    async def t(fake, c):
        raw = bytes(range(56))
        fake.script[fc.STATUS] = lambda p: [fc.sent(), fc.status_push(b"x", pk=OTHER),
                                            fc.status_push(raw)]
        assert await c.status(T) == raw
        assert fake.mesh_frames()[-1] == bytes([27]) + TARGET
        lpp = bytes([1, 116, 1, 0x9A])
        fake.script[fc.TELEMETRY] = lambda p: [fc.sent(), fc.telemetry_push(lpp)]
        assert await c.telemetry(T) == lpp
        assert fake.mesh_frames()[-1] == bytes([39, 0, 0, 0]) + TARGET
        fake.script[fc.TELEMETRY] = lambda p: [fc.sent()]
        assert await c.telemetry(T) is None
        assert c.consecutive_timeouts == 1
        fake.script[fc.STATUS] = lambda p: [fc.sent(), fc.status_push(raw)]
        assert await c.status(T) == raw
        assert c.consecutive_timeouts == 0
        assert c.mesh_requests == 4
    run(t)


def test_binary_matches_by_tag():
    async def t(fake, c):
        fake.script[fc.BINARY] = lambda p: [fc.sent(tag=77), fc.binary_push(76, b"wrong"),
                                            fc.binary_push(77, b"right")]
        req = bytes([contracts.REQ_NEIGHBOURS, 0, 11, 0, 0, 2]) + bytes(4) + bytes([6])
        assert await c.binary(T, req) == b"right"
        assert fake.mesh_frames()[-1] == bytes([50]) + TARGET + req
        fake.script[fc.BINARY] = lambda p: [fc.sent(tag=78), fc.binary_push(77, b"stale")]
        assert await c.binary(T, bytes([contracts.REQ_OWNER_INFO])) is None
        with pytest.raises(NotAllowed):
            await c.binary(T, bytes([5]))
        with pytest.raises(NotAllowed):
            await c.binary(T, b"")
        await settle()
        assert len(fake.mesh_frames()) == 2
    run(t)


def test_keepalive_is_sent(monkeypatch):
    monkeypatch.setattr(contracts, "KEEPALIVE_S", 0.05)

    async def t(fake, c):
        await asyncio.sleep(0.2)
        assert fake.codes().count(fc.GET_TIME) >= 1
        assert c.mesh_requests == 0
    run(t)


def test_bad_pubkey_rejected():
    async def t(fake, c):
        for bad in ("AB" * 32, "ab" * 31, "zz" * 32, None):
            with pytest.raises(ValueError):
                await c.status(bad)
    run(t)


# --------------------------------------------------------------------------------------
# A18: logs carry codes and lengths, never CLI text or keys
# --------------------------------------------------------------------------------------

def test_a18_logs_never_hold_cli_text_or_keys(caplog):
    caplog.set_level(logging.DEBUG, logger="advisor.companion")

    async def t(fake, c):
        cli_replies(fake, reply=lambda text: "> 910.525,62.5,7,5")
        assert await c.cli(T, "get radio")
        fake.script[fc.LOGIN] = lambda p: [fc.sent(), fc.login_ok()]
        assert await c.login_blank(T)
        await c.cli(T, f"setperm {OWN} 0")
        with pytest.raises(NotAllowed):
            await c.cli(T, "password hunter2")
    run(t)
    assert caplog.records, "expected debug records"
    secrets = ("get radio", "910.525", "setperm", "hunter2", T, TARGET[:6].hex(), OWN,
               OWN_KEY[:6].hex())
    for rec in caplog.records:
        msg = rec.getMessage()
        assert not any(s in msg for s in secrets), msg
    assert comp.logger.name == "advisor.companion"


# --------------------------------------------------------------------------------------
# cli_reply (timestamp) and last_login_server_time
# --------------------------------------------------------------------------------------
def test_cli_reply_returns_text_and_the_reply_timestamp():
    async def t(fake, c):
        cli_replies(fake, ts=1_797_000_123)
        assert await c.cli_reply(T, "get tx") == ("> get tx", 1_797_000_123)
        assert await c.cli(T, "get tx") == "> get tx"        # the wrapper: text only
        with pytest.raises(NotAllowed):
            await c.cli_reply(T, "reboot")
    run(t)


def test_cli_reply_late_reply_is_still_dropped():
    async def t(fake, c):
        cli_replies(fake, reply=lambda text: None)
        assert await c.cli_reply(T, "get tx") is None
        fake.deliver(fc.msg_v3("> 22", ts=5))
        assert await c.cli_reply(T, "get repeat") is None
        assert c.consecutive_timeouts == 2
    run(t)


def test_last_login_server_time_set_on_success_only(monkeypatch):
    monkeypatch.setattr(AdvisorCompanion, "LOGIN_GRACE_S", 0.2)

    async def t(fake, c):
        assert c.last_login_server_time == {}
        fake.script[fc.LOGIN] = lambda p: [fc.sent(timeout_ms=0)]
        await c.login_blank(T)
        fake.script[fc.LOGIN] = lambda p: [fc.sent(timeout_ms=0), fc.login_fail()]
        await c.login_blank(T)
        assert c.last_login_server_time == {}
        fake.script[fc.LOGIN] = lambda p: [fc.sent(), fc.login_ok(server_time=1_800_000_001,
                                                                  admin_code=0, acl=0)]
        await c.login_blank(T)
        assert c.last_login_server_time == {T: 1_800_000_001}
    run(t)
    assert AdvisorCompanion("127.0.0.1", 1).last_login_server_time == {}


def test_identical_cli_retry_skips_the_late_reply_window():
    """0.0.4: a retry of the same command may take the late reply to the first attempt (it
    answers the same question), so it isn't held back for the A11 window."""
    async def t(fake, c):
        cli_replies(fake, reply=lambda text: None)
        assert await c.cli(T, "get tx") is None
        timed_out_at = time.monotonic()
        cli_replies(fake)
        assert await c.cli(T, "get tx", retry=True) == "> get tx"
        sends = [at for p, at in zip(fake.received, fake.received_at) if p[0] == fc.SEND_TXT]
        assert sends[1] - timed_out_at < REPLY_S * 0.5
    run(t)


def test_a_different_cli_command_after_a_timeout_still_waits():
    async def t(fake, c):
        cli_replies(fake, reply=lambda text: None)
        assert await c.cli(T, "get tx") is None
        assert await c.cli(T, "get tx", retry=True) is None  # identical retry: no wait, lost
        timed_out_at = time.monotonic()
        cli_replies(fake)
        assert await c.cli(T, "get repeat") == "> get repeat"
        sends = [at for p, at in zip(fake.received, fake.received_at) if p[0] == fc.SEND_TXT]
        assert sends[2] - timed_out_at >= REPLY_S * 0.9     # a different question waits
    run(t)


def test_identical_status_retry_skips_the_window_but_login_still_waits():
    async def t(fake, c):
        fake.script[fc.STATUS] = lambda p: [fc.sent()]      # status: no reply
        assert await c.status(T) is None
        t0 = time.monotonic()
        assert await c.status(T, retry=True) is None
        assert time.monotonic() - t0 < REPLY_S * 1.5        # one wait (its own), no window
    run(t)


def test_an_unflagged_identical_cli_still_waits_the_window():
    """Only a request the caller flags as a retry may skip."""
    async def t(fake, c):
        cli_replies(fake, reply=lambda text: None)
        assert await c.cli(T, "get tx") is None
        timed_out_at = time.monotonic()
        cli_replies(fake)
        assert await c.cli(T, "get tx") == "> get tx"
        sends = [at for p, at in zip(fake.received, fake.received_at) if p[0] == fc.SEND_TXT]
        assert sends[1] - timed_out_at >= REPLY_S * 0.9
    run(t)


def test_a_non_retry_status_after_a_status_timeout_waits_the_window():
    async def t(fake, c):
        fake.script[fc.STATUS] = lambda p: [fc.sent()]
        assert await c.status(T) is None
        timed_out_at = time.monotonic()
        assert await c.status(T) is None                    # a new sample, not a retry
        sends = [at for p, at in zip(fake.received, fake.received_at) if p[0] == fc.STATUS]
        assert sends[1] - timed_out_at >= REPLY_S * 0.9
        # A status retry doesn't let telemetry skip its own (separate) window either.
        fake.script[fc.TELEMETRY] = lambda p: [fc.sent()]
        assert await c.telemetry(T) is None
        timed_out_at = time.monotonic()
        assert await c.telemetry(T, retry=True) is None     # identical retry: skips
        assert await c.status(T, retry=True) is None        # status window ran out: no skip
        tele = [at for p, at in zip(fake.received, fake.received_at) if p[0] == fc.TELEMETRY]
        assert tele[1] - timed_out_at < REPLY_S * 0.5
    run(t)


def test_a_retry_answered_by_the_late_reply_cannot_answer_the_next_command():
    """Review blocker (0.0.4): A times out, its late reply answers the retry, and the
    repeater's reply to the retry itself arrives after a different command B is sent. B must
    not take A's text: the answered retry re-arms the window, so B waits it out and drains."""
    async def t(fake, c):
        latencies = iter([0.45, 0.15, 0.15, 0.15])

        def answer(p):
            text = p[13:].decode("ascii")
            reply = {"get tx": "> 22", "get flood.max": "> 64"}[text]

            def arrive(r=reply):
                fake.inbox.append(fc.msg_v3(r))
                return [fc.MSG_WAITING]
            return [fc.sent(fake.take_tag()), fc.Call(next(latencies), arrive)]
        fake.script[fc.SEND_TXT] = answer
        assert await c.cli(T, "get tx") is None
        await asyncio.sleep(0.05)
        assert await c.cli(T, "get tx", retry=True) == "> 22"     # A's late reply
        answered_at = time.monotonic()
        assert c.unanswered_at[T] >= answered_at - 0.05         # its own reply may come
        assert await c.cli(T, "get flood.max") == "> 64"        # never "> 22"
        sends = [at for p, at in zip(fake.received, fake.received_at) if p[0] == fc.SEND_TXT]
        assert sends[2] - answered_at >= REPLY_S * 0.9          # waited the re-armed window
    run(t)


def test_an_answered_skipped_status_retry_counts_as_unanswered():
    """The service's quiet window before a confirming login must cover the retry's own reply,
    still in flight when the earlier attempt's late reply answered it."""
    async def t(fake, c):
        replies = iter([0.45, None, None])

        def answer(p):
            delay = next(replies)
            if delay is None:
                return [fc.sent()]
            return [fc.sent(), fc.Later(delay, fc.status_push(fc.status_raw()))]
        fake.script[fc.STATUS] = answer
        assert await c.status(T) is None
        first = c.unanswered_at[T]
        assert await c.status(T, retry=True) is not None
        answered_at = time.monotonic()
        assert first < c.unanswered_at[T] <= answered_at
        assert c.last_unanswered_at == c.unanswered_at[T]
        assert c.unanswered_at[T] >= answered_at - 0.05
        # A further (non-retry) status waits the re-armed window.
        t0 = time.monotonic()
        assert await c.status(T) is None
        sends = [at for p, at in zip(fake.received, fake.received_at) if p[0] == fc.STATUS]
        assert sends[2] - t0 >= REPLY_S * 0.5
    run(t)


def test_a_cancelled_skipped_retry_leaves_the_window_armed():
    async def t(fake, c):
        cli_replies(fake, reply=lambda text: None)
        assert await c.cli(T, "get tx") is None
        task = asyncio.ensure_future(c.cli(T, "get tx", retry=True))
        await asyncio.sleep(0.1)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        cancelled_at = time.monotonic()
        assert await c.cli(T, "get tx", retry=True) is None  # nothing skippable left: waits
        sends = [at for p, at in zip(fake.received, fake.received_at) if p[0] == fc.SEND_TXT]
        assert sends[2] - cancelled_at >= REPLY_S * 0.5
    run(t)
