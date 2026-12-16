"""Audit additions (1.0.0 readiness): the revocation ledger's fail-closed edges, and the A12
limit arithmetic at its exact boundaries (hour, 10 minutes, prepare validity, zero-hop
exemption, state.json restore). New tests only; the older files cover the main paths."""

import json
import os

import pytest

from advisor import constants as C
from advisor import contracts
from advisor import ledger as ledger_mod
from advisor.ledger import KeyConflict, Ledger, LedgerError, LedgerFull

import fake_companion as fc
from test_service import Clock, NOW, T, cmd, fast, make, ok, wait_review, with_fake  # noqa: F401

PK = "ab" * 32
PK2 = "cd" * 32
KEY = "10" * 32
HOUR = 3600.0
GAP = contracts.MIN_SECONDS_BETWEEN_SAME_TARGET


# --------------------------------------------------------------------------------------
# ledger: the file is the only record of where Advisor may still be admin, so it fails closed
# --------------------------------------------------------------------------------------

def _entry(**kw):
    e = {"pubkey": PK, "name": "n", "since": 1.0, "advisor_key": KEY}
    e.update(kw)
    return e


@pytest.mark.parametrize("doc", [
    {"schema": 2, "pending": []},
    {"schema": 1},
    {"schema": 1, "pending": {}},
    [],
    {"schema": 1, "pending": ["x"]},
    {"schema": 1, "pending": [_entry(since=True)]},
    {"schema": 1, "pending": [_entry(since="1")]},
    {"schema": 1, "pending": [_entry(since=None)]},
    {"schema": 1, "pending": [_entry(pubkey="AB" * 32)]},          # upper case
    {"schema": 1, "pending": [_entry(advisor_key="zz")]},
    {"schema": 1, "pending": [_entry(), _entry(name="again")]},     # duplicate pubkey
    {"schema": 1, "pending": [_entry(status="cleared")]},
    {"schema": 1, "pending": [_entry(tries=-1)]},
    {"schema": 1, "pending": [_entry(tries=True)]},
    {"schema": 1, "pending": [_entry(last_error=5)]},
])
def test_invalid_ledger_is_refused_by_every_call_and_left_byte_for_byte(tmp_path, doc):
    path = tmp_path / "l.json"
    raw = json.dumps(doc).encode()
    path.write_bytes(raw)
    led = Ledger(str(path))
    for call in (led.pending, lambda: led.add(PK2, "x", KEY), lambda: led.clear(PK),
                 lambda: led.update(PK, tries=1)):
        with pytest.raises(LedgerError):
            call()
    assert path.read_bytes() == raw
    assert [f.name for f in tmp_path.iterdir()] == ["l.json"]


def test_oversized_ledger_file_is_refused_and_untouched(tmp_path):
    path = tmp_path / "l.json"
    pad = " " * (ledger_mod._MAX_BYTES + 1)
    path.write_text('{"schema":1,"pending":[]}' + pad)
    before = path.read_bytes()
    with pytest.raises(LedgerError):
        Ledger(str(path)).pending()
    assert path.read_bytes() == before


@pytest.mark.parametrize("junk", [b"\xff\xfe\x00", b"", b"null", b'{"schema":1,"pending":[}'])
def test_garbage_ledger_bytes_fail_closed(tmp_path, junk):
    path = tmp_path / "l.json"
    path.write_bytes(junk)
    with pytest.raises(LedgerError):
        Ledger(str(path)).add(PK, "n", KEY)
    assert path.read_bytes() == junk


def test_ledger_path_that_is_a_directory_is_refused(tmp_path):
    path = tmp_path / "l.json"
    path.mkdir()
    with pytest.raises((LedgerError, OSError)):
        Ledger(str(path)).pending()
    assert path.is_dir()


def test_failed_save_keeps_the_old_file_and_leaves_no_temp_file(tmp_path, monkeypatch):
    path = tmp_path / "l.json"
    led = Ledger(str(path))
    led.add(PK, "n", KEY)
    before = path.read_bytes()

    def boom(src, dst):
        raise OSError("disk full")
    monkeypatch.setattr(os, "replace", boom)
    with pytest.raises(OSError):
        led.add(PK2, "n", KEY)
    monkeypatch.undo()
    assert path.read_bytes() == before
    assert [f.name for f in tmp_path.iterdir()] == ["l.json"]
    assert [e["pubkey"] for e in led.pending()] == [PK]


def test_compare_and_clear_boundary_is_inclusive(tmp_path):
    led = Ledger(str(tmp_path / "l.json"))
    led.add(PK, "n", KEY)
    since = led.pending()[0]["since"]
    assert led.clear(PK, if_since_le=since - 1e-3) is False       # re-armed after the check began
    assert led.clear(PK, if_since_le=since) is True               # equal clears
    assert led.pending() == []
    assert led.clear(PK, if_since_le=since) is False              # nothing left: no error


def test_rearm_after_a_clock_step_back_still_moves_since_forward(tmp_path, monkeypatch):
    led = Ledger(str(tmp_path / "l.json"))
    monkeypatch.setattr(ledger_mod.time, "time", lambda: 5000.0)
    led.add(PK, "n", KEY)
    monkeypatch.setattr(ledger_mod.time, "time", lambda: 100.0)          # clock jumped back
    led.add(PK, "n", KEY)
    since = led.pending()[0]["since"]
    assert since > 5000.0
    # the old check can't clear it
    assert led.clear(PK, if_since_le=5000.0) is False


def test_a_full_ledger_still_rearms_an_existing_entry_but_refuses_a_new_one(tmp_path):
    led = Ledger(str(tmp_path / "l.json"))
    keys = ["%064x" % (i + 1) for i in range(C.LEDGER_MAX)]
    for k in keys:
        led.add(k, "n", KEY)
    led.update(keys[0], status="still_admin", tries=2)
    led.add(keys[0], "n", KEY)                                           # re-arm at the cap
    assert len(led.pending()) == C.LEDGER_MAX
    assert led.pending()[0]["status"] == "pending"
    with pytest.raises(LedgerFull):
        led.add(PK, "n", KEY)
    with pytest.raises(KeyConflict):
        led.add(keys[1], "n", "20" * 32)
    assert len(led.pending()) == C.LEDGER_MAX


def test_update_normalises_fields(tmp_path):
    led = Ledger(str(tmp_path / "l.json"))
    led.add(PK, "n", KEY)
    assert led.update(PK, last_error="x" * 500, tries=2, next_try=7, last_try=None) is True
    [e] = led.pending()
    assert len(e["last_error"]) == ledger_mod.ERROR_MAX
    assert e["next_try"] == 7.0 and isinstance(e["next_try"], float) and e["last_try"] is None
    for bad in ({"tries": True}, {"tries": -1}, {"tries": 1.0}, {"next_try": "5"},
                {"next_try": True}, {"status": "gone"}, {"last_error": 3},
                {"since": 1.0}, {"advisor_key": KEY}):
        with pytest.raises(ValueError):
            led.update(PK, **bad)
    assert led.update(PK2, tries=1) is False                              # not tracked: no error
    assert led.pending()[0]["tries"] == 2


# --------------------------------------------------------------------------------------
# A12 limit arithmetic at the boundaries (no companion needed: the methods are pure)
# --------------------------------------------------------------------------------------

def _svc(openhop, clock, starts=(), last=None):
    (openhop.data / C.STATE_FILE).write_text(json.dumps({
        "schema": 1, "advisor_key": None, "review_starts": list(starts),
        "last_start": last or {}}))
    service = make(openhop, clock=clock)
    service.reload_config()
    return service


def test_hourly_cap_boundary_is_exact(openhop):
    clock = Clock()
    service = _svc(openhop, clock, [NOW - HOUR + 1 + i for i in range(6)])    # all inside the hour
    with pytest.raises(Exception, match="6 reviews"):
        service._check_limits(T)
    clock.now += 1                      # the oldest is now exactly an hour old: it no longer counts
    service._check_limits(T)
    assert service.limits_payload()["reviews_last_hour"] == 5


def test_five_reviews_in_the_hour_still_allow_the_sixth_and_not_the_seventh(openhop):
    clock = Clock()
    service = _svc(openhop, clock, [NOW - 100 * i for i in range(5)])
    service._check_limits(T)
    service._count_review(T, NOW)
    with pytest.raises(Exception, match="6 reviews"):
        service._check_limits(PK)


def test_same_target_wait_boundary_and_message(openhop):
    clock = Clock()
    service = _svc(openhop, clock, [NOW - GAP + 1], {T: NOW - GAP + 1})
    with pytest.raises(Exception, match="try again in 1 min"):
        service._check_limits(T)
    service._check_limits(PK)                                       # another repeater is fine
    clock.now += 1                                                   # exactly 10 minutes: allowed
    service._check_limits(T)
    assert service.limits_payload()["next_allowed"] == {}


def test_a_start_in_the_future_after_a_clock_step_back_counts_for_an_hour_not_forever(openhop):
    clock = Clock()
    service = _svc(openhop, clock, [NOW + 10 * 60] * 6)             # clock went back 10 minutes
    with pytest.raises(Exception, match="6 reviews"):
        service._check_limits(T)
    clock.now += 10 * 60 + HOUR - 1
    with pytest.raises(Exception, match="6 reviews"):
        service._check_limits(T)
    clock.now += 1                                                   # a full hour from "then"
    service._check_limits(T)


def test_state_file_restore_ignores_junk_and_keeps_only_valid_numbers(openhop):
    clock = Clock()
    (openhop.data / C.STATE_FILE).write_text(json.dumps({
        "schema": 1, "advisor_key": "nothex",
        "review_starts": ["x", None, True, [1], {}, NOW - 5, NOW - 10_000],
        "last_start": {"short": NOW, T: NOW - 5, PK: "x", PK2: None},
        "retry_mesh": "nope"}))
    service = make(openhop, clock=clock)
    service.reload_config()
    lim = service.limits_payload()
    assert lim["reviews_last_hour"] == 1                           # True (== 1.0) is long expired
    assert lim["next_allowed"] == {T: NOW - 5 + GAP}
    assert service.advisor_key is None
    assert service._retry_budget_left() == C.RETRY_MESH_PER_HOUR


@pytest.mark.parametrize("text", ["{not json", "[]", '"x"', ""])
def test_unreadable_state_file_starts_fresh_without_crashing(openhop, text):
    (openhop.data / C.STATE_FILE).write_text(text)
    service = make(openhop, clock=Clock())
    service.reload_config()
    assert service.limits_payload()["reviews_last_hour"] == 0


def test_state_restore_caps_the_remembered_starts_at_100_most_recent(openhop):
    starts = [NOW - 3000 + i * 0.01 for i in range(500)]
    service = _svc(openhop, Clock(), starts)
    assert len(service._review_starts) == 100
    assert service._review_starts == starts[-100:]


def test_nan_and_infinite_starts_in_state_are_not_counted(openhop):
    (openhop.data / C.STATE_FILE).write_text(
        '{"schema":1,"advisor_key":null,"review_starts":[NaN,Infinity,-Infinity],'
        '"last_start":{"%s":NaN}}' % T)
    service = make(openhop, clock=Clock())
    service.reload_config()
    lim = service.limits_payload()
    assert lim["reviews_last_hour"] == 0 and lim["next_allowed"] == {}


# --------------------------------------------------------------------------------------
# prepare validity and the zero-hop exemption
# --------------------------------------------------------------------------------------

ZERO_HOP = 0x00
ONE_HOP = 0x01


@pytest.mark.parametrize("age, accepted", [(0, True), (contracts.PREPARE_VALID_S, True),
                                           (contracts.PREPARE_VALID_S + 1, False), (-1, False)])
def test_review_needs_a_prepare_within_the_validity_window(openhop, age, accepted):
    clock = Clock()

    async def t(service, fake, rep):
        await ok(service, "prepare", {"pubkey": T, "name": "Hilltop", "admin": False})
        clock.now += age
        result = await cmd(service, "review", {"pubkey": T, "window_s": 60, "role": "guest",
                                               "fw_level": 1})
        if accepted:
            assert result["ok"], result
            await wait_review(service)
        else:
            assert result["ok"] is False and "last 10 minutes" in result["error"]
            assert service.review["state"] == "idle"
            assert service.limits_payload()["reviews_last_hour"] == 0
    with_fake(t, openhop, clock=clock)


def test_zero_hop_exemption_is_per_repeater_not_a_general_pass(openhop):
    other = fc.OTHER.hex()
    (openhop.data / C.STATE_FILE).write_text(json.dumps({
        "schema": 1, "advisor_key": None,
        "review_starts": [NOW - 3000 + i * 60 for i in range(6)], "last_start": {}}))

    async def t(service, fake, rep):
        fake.set_route(fc.TARGET, ZERO_HOP)
        await ok(service, "prepare", {"pubkey": T, "name": "Hilltop", "admin": False})
        result = await cmd(service, "prepare", {"pubkey": other, "name": "Other", "admin": False})
        assert result["ok"] is False and "6 reviews" in result["error"]
        assert other not in service._prepared
    with_fake(t, openhop)


def test_a_route_that_got_longer_is_limit_checked_in_the_session_and_refused_uncounted(openhop):
    (openhop.data / C.STATE_FILE).write_text(json.dumps({
        "schema": 1, "advisor_key": None,
        "review_starts": [NOW - 3000 + i * 60 for i in range(6)], "last_start": {}}))

    async def t(service, fake, rep):
        fake.set_route(fc.TARGET, ZERO_HOP)
        await ok(service, "prepare", {"pubkey": T, "name": "Hilltop", "admin": False})
        assert service._prepared[T][2] is True
        fake.set_route(fc.TARGET, ONE_HOP)                           # relays appeared
        result = await cmd(service, "prepare", {"pubkey": T, "name": "Hilltop", "admin": False})
        assert result["ok"] is False and "6 reviews" in result["error"]
        assert service.limits_payload()["zero_hop"] == {}
        # Design revision 4 (A12): the session re-reads the route before the login; a target
        # that stopped being zero-hop is limit-checked then. The cap refuses it: the review
        # ends as failed, sends nothing on the mesh and is not counted.
        result = await cmd(service, "review", {"pubkey": T, "window_s": 60, "role": "guest",
                                               "fw_level": 1})
        assert result["ok"], result
        r = await wait_review(service)
        assert r["state"] == "failed" and "no longer a direct neighbour" in (r["error"] or "")
        assert fake.mesh_frames() == []                              # no LOGIN, nothing at all
        assert service.limits_payload()["reviews_last_hour"] == 6    # unchanged
    with_fake(t, openhop)
