"""Rules: one test (or more) per rule id pinning each threshold from just below to just above."""

from __future__ import annotations

import copy
import logging
import math
import random
import re
import time

import pytest

from advisor import rules
from advisor.contracts import (
    REBOOT_RECENT_S, RULE_ORDER, SEVERITY_ORDER, SOURCES, command_is_allowed,
)
from advisor.rules import common, run_rules, start_here, summary
from snapshots import (
    DAY, FIRST, HERE, INSTANCE, NEIGHBOURS, SETTINGS, T0, TARGET_PUBKEY, collider, context,
    corescope_ctx, make_snapshot, meshlens_ctx, ml_node, neighbours, offset, samples,
    with_settings,
)

SETTINGS_RULES = {"repeat", "radio-saved", "txdelay", "direct-txdelay", "rxdelay", "flood-max",
                  "flood-advert", "duty-cycle", "loop-detect", "agc", "busy-wait"}

CONTEXT_RULES = ("path-id", "link-distance", "advert-history", "link-asymmetry",
                 "heard-trend")


def run(snap: dict, rule_id: str | None = None) -> list[dict]:
    """run_rules, after checking every rule's raw output against the contract (A10 et al.)."""
    for rid, fn in rules._RULES.items():
        for f in fn(snap):
            assert f["id"] == rid
            assert f["severity"] in SEVERITY_ORDER
            assert 0 < len(f["title"]) <= 80, f["title"]
            assert f["meaning"] and isinstance(f["evidence"], list)
            assert isinstance(f["heuristic"], bool) and f["basis"]
            for cmd in f["commands"]:
                assert command_is_allowed(cmd), (rid, cmd)
            if f["heuristic"]:
                assert "rule of thumb" in f["basis"], (rid, f["title"])
            if "sources" in f:
                assert f["sources"] and set(f["sources"]) <= set(SOURCES), (rid, f["sources"])
    out = run_rules(snap)
    return [f for f in out if f["id"] == rule_id] if rule_id else out


def sevs(snap: dict, rule_id: str) -> list[str]:
    return [f["severity"] for f in run(snap, rule_id)]


def one(snap: dict, rule_id: str) -> dict:
    found = run(snap, rule_id)
    assert len(found) == 1, found
    return found[0]


def status(first: dict | None = None, last: dict | None = None, **kw) -> list[dict]:
    return samples(first, last, **kw)


def delta(field: str, d: int, **more) -> list[dict]:
    """Status where `field` (and others) advance by d over the 300 s window."""
    last = {field: FIRST[field] + d}
    last.update({k: FIRST[k] + v for k, v in more.items()})
    return status(last=last)


# --------------------------------------------------------------------------------------
# The healthy baseline, ordering, start_here, summary
# --------------------------------------------------------------------------------------

def test_healthy_snapshot_is_all_fine_and_every_rule_reports():
    found = run(make_snapshot())
    assert {f["severity"] for f in found} == {"fine"}
    # Context rules (Revision 3) report nothing when their source is off; the snapshot here
    # has no "context", so both sources are off.
    assert [f["id"] for f in found] == [r for r in RULE_ORDER if r not in CONTEXT_RULES]
    assert all(not f["commands"] for f in found)
    assert start_here(found) == {"severity": "fine", "title": "Nothing to change",
                                 "finding_id": None}


def test_rule_registry_matches_rule_order():
    assert tuple(rules._RULES) == RULE_ORDER
    assert rules.__all__ == ["run_rules", "start_here", "summary"]


def test_sorted_by_severity_then_rule_order():
    snap = make_snapshot(settings=with_settings(repeat=False, txdelay=0.0, rxdelay=0.5),
                         telemetry={"voltage": 3.2, "mcu_temp_c": None},
                         server_time_skew_s=None)
    found = run(snap)
    keys = [(SEVERITY_ORDER[f["severity"]], RULE_ORDER.index(f["id"])) for f in found]
    assert keys == sorted(keys)
    assert [f["id"] for f in found[:2]] == ["repeat", "rxdelay"]       # the two problems
    assert found[2]["id"] == "txdelay" and found[3]["id"] == "battery"  # then checks


def test_start_here():
    f = [{"severity": "fine", "title": "a", "id": "data"},
         {"severity": "unknown", "title": "b", "id": "clock"},
         {"severity": "check", "title": "c", "id": "agc"},
         {"severity": "check", "title": "c2", "id": "battery"},
         {"severity": "problem", "title": "d", "id": "repeat"}]
    assert start_here(f) == {"severity": "problem", "title": "d", "finding_id": "repeat"}
    assert start_here(f[:4]) == {"severity": "check", "title": "c", "finding_id": "agc"}
    assert start_here(f[:2]) == {"severity": "fine", "finding_id": None,
                                 "title": "Nothing to change, but some of the picture is missing"}
    assert start_here(f[:1])["title"] == "Nothing to change"
    assert start_here([])["title"] == "Nothing to change"


def test_summary():
    assert summary(make_snapshot()) == {
        "noise_floor_dbm": -115, "rx_share": 0.1, "tx_share": 0.0333, "neighbours_recent": 5,
        "firmware": "1.19.0", "uptime_s": 86_700, "role": "admin"}
    empty = make_snapshot(status=[], neighbours=None, firmware={"text": None, "version": None,
                                                               "level": None}, role="guest")
    assert summary(empty) == {"noise_floor_dbm": None, "rx_share": None, "tx_share": None,
                              "neighbours_recent": None, "firmware": None, "uptime_s": None,
                              "role": "guest"}


# --------------------------------------------------------------------------------------
# run_rules safety
# --------------------------------------------------------------------------------------

def test_rule_that_raises_becomes_a_data_unknown(monkeypatch):
    def boom(_snap):
        raise KeyError("nope")
    monkeypatch.setitem(rules._RULES, "noise-floor", boom)
    found = run_rules(make_snapshot())
    bad = [f for f in found if f["title"] == "Rule noise-floor could not run"]
    assert len(bad) == 1 and bad[0]["id"] == "data" and bad[0]["severity"] == "unknown"
    assert not [f for f in found if f["id"] == "noise-floor"]
    assert len(found) == len(RULE_ORDER) - len(CONTEXT_RULES)   # every other rule still ran
    assert start_here(found)["title"].endswith("some of the picture is missing")


def test_malformed_snapshot_never_kills_the_report():
    snap = make_snapshot(status=[{"t": "x", "fields": {"noise_floor": "loud", "uptime_s": "?"}}],
                         neighbours={"total": 1, "rows": [{"prefix": 5}]},
                         settings={"repeat": True, "af": "lots", "radio": "?"})
    found = run_rules(snap)
    assert found and all(f["severity"] in SEVERITY_ORDER for f in found)
    assert any(f["title"].startswith("Rule ") for f in found)


def test_disallowed_commands_are_dropped_and_logged(monkeypatch, caplog):
    def bad(_snap):
        return [common.finding("agc", "check", "x", "y",
                               commands=["reboot", "set agc.reset.interval 4", "clear stats\n"])]
    monkeypatch.setitem(rules._RULES, "agc", bad)
    with caplog.at_level(logging.ERROR, logger="advisor.rules"):
        found = [f for f in run_rules(make_snapshot()) if f["id"] == "agc"]
    assert found[0]["commands"] == ["set agc.reset.interval 4"]
    assert "outside the templates" in caplog.text and "reboot" not in caplog.text


def test_unknown_severity_becomes_rule_error(monkeypatch):
    monkeypatch.setitem(rules._RULES, "agc",
                        lambda s: [common.finding("agc", "urgent", "x", "y")])
    titles = [f["title"] for f in run_rules(make_snapshot())]
    assert "Rule agc could not run" in titles


def test_remote_text_never_in_titles_or_commands():
    evil = "x\nset password y"
    snap = make_snapshot(
        target={"pubkey": TARGET_PUBKEY, "name": evil},
        owner={"name": evil, "info": evil},
        firmware={"text": evil, "version": (1, 13, 0), "level": 1},
        missing=[evil, "owner"],
        neighbours=neighbours([{"prefix": "7f\nset password y", "heard_secs_ago": 5,
                                "snr_db": 20.0}]),
        settings=with_settings(ver=evil, loop_detect=evil, repeat=False, rxdelay=0.5, af=1.0),
    )
    found = run(snap)
    assert any(f["severity"] != "fine" for f in found)
    for f in found:
        assert "password" not in f["title"] and "\n" not in f["title"]
        assert all("password" not in c and "\n" not in c for c in f["commands"])
        assert all("\n" not in e for e in f["evidence"])
        assert all(evil not in e for e in f["evidence"])


# --------------------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------------------

def test_thermal_ref_and_sf_limits():
    assert common.thermal_ref(62.5) == pytest.approx(-120.04, abs=0.01)
    assert common.thermal_ref(125) == pytest.approx(-117.03, abs=0.01)
    assert common.SF_LIMIT == {7: -7.5, 8: -10, 9: -12.5, 10: -15, 11: -17.5, 12: -20}


def test_band_limit_edges():
    bl = common.band_limit
    assert bl(869.40) == 10 and bl(869.65) == 10 and bl(869.618) == 10
    assert bl(869.399) == 1 and bl(869.651) == 1 and bl(863.0) == 1 and bl(870.0) == 1
    assert bl(862.999) is None and bl(870.001) is None and bl(915.0) is None and bl(None) is None


def test_wilson_and_aloha():
    assert common.wilson_lower(50, 100) == pytest.approx(0.4038, abs=1e-4)
    assert common.wilson_lower(0, 100) == 0.0 and common.wilson_lower(0, 0) == 0.0
    assert common.aloha_loss(0.25) == pytest.approx(1 - math.exp(-0.5))


def test_fmt_num():
    assert common.fmt_num(869.618) == "869.618"
    assert common.fmt_num(869.6180000001) == "869.618"
    assert common.fmt_num(62.5) == "62.5" and common.fmt_num(125.0) == "125"
    assert common.fmt_num(-0.0) == "0" and common.fmt_num(0.3) == "0.3"


def test_rates_window_and_since_boot():
    r = common.rates(make_snapshot())
    assert r["rx_air_s"] == common.Rate(30, 300, common.MODE_WINDOW)
    # 59 s is enough for a window, 58 s is not
    s59 = make_snapshot(status=status(window=59))
    assert common.rates(s59)["rx_air_s"].mode == common.MODE_WINDOW
    s58 = make_snapshot(status=status(window=58))
    assert common.rates(s58)["rx_air_s"] == common.Rate(5030, 86_700, common.MODE_BOOT)
    # counter did not advance -> since boot
    flat = make_snapshot(status=status(last={"rx_air_s": FIRST["rx_air_s"]}))
    assert common.rates(flat)["rx_air_s"].mode == common.MODE_BOOT
    # uptime went backwards (reboot) -> since boot on the last sample
    rebooted = make_snapshot(status=status(last={"uptime_s": 100, "rx_air_s": 5}))
    assert common.rates(rebooted)["rx_air_s"] == common.Rate(5, 100, common.MODE_BOOT)
    # one sample -> since boot
    single = make_snapshot(status=status(count=1))
    assert common.rates(single)["tx_air_s"].mode == common.MODE_BOOT
    ev = one(s58, "channel-load")["evidence"][0]
    assert "since boot" in ev and "±" in ev


# --------------------------------------------------------------------------------------
# data, permissions
# --------------------------------------------------------------------------------------

def test_data_one_unknown_per_missing_step():
    found = run(make_snapshot(missing=["owner", "neighbours"]), "data")
    assert [f["severity"] for f in found] == ["unknown", "unknown"]
    assert found[0]["title"] == "Could not read: owner and firmware info"
    assert sevs(make_snapshot(missing=[]), "data") == ["fine"]


@pytest.mark.parametrize("role", ["guest", "read_only", "read_write"])
def test_non_admin_suppresses_settings_rules(role):
    found = run(make_snapshot(role=role))    # settings present but must be ignored
    ids = {f["id"] for f in found}
    assert not ids & SETTINGS_RULES
    perm = [f for f in found if f["id"] == "permissions"]
    assert perm[0]["severity"] == "unknown"
    assert perm[0]["title"] == "Settings not checked (log in as admin)"
    # tx-load still runs, without the af budget
    assert not any("budget" in e for e in one(make_snapshot(role=role), "tx-load")["evidence"])


def test_admin_without_settings_reports_once():
    found = run(make_snapshot(settings={k: None for k in SETTINGS}))
    assert not {f["id"] for f in found} & SETTINGS_RULES
    perm = [f for f in found if f["id"] == "permissions"]
    assert perm[0]["severity"] == "unknown" and "could not be read" in perm[0]["title"]


# --------------------------------------------------------------------------------------
# repeat, radio-saved
# --------------------------------------------------------------------------------------

def test_repeat():
    f = one(make_snapshot(settings=with_settings(repeat=False)), "repeat")
    assert f["severity"] == "problem" and f["commands"] == ["set repeat on"]
    assert sevs(make_snapshot(settings=with_settings(repeat="off")), "repeat") == ["problem"]
    assert sevs(make_snapshot(), "repeat") == ["fine"]
    assert sevs(make_snapshot(settings=with_settings(repeat=None)), "repeat") == ["unknown"]


@pytest.mark.parametrize("radio,severity", [
    ({"freq_mhz": 869.619, "bw_khz": 62.5, "sf": 8, "cr": 8}, "fine"),      # ±0.001
    ({"freq_mhz": 869.620, "bw_khz": 62.5, "sf": 8, "cr": 8}, "problem"),
    ({"freq_mhz": 869.618, "bw_khz": 62.51, "sf": 8, "cr": 8}, "fine"),     # ±0.01
    ({"freq_mhz": 869.618, "bw_khz": 62.52, "sf": 8, "cr": 8}, "problem"),
    ({"freq_mhz": 869.618, "bw_khz": 62.5, "sf": 9, "cr": 8}, "problem"),
    ({"freq_mhz": 869.618, "bw_khz": 62.5, "sf": 8, "cr": 5}, "problem"),
])
def test_radio_saved(radio, severity):
    f = one(make_snapshot(settings=with_settings(radio=radio)), "radio-saved")
    assert f["severity"] == severity
    if severity == "problem":
        assert f["commands"] == ["set radio 869.618,62.5,8,8"]
        assert "next reboot" in f["title"]
        assert not any("reboot" in c for c in f["commands"])


def test_radio_saved_formats_ours_and_handles_missing():
    ours = {"freq_mhz": 869.5250000001, "bw_khz": 250.0, "sf": 11, "cr": 5}
    f = one(make_snapshot(ours=ours), "radio-saved")
    assert f["commands"] == ["set radio 869.525,250,11,5"]
    assert sevs(make_snapshot(ours=None), "radio-saved") == ["unknown"]
    assert sevs(make_snapshot(settings=with_settings(radio=None)), "radio-saved") == ["unknown"]


# --------------------------------------------------------------------------------------
# noise-floor
# --------------------------------------------------------------------------------------

def _noise(values: list[int], bw: float = 125.0, **kw) -> dict:
    ss = [{"t": 1000.0 + i * 60, "fields": {**FIRST, "noise_floor": v}}
          for i, v in enumerate(values)]
    ours = {"freq_mhz": 869.618, "bw_khz": bw, "sf": 8, "cr": 8}
    return make_snapshot(status=ss, ours=ours,
                         settings=with_settings(radio=ours, **kw))


@pytest.mark.parametrize("reading,expected", [
    (-97, ["problem"]),      # ref −117.03 at 125 kHz: 20.03 dB above
    (-98, ["check"]),        # 19.03
    (-107, ["check"]),       # 10.03
    (-108, ["fine"]),        # 9.03
])
def test_noise_floor_levels(reading, expected):
    assert sevs(_noise([reading, reading]), "noise-floor") == expected


def test_noise_floor_heuristic_flags():
    assert one(_noise([-107, -107]), "noise-floor")["heuristic"] is True
    assert one(_noise([-97, -97]), "noise-floor")["heuristic"] is False


def test_noise_floor_zero_and_missing():
    assert sevs(_noise([0, 0]), "noise-floor") == ["unknown"]
    assert sevs(_noise([0, -115]), "noise-floor") == ["fine"]          # 0 samples ignored
    snap = make_snapshot(status=status(first={"noise_floor": None}, last={"noise_floor": None}))
    assert sevs(snap, "noise-floor") == ["unknown"]


def test_noise_floor_reporting_limit():
    # ref just above −118 (bw > 100 kHz): −120 can't be real
    f = one(_noise([-120, -120], bw=100.1), "noise-floor")
    assert f["severity"] == "unknown" and "reporting limit" in f["title"]
    assert f["commands"] == ["set agc.reset.interval 4"]
    # ref exactly −118 (100 kHz): a normal reading
    assert sevs(_noise([-120, -120], bw=100.0), "noise-floor") == ["fine"]
    # 62.5 kHz: −120 is the thermal floor
    assert sevs(_noise([-120, -120], bw=62.5), "noise-floor") == ["fine"]
    # agc already on, or not admin: no command
    assert one(_noise([-120, -120], agc_reset_interval=8), "noise-floor")["commands"] == []
    guest = _noise([-120, -120])
    guest["role"] = "guest"
    assert one(guest, "noise-floor")["commands"] == []


@pytest.mark.parametrize("values,expected", [
    ([-116, -110], ["check"]),          # swing 6, max −110 > ref+10 (−110.04)
    ([-115, -110], ["fine"]),           # swing 5
    ([-117, -111], ["fine"]),           # swing 6 but max −111 < ref+10
])
def test_noise_floor_swing(values, expected):
    found = run(_noise(values, bw=62.5), "noise-floor")
    assert [f["severity"] for f in found] == expected
    if expected == ["check"]:
        assert found[0]["title"] == "Noise floor jumps around"


# --------------------------------------------------------------------------------------
# decode-errors, channel-load, tx-load
# --------------------------------------------------------------------------------------

def _errors(ok: int, bad: int) -> dict:
    return make_snapshot(status=status(last={"recv": FIRST["recv"] + ok,
                                             "recv_errors": FIRST["recv_errors"] + bad}))


def test_decode_errors_needs_100_receptions():
    assert sevs(_errors(80, 19), "decode-errors") == ["unknown"]        # 99
    assert sevs(_errors(80, 20), "decode-errors") == ["fine"]           # 100


def test_decode_errors_wilson_boundary():
    n = 1000
    bad = next(e for e in range(n) if common.wilson_lower(e, n) > 0.15)
    assert common.wilson_lower(bad - 1, n) <= 0.15
    f = one(_errors(n - bad, bad), "decode-errors")
    assert f["severity"] == "check" and f["heuristic"]
    assert sevs(_errors(n - bad + 1, bad - 1), "decode-errors") == ["fine"]


def test_decode_errors_old_firmware():
    snap = make_snapshot(status=status(first={"recv_errors": None}, last={"recv_errors": None}))
    assert sevs(snap, "decode-errors") == ["unknown"]


@pytest.mark.parametrize("rx,expected", [
    (151, ["problem"]), (150, ["check"]), (76, ["check"]), (75, ["fine"]),
])
def test_channel_load_rx_share(rx, expected):
    f = run(make_snapshot(status=delta("rx_air_s", rx, tx_air_s=1)), "channel-load")
    assert [x["severity"] for x in f] == expected
    assert any("ALOHA" in e for e in f[0]["evidence"])


@pytest.mark.parametrize("recv,dups,expected", [
    (300, 200, ["check"]),      # 300/100 = 3.0
    (400, 267, ["check"]),      # 400/133 = 3.008
    (400, 266, ["fine"]),       # 400/134 = 2.985
    (60, 40, ["check"]),        # 20 unique, ratio 3
    (60, 41, ["fine"]),         # 19 unique: too few to judge
])
def test_channel_load_flood_echo(recv, dups, expected):
    snap = make_snapshot(status=delta("recv_flood", recv, flood_dups=dups))
    assert sevs(snap, "channel-load") == expected


def test_channel_load_echo_skipped_when_dups_saturate_or_wrap():
    sat = {"recv_flood": 200_000, "flood_dups": 65_535}
    snap = make_snapshot(status=status(count=1, last=sat))
    assert sevs(snap, "channel-load") == ["fine"]
    # 1.18: since-boot totals past 65536 may have wrapped
    wrap = {"recv_flood": 70_000, "flood_dups": 60_000}
    old = make_snapshot(status=status(count=1, last=wrap),
                        firmware={"text": "v1.18.0", "version": (1, 18, 0), "level": 1})
    assert sevs(old, "channel-load") == ["fine"]
    # same counts on 1.19 (saturating, not saturated): counted
    assert sevs(make_snapshot(status=status(count=1, last=wrap)), "channel-load") == ["check"]


def test_channel_load_old_firmware():
    snap = make_snapshot(status=status(first={"rx_air_s": None}, last={"rx_air_s": None}))
    assert sevs(snap, "channel-load") == ["unknown"]


@pytest.mark.parametrize("tx,expected", [(28, ["check"]), (27, ["fine"])])
def test_tx_load_budget(tx, expected):
    # af 9 -> budget 10 %, check above 9 %
    found = run(make_snapshot(status=delta("tx_air_s", tx)), "tx-load")
    assert [f["severity"] for f in found] == expected
    if expected == ["check"]:
        assert found[0]["title"] == "Transmitting at its airtime budget"


@pytest.mark.parametrize("tx,expected", [(16, ["check"]), (15, ["fine"])])
def test_tx_load_more_than_heard(tx, expected):
    snap = make_snapshot(status=delta("tx_air_s", tx, rx_air_s=10))
    found = run(snap, "tx-load")
    assert [f["severity"] for f in found] == expected
    if expected == ["check"]:
        assert found[0]["title"] == "Transmits more than it hears"
    # tx above 5 % but below rx: fine
    assert sevs(make_snapshot(status=delta("tx_air_s", 16, rx_air_s=20)), "tx-load") == ["fine"]


# --------------------------------------------------------------------------------------
# err-flags, busy-wait, tx-queue
# --------------------------------------------------------------------------------------

def _flags(flags: int, **kw) -> dict:
    return make_snapshot(status=status(last={"err_flags": flags}), **kw)


@pytest.mark.parametrize("flags,titles", [
    (1, ["Packet pool ran out"]),
    (2, ["Sent on a busy channel after 4 s"]),
    (4, ["Radio stuck out of receive for over 8 s"]),
    (7, ["Packet pool ran out", "Sent on a busy channel after 4 s",
         "Radio stuck out of receive for over 8 s"]),
])
def test_err_flags_bits(flags, titles):
    found = run(_flags(flags), "err-flags")
    assert [f["title"] for f in found] == titles
    assert all(f["severity"] == "check" and f["commands"] == ["clear stats"] for f in found)
    assert all("clear stats" in f["meaning"] for f in found)


def test_err_flags_diag_and_clear():
    f = one(_flags(256), "err-flags")
    assert f["severity"] == "fine" and f["commands"] == ["clear stats"]
    f = one(make_snapshot(), "err-flags")
    assert f["severity"] == "fine" and f["commands"] == []
    assert sevs(make_snapshot(status=status(first={"err_flags": None},
                                            last={"err_flags": None})), "err-flags") == ["unknown"]


def test_err_flags_busy_shows_settings_for_admin_only():
    ev = one(_flags(2, settings=with_settings(int_thresh=14)), "err-flags")["evidence"]
    assert "int.thresh: 14" in ev and "cad: off" in ev
    ev = one(_flags(2, role="guest"), "err-flags")["evidence"]
    assert not any("int.thresh" in e for e in ev)


@pytest.mark.parametrize("flags,kw,severity,commands", [
    (2, {}, "fine", []),
    (2, {"int_thresh": 1}, "check", ["set int.thresh 0"]),
    (2, {"cad": True}, "check", ["set cad off"]),
    (2, {"int_thresh": 14, "cad": True}, "check", ["set int.thresh 0", "set cad off"]),
    (2, {"int_thresh": None, "cad": None}, "unknown", []),
    (0, {"int_thresh": 14, "cad": True}, "fine", []),
])
def test_busy_wait(flags, kw, severity, commands):
    f = one(_flags(flags, settings=with_settings(**kw)), "busy-wait")
    assert f["severity"] == severity and f["commands"] == commands


def test_tx_queue():
    assert sevs(make_snapshot(status=status(last={"tx_queue": 4})), "tx-queue") == ["fine"]
    f = one(make_snapshot(status=status(first={"tx_queue": 5})), "tx-queue")
    assert f["severity"] == "check" and f["heuristic"]
    snap = make_snapshot(status=status(first={"tx_queue": None}, last={"tx_queue": None}))
    assert sevs(snap, "tx-queue") == ["unknown"]


# --------------------------------------------------------------------------------------
# neighbours, link-margin, colocated, prefix-collision
# --------------------------------------------------------------------------------------

def _rows(snrs: list[float], ago: int = 60, prefix: str = "a1") -> list[dict]:
    return [{"prefix": f"{prefix}{i:010x}", "heard_secs_ago": ago, "snr_db": s}
            for i, s in enumerate(snrs)]


def test_neighbours_counts():
    f = one(make_snapshot(neighbours=neighbours([], total=0)), "neighbours")
    assert f["severity"] == "check" and f["commands"] == ["discover.neighbors"]
    assert not f["heuristic"]
    assert sevs(make_snapshot(neighbours=neighbours(_rows([5, 5]))), "neighbours") == ["check"]
    assert sevs(make_snapshot(neighbours=neighbours(_rows([5, 5, 5]))), "neighbours") == ["fine"]
    old = neighbours(_rows([5, 5, 5], ago=172_801))
    assert one(make_snapshot(neighbours=old), "neighbours")["title"] == (
        "No neighbour repeater heard in 48 hours")
    edge = neighbours(_rows([5, 5, 5], ago=172_800))
    assert sevs(make_snapshot(neighbours=edge), "neighbours") == ["fine"]
    assert sevs(make_snapshot(neighbours=None), "neighbours") == ["unknown"]


@pytest.mark.parametrize("snrs,expected", [
    ([-4, -4, -4], "fine"),            # SF8 limit −10: margin exactly 6
    ([-4, -4, -4.25], "check"),        # only 2 with 6 dB
    ([-4.25, -4.25, -4.25], "check"),  # none
])
def test_link_margin(snrs, expected):
    f = one(make_snapshot(neighbours=neighbours(_rows(snrs))), "link-margin")
    assert f["severity"] == expected
    if snrs == [-4.25] * 3:
        assert f["title"] == "No neighbour heard with 6 dB to spare"


def test_link_margin_needs_sf():
    snap = make_snapshot(ours=None, settings=with_settings(radio=None))
    assert sevs(snap, "link-margin") == ["unknown"]


def test_colocated():
    assert sevs(make_snapshot(neighbours=neighbours(_rows([12.0]))), "colocated") == ["fine"]
    f = one(make_snapshot(neighbours=neighbours(_rows([12.25]))), "colocated")
    assert f["severity"] == "check" and f["heuristic"]
    # an old loud neighbour doesn't count
    old = neighbours(_rows([20.0], ago=172_801))
    assert sevs(make_snapshot(neighbours=old), "colocated") == ["fine"]


def test_prefix_collision():
    clash = neighbours(_rows([5], prefix=TARGET_PUBKEY[:2]) + _rows([5, 5]))
    f = one(make_snapshot(neighbours=clash), "prefix-collision")
    assert f["severity"] == "check"
    assert sevs(make_snapshot(), "prefix-collision") == ["fine"]
    old = neighbours(_rows([5], prefix=TARGET_PUBKEY[:2], ago=172_801))
    assert sevs(make_snapshot(neighbours=old), "prefix-collision") == ["fine"]


# --------------------------------------------------------------------------------------
# txdelay, direct-txdelay, rxdelay
# --------------------------------------------------------------------------------------

FW = {v: {"text": None, "version": v, "level": 1} for v in
      [(1, 4, 0), (1, 13, 0), (1, 14, 0), (1, 15, 0), (1, 16, 0), (1, 17, 0), (1, 18, 0)]}


@pytest.mark.parametrize("rule,key,default", [
    ("txdelay", "txdelay", "0.5"), ("direct-txdelay", "direct.txdelay", "0.3"),
])
def test_tx_delays(rule, key, default):
    def snap(value, fw=None):
        st = dict(SETTINGS, **{key: value})
        kw = {"firmware": FW[fw]} if fw else {}
        return make_snapshot(settings=st, **kw)

    f = one(snap(0.0), rule)
    assert f["severity"] == "check" and f["commands"] == [f"set {key} {default}"]
    assert sevs(snap(0.001), rule) == ["fine"]
    assert sevs(snap(2.0, (1, 15, 0)), rule) == ["fine"]
    f = one(snap(2.01, (1, 15, 0)), rule)
    assert f["severity"] == "check" and "cut to 2" in f["title"]
    assert f["commands"] == [f"set {key} {default}"]
    assert sevs(snap(2.01, (1, 16, 0)), rule) == ["fine"]
    assert sevs(snap(None), rule) == ["unknown"]


@pytest.mark.parametrize("x,severity", [
    (0.0, "fine"), (0.001, "problem"), (0.5, "problem"), (0.999, "problem"),
    (1.0, "check"), (1.001, "fine"), (10.0, "fine"),
])
def test_rxdelay(x, severity):
    f = one(make_snapshot(settings=with_settings(rxdelay=x)), "rxdelay")
    assert f["severity"] == severity
    assert f["commands"] == (["set rxdelay 0"] if severity != "fine" else [])
    if severity == "problem":
        assert f["title"] == "rxdelay below 1 delays the strongest packets"
    if severity == "check":
        assert f["title"] == "rxdelay 1 does nothing"


# --------------------------------------------------------------------------------------
# flood-max, flood-advert
# --------------------------------------------------------------------------------------

@pytest.mark.parametrize("fm,severity", [(0, "problem"), (1, "check"), (3, "check"),
                                         (4, "fine"), (64, "fine")])
def test_flood_max(fm, severity):
    f = one(make_snapshot(settings=with_settings(flood_max=fm)), "flood-max")
    assert f["severity"] == severity
    if severity != "fine":
        assert f["commands"] == ["set flood.max 64"]
        assert f["heuristic"] is (severity == "check")


def test_flood_max_advert_and_unscoped():
    f = one(make_snapshot(settings=with_settings(flood_max_advert=0)), "flood-max")
    assert f["severity"] == "check" and f["commands"] == ["set flood.max.advert 8"]
    assert sevs(make_snapshot(settings=with_settings(flood_max_advert=1)), "flood-max") == [
        "fine"]
    f = one(make_snapshot(settings=with_settings(flood_max_unscoped=2)), "flood-max")
    assert f["severity"] == "check" and f["commands"] == ["set flood.max.unscoped 64"]
    assert sevs(make_snapshot(settings=with_settings(flood_max_unscoped=3)), "flood-max") == [
        "fine"]
    both = with_settings(flood_max=0, flood_max_advert=0, flood_max_unscoped=0)
    assert sevs(make_snapshot(settings=both), "flood-max") == ["problem", "check", "check"]


def test_flood_max_old_firmware():
    st = with_settings(flood_max=None, flood_max_advert=None, flood_max_unscoped=None)
    old = {"text": None, "version": (1, 2, 0), "level": 1}
    assert sevs(make_snapshot(settings=st, firmware=old), "flood-max") == []
    assert sevs(make_snapshot(settings=st), "flood-max") == ["unknown"]


def test_flood_advert():
    f = one(make_snapshot(settings=with_settings(flood_advert_interval=0)), "flood-advert")
    assert f["severity"] == "check" and f["commands"] == ["set flood.advert.interval 47"]
    assert sevs(make_snapshot(settings=with_settings(flood_advert_interval=3)),
                "flood-advert") == ["fine"]
    st = with_settings(flood_advert_interval=None)
    assert sevs(make_snapshot(settings=st), "flood-advert") == ["unknown"]
    assert sevs(make_snapshot(settings=st, firmware=FW[(1, 4, 0)]), "flood-advert") == []


# --------------------------------------------------------------------------------------
# duty-cycle
# --------------------------------------------------------------------------------------

def _duty(af: float, freq: float = 869.618, fw=(1, 19, 0)) -> dict:
    radio = {"freq_mhz": freq, "bw_khz": 62.5, "sf": 8, "cr": 8}
    return make_snapshot(settings=with_settings(af=af, radio=radio), ours=radio,
                         firmware={"text": None, "version": fw, "level": 1})


@pytest.mark.parametrize("af,severity", [
    (9.0, "fine"),        # 10.0 %
    (8.9901, "fine"),     # 10.0099 % <= 10.01
    (8.990, "check"),     # 10.0111 %
    (1.0, "check"),       # firmware default: 50 %
])
def test_duty_cycle_10_percent(af, severity):
    f = one(_duty(af), "duty-cycle")
    assert f["severity"] == severity
    if severity == "check":
        assert f["commands"] == ["set af 9"]
        assert "hourly" in f["meaning"]


def test_duty_cycle_1_percent():
    f = one(_duty(9.0, freq=868.1, fw=(1, 17, 0)), "duty-cycle")
    assert f["severity"] == "check" and f["commands"] == ["set af 99"]
    assert "clamps af to 9" in f["meaning"] and "local rules" in f["meaning"]
    # 1.18+ refuses `set af 99`: no command, say so
    f = one(_duty(9.0, freq=868.1, fw=(1, 18, 0)), "duty-cycle")
    assert f["severity"] == "check" and f["commands"] == []
    assert "refuses af above 9" in f["meaning"]
    # af 99 set on old firmware (until reboot): 1 %, fine
    assert sevs(_duty(99.0, freq=868.1, fw=(1, 17, 0)), "duty-cycle") == ["fine"]


def test_duty_cycle_unknown_firmware_keeps_command():
    snap = _duty(9.0, freq=868.1)
    snap["firmware"] = {"text": None, "version": None, "level": None}
    f = one(snap, "duty-cycle")
    assert f["commands"] == ["set af 99"] and "1.18.0 and later refuse" in f["meaning"]


def test_duty_cycle_outside_eu_bands():
    assert sevs(_duty(0.0, freq=915.0), "duty-cycle") == ["fine"]
    assert sevs(make_snapshot(settings=with_settings(af=None)), "duty-cycle") == ["unknown"]


# --------------------------------------------------------------------------------------
# loop-detect, agc
# --------------------------------------------------------------------------------------

def test_loop_detect():
    f = one(make_snapshot(settings=with_settings(loop_detect="off")), "loop-detect")
    assert f["severity"] == "check" and f["commands"] == ["set loop.detect minimal"]
    for mode in ("minimal", "moderate", "strict"):
        snap = make_snapshot(settings=with_settings(loop_detect=mode))
        assert sevs(snap, "loop-detect") == ["fine"]
    old = make_snapshot(settings=with_settings(loop_detect=None), firmware=FW[(1, 13, 0)])
    assert sevs(old, "loop-detect") == []
    new = make_snapshot(settings=with_settings(loop_detect="off"), firmware=FW[(1, 14, 0)])
    assert sevs(new, "loop-detect") == ["check"]
    assert sevs(make_snapshot(settings=with_settings(loop_detect=None)), "loop-detect") == [
        "unknown"]


@pytest.mark.parametrize("v,severity", [(0, "fine"), (1, "check"), (3, "check"), (4, "fine"),
                                        (8, "fine")])
def test_agc(v, severity):
    f = one(make_snapshot(settings=with_settings(agc_reset_interval=v)), "agc")
    assert f["severity"] == severity
    assert f["commands"] == (["set agc.reset.interval 4"] if severity == "check" else [])


# --------------------------------------------------------------------------------------
# battery, clock, firmware
# --------------------------------------------------------------------------------------

@pytest.mark.parametrize("volts,severity", [
    (None, "unknown"), (0.0, "unknown"), (2.5, "check"), (2.51, "problem"), (2.99, "problem"),
    (3.0, "check"), (3.39, "check"), (3.4, "fine"), (4.3, "fine"), (4.31, "check"),
])
def test_battery(volts, severity):
    snap = make_snapshot(telemetry={"voltage": volts, "mcu_temp_c": None},
                         status=status(first={"batt_mv": None}, last={"batt_mv": None}))
    f = one(snap, "battery")
    assert f["severity"] == severity
    assert f["heuristic"] is (severity != "unknown")


def test_battery_falls_back_to_status():
    snap = make_snapshot(telemetry={"voltage": None, "mcu_temp_c": None},
                         status=status(last={"batt_mv": 3300}))
    f = one(snap, "battery")
    assert f["severity"] == "check" and "from status" in f["evidence"][0]


@pytest.mark.parametrize("skew,severity", [
    (None, "unknown"), (0.0, "fine"), (300.0, "fine"), (-300.0, "fine"), (300.5, "check"),
    (-301.0, "check"),
])
def test_clock(skew, severity):
    f = one(make_snapshot(server_time_skew_s=skew), "clock")
    assert f["severity"] == severity
    assert f["commands"] == (["clock sync"] if severity == "check" else [])


def test_firmware():
    def fw(v, text="v-text"):
        return make_snapshot(firmware={"text": text, "version": v, "level": 1})

    f = one(fw((1, 13, 9)), "firmware")
    assert f["severity"] == "check" and f["title"] == "Older firmware (1.13.9)"
    assert "no loop detection or multi-byte path hashes" in f["meaning"].lower()
    assert "version text: v-text" in f["evidence"]
    assert one(fw((1, 14, 0)), "firmware")["severity"] == "fine"
    assert "decode" in one(fw((1, 11, 0)), "firmware")["meaning"]
    assert "65536" in one(fw((1, 18, 0)), "firmware")["meaning"]
    assert "65536" not in one(fw((1, 19, 0)), "firmware")["meaning"]
    assert sevs(fw(None), "firmware") == ["unknown"]


# --------------------------------------------------------------------------------------
# 0.0.2 fixes: merged noise finding (5), settings that didn't answer (3), cad before 1.17 (4),
# neighbour table after a reboot (7)
# --------------------------------------------------------------------------------------

CAVEAT = "Weak or garbled mesh traffic also raises this reading"


def test_noise_floor_is_one_finding_with_the_mesh_caveat():
    # 125 kHz: ref −117.03. Median −104 is 13 dB over (check) and the 6 dB swing reaches
    # well above ref + 10: one finding, not two.
    f = one(_noise([-107, -101]), "noise-floor")
    assert f["severity"] == "check" and f["title"] == "High noise floor that jumps around"
    assert CAVEAT in f["meaning"] and f["heuristic"]
    f = one(_noise([-97, -91]), "noise-floor")
    assert f["severity"] == "problem" and f["title"] == "Very high noise floor that jumps around"
    assert f["heuristic"] and "rule of thumb" in f["basis"]
    assert CAVEAT in one(_noise([-97, -97]), "noise-floor")["meaning"]
    assert CAVEAT in one(_noise([-116, -110], bw=62.5), "noise-floor")["meaning"]
    assert CAVEAT not in one(_noise([-115, -115]), "noise-floor")["meaning"]


def test_data_lists_settings_that_did_not_answer():
    snap = make_snapshot(settings_missing=["loop.detect", "multi.acks", "bogus\nkey"])
    f = one(snap, "data")
    assert f["severity"] == "unknown" and f["title"] == "Couldn't read: loop.detect, multi.acks"
    assert all("bogus" not in e for e in f["evidence"])
    assert start_here(run(snap))["title"].startswith("Nothing to change")
    found = run(make_snapshot(missing=["owner"], settings_missing=["cad"]), "data")
    assert [x["title"] for x in found] == ["Could not read: owner and firmware info",
                                           "Couldn't read: cad"]
    many = [k for k in SETTINGS if k not in ("ver",)]
    assert one(make_snapshot(settings_missing=many), "data")["title"] == (
        f"Couldn't read {len(many)} settings")
    assert one(make_snapshot(settings_missing=[]), "data")["title"] == "Everything was read"


@pytest.mark.parametrize("rule_id,key", [
    ("repeat", "repeat"), ("radio-saved", "radio"), ("txdelay", "txdelay"),
    ("direct-txdelay", "direct.txdelay"), ("rxdelay", "rxdelay"), ("flood-max", "flood.max"),
    ("flood-advert", "flood.advert.interval"), ("duty-cycle", "af"),
    ("loop-detect", "loop.detect"), ("agc", "agc.reset.interval"),
])
@pytest.mark.parametrize("keep_value", [False, True])
def test_a_setting_that_did_not_answer_is_unknown(rule_id, key, keep_value):
    settings = copy.deepcopy(SETTINGS)
    if not keep_value:
        settings[key] = None
    f = one(make_snapshot(settings=settings, settings_missing=[key]), rule_id)
    assert f["severity"] == "unknown" and f["title"] == f"Could not read {key}"
    assert not f["commands"]


def test_lost_reads_on_older_firmware_still_say_unknown():
    # Before 1.14 an unread loop.detect is silent; a read that was sent and lost is not.
    old = {"text": None, "version": (1, 13, 0), "level": 1}
    snap = make_snapshot(firmware=old, settings=with_settings(loop_detect=None))
    assert sevs(snap, "loop-detect") == []
    snap = make_snapshot(firmware=old, settings=with_settings(loop_detect=None),
                         settings_missing=["loop.detect"])
    assert sevs(snap, "loop-detect") == ["unknown"]


def test_flood_max_secondary_reads_lost():
    snap = make_snapshot(settings=with_settings(flood_max_advert=None),
                         settings_missing=["flood.max.advert"])
    found = run(snap, "flood-max")
    assert [(f["severity"], f["title"]) for f in found] == [
        ("unknown", "Could not read flood.max.advert"), ("fine", "Flood hop limits normal")]


def test_busy_wait_lost_reads_and_cad_before_1_17():
    lost = _flags(2, settings=with_settings(cad=None), settings_missing=["cad"])
    f = one(lost, "busy-wait")
    assert f["severity"] == "unknown" and f["title"] == "Could not read cad"
    assert "cad: could not read" in f["evidence"]
    both = _flags(2, settings=with_settings(int_thresh=14, cad=None), settings_missing=["cad"])
    f = one(both, "busy-wait")
    assert f["severity"] == "check" and f["commands"] == ["set int.thresh 0"]
    # No busy-channel flag: the settings aren't needed, so nothing is missing for this rule.
    assert sevs(_flags(0, settings_missing=["cad"]), "busy-wait") == ["fine"]
    old = {"text": None, "version": (1, 16, 0), "level": 1}
    snap = _flags(2, firmware=old, settings=with_settings(cad=None))
    f = one(snap, "busy-wait")
    assert f["severity"] == "fine" and "cad: not in this firmware (1.17+)" in f["evidence"]
    assert "cad: not in this firmware (1.17+)" in one(snap, "err-flags")["evidence"]
    new = _flags(2, settings=with_settings(cad=None, int_thresh=None))
    assert "cad: unknown" in one(new, "busy-wait")["evidence"]


def _rebooted(up: int, rows: list | None = None) -> dict:
    return make_snapshot(status=status(first={"uptime_s": max(up - WINDOW_S, 0)},
                                       last={"uptime_s": up}),
                         neighbours=None if rows is None else neighbours(rows))


WINDOW_S = 300


def test_after_a_reboot_a_thin_neighbour_table_is_unknown():
    thin = _rows([-4.25, -4.25])
    for rule_id in ("neighbours", "link-margin"):
        f = one(_rebooted(3600, thin), rule_id)
        assert f["severity"] == "unknown"
        assert f["title"] == ("Rebooted 1 h ago: the neighbour table refills as repeaters"
                              " advertise")
        assert "uptime: 3600 s" in f["evidence"] and not f["commands"]
        assert one(_rebooted(1200, thin), rule_id)["title"].startswith("Rebooted 20 min ago")
        assert sevs(_rebooted(REBOOT_RECENT_S, thin), rule_id) == ["check"]
    # A good table right after a reboot stands; so does "not read".
    assert sevs(_rebooted(600, _rows([8, 8, 8])), "neighbours") == ["fine"]
    assert one(_rebooted(600), "neighbours")["title"] == "Neighbour list not read"


# --------------------------------------------------------------------------------------
# Context sources (Revision 3): source states
# --------------------------------------------------------------------------------------

def _ctx_ids(found: list[dict]) -> list[str]:
    return [f["id"] for f in found if f["id"] in CONTEXT_RULES]


def _full(**kw) -> dict:
    ml = kw.pop("ml", meshlens_ctx())
    cs = kw.pop("cs", corescope_ctx())
    return make_snapshot(context=context(ml, cs), **kw)


def test_healthy_snapshot_with_both_sources_is_all_fine():
    found = run(_full())
    assert {f["severity"] for f in found} == {"fine"}
    assert _ctx_ids(found) == list(CONTEXT_RULES)
    assert all(not f["commands"] for f in found)
    for f in found:
        if f["id"] in CONTEXT_RULES:
            assert set(f["sources"]) & {"meshlens", "corescope"}
            assert all(e.endswith(("(Mesh Lens)", f"(CoreScope: {INSTANCE})"))
                       for e in f["evidence"] if "Mesh Lens" in e or "CoreScope" in e)
    noise = one(_full(), "noise-floor")
    assert noise["sources"] == ["repeater", "corescope"]
    assert noise["evidence"][-1].endswith(f"(CoreScope: {INSTANCE})")


@pytest.mark.parametrize("ml_state,cs_state", [
    ("off", "off"), ("not_installed", "not_found"), ("not_installed", "off"),
])
def test_sources_not_used_report_nothing(ml_state, cs_state):
    base = run(make_snapshot())
    snap = make_snapshot(context=context(meshlens_ctx(), corescope_ctx(), meshlens_state=ml_state,
                                         corescope_state=cs_state))
    found = run(snap)
    assert found == base           # data present but not "used" is ignored entirely


def test_absent_or_malformed_context_is_off():
    base = run(make_snapshot())
    for ctx in ({}, {"sources": None}, {"sources": {"meshlens": "used"}}, []):
        assert run(make_snapshot(context=ctx)) == base


@pytest.mark.parametrize("state,title", [
    ("stale", "Mesh Lens data is out of date"),
    ("invalid", "Mesh Lens data could not be used"),
])
def test_meshlens_failed_is_one_unknown(state, title):
    found = run(make_snapshot(context=context(meshlens_state=state)))
    ctx = [f for f in found if f["id"] in CONTEXT_RULES]
    assert [(f["id"], f["severity"], f["title"]) for f in ctx] == [("path-id", "unknown", title)]
    assert ctx[0]["sources"] == ["meshlens"]


@pytest.mark.parametrize("state,detail,title", [
    ("unreachable", "timeout", "CoreScope didn't answer (timed out)"),
    ("unreachable", "not_public", "CoreScope didn't answer (address not allowed)"),
    ("unreachable", "budget", "CoreScope didn't answer (call budget used up)"),
    ("unreachable", "server_error", "CoreScope didn't answer (server error)"),
    ("unreachable", "review cancelled", "CoreScope didn't answer (review cancelled)"),
    ("unreachable", "weird\ntext", "CoreScope didn't answer"),
    ("unreachable", None, "CoreScope didn't answer"),
    ("invalid", None, "CoreScope's reply could not be used"),
])
def test_corescope_failed_is_one_unknown(state, detail, title):
    snap = make_snapshot(context=context(corescope_state=state, corescope_detail=detail))
    found = run(snap)
    unknown = [f for f in found if f.get("sources") == ["corescope"]]
    assert [(f["id"], f["severity"], f["title"]) for f in unknown] == [
        ("link-asymmetry", "unknown", title)]
    assert unknown[0]["evidence"] == [f"source: (CoreScope: {INSTANCE})"]
    # the repeater's own noise, battery and clock findings are untouched
    for rule_id in ("noise-floor", "battery", "clock"):
        assert "sources" not in one(snap, rule_id)


# --------------------------------------------------------------------------------------
# path-id
# --------------------------------------------------------------------------------------

def _pid(mode: int = 0, level: str = "minimal", confirmed: int = 0, adverts_only: int = 0,
         *, cs: dict | None = None, **kw) -> dict:
    size = mode + 1
    cols = [collider(size, f"C{i}", i=i) for i in range(confirmed + adverts_only)]
    ml = meshlens_ctx(collisions={str(size): cols})
    for c in cols[:confirmed]:
        ml["nodes"][c["pubkey"][:12]] = ml_node(offset(20), first_seen=T0 + 300 - DAY,
                                                advert_count=2)
    for c in cols[confirmed:]:
        ml["nodes"][c["pubkey"][:12]] = ml_node(offset(20), first_seen=T0, advert_count=1)
    settings = with_settings(path_hash_mode=mode, loop_detect=level)
    return make_snapshot(context=context(ml, cs), settings=settings, **kw)


@pytest.mark.parametrize("mode,level,k,titles,commands", [
    (0, "minimal", 3, ["1-byte path ID is crowded"], ["set path.hash.mode 1"]),
    (0, "minimal", 4, ["Loop detection may drop good floods", "1-byte path ID is crowded"],
     ["set path.hash.mode 1"]),
    (0, "moderate", 2, ["Loop detection may drop good floods"], ["set loop.detect minimal"]),
    (0, "moderate", 1, ["Path ID shared, but not enough to cause drops"], []),
    (0, "strict", 1, ["Loop detection may drop good floods"], ["set loop.detect moderate"]),
    (0, "off", 3, ["1-byte path ID is crowded"], ["set path.hash.mode 1"]),
    (0, "off", 2, ["Path ID shared, but not enough to cause drops"], []),
    (1, "minimal", 1, ["Path ID shared, but not enough to cause drops"], []),
    (1, "minimal", 2, ["Loop detection may drop good floods"], []),
    (1, "moderate", 1, ["Loop detection may drop good floods"], ["set loop.detect minimal"]),
    (1, "strict", 5, ["Loop detection may drop good floods"], ["set loop.detect moderate"]),
    (2, "minimal", 1, ["Loop detection may drop good floods"], []),
    (2, "minimal", 0, ["No other active repeater uses this path ID"], []),
])
def test_path_id_drop_table(mode, level, k, titles, commands):
    found = run(_pid(mode, level, k), "path-id")
    assert [f["title"] for f in found] == titles
    assert [c for f in found for c in f["commands"]] == commands
    assert all(f["severity"] in ("check", "fine") for f in found)
    assert all(f["sources"] == ["repeater", "meshlens"] for f in found)


def test_path_id_counts_only_corroborated_colliders():
    # 10 colliders seen only in adverts: counted in evidence, never acted on.
    f = one(_pid(0, "strict", 0, adverts_only=10), "path-id")
    assert f["severity"] == "fine" and not f["commands"]
    assert "10 more seen only in adverts, not counted (Mesh Lens)" in f["evidence"]
    # first_seen exactly 24 h before the review counts, a second later doesn't
    snap = _pid(0, "strict", 1)
    assert one(snap, "path-id")["commands"] == ["set loop.detect moderate"]
    key = snap["context"]["meshlens"]["collisions"]["1"][0]["pubkey"][:12]
    snap["context"]["meshlens"]["nodes"][key]["first_seen"] += 1
    assert one(snap, "path-id")["commands"] == []
    snap["context"]["meshlens"]["nodes"][key].update(first_seen=T0 - DAY, advert_count=1)
    assert one(snap, "path-id")["commands"] == []
    # not in Mesh Lens nodes at all, inactive, or not really sharing the prefix: not counted
    snap = _pid(0, "strict", 1)
    snap["context"]["meshlens"]["nodes"].pop(key)
    assert one(snap, "path-id")["commands"] == []
    snap = _pid(0, "strict", 1)
    snap["context"]["meshlens"]["collisions"]["1"][0]["active"] = "yes"
    assert one(snap, "path-id")["commands"] == []
    snap = _pid(0, "strict", 0)
    snap["context"]["meshlens"]["collisions"]["1"] = [
        {"pubkey": "aa" + "e" * 62, "name": "x", "active": True},
        {"pubkey": TARGET_PUBKEY, "name": "me", "active": True}]
    snap["context"]["meshlens"]["nodes"]["aa" + "e" * 10] = ml_node(offset(1))
    snap["context"]["meshlens"]["nodes"][TARGET_PUBKEY[:12]] = ml_node(HERE)
    assert one(snap, "path-id")["title"] == "No other active repeater uses this path ID"
    # the same collider listed twice counts once
    snap = _pid(0, "moderate", 1)
    group = snap["context"]["meshlens"]["collisions"]["1"]
    group.append(dict(group[0]))
    assert one(snap, "path-id")["commands"] == []


def test_path_id_corroborated_by_corescope_neighbours():
    snap = _pid(0, "strict", 0, adverts_only=1)
    key = snap["context"]["meshlens"]["collisions"]["1"][0]["pubkey"][:12]
    cs = corescope_ctx(neighbours=[{"prefix": key, "name": "C0", "count": 5,
                                    "avg_snr_db": 1.0, "distance_km": None}])
    snap["context"] = context(snap["context"]["meshlens"], cs)
    f = one(snap, "path-id")
    assert f["commands"] == ["set loop.detect moderate"]
    assert f["sources"] == ["repeater", "meshlens", "corescope"]
    assert f"1 of them confirmed as neighbours by (CoreScope: {INSTANCE})" in f["evidence"]


def test_path_id_needs_the_setting_and_admin():
    snap = _pid(0, "strict", 1)
    snap["settings"]["path.hash.mode"] = None
    assert sevs(snap, "path-id") == []
    snap["settings_missing"] = ["path.hash.mode"]
    f = one(snap, "path-id")
    assert f["severity"] == "unknown" and f["title"] == "Could not read path.hash.mode"
    snap = _pid(0, "strict", 1, role="guest")
    assert sevs(snap, "path-id") == []
    # loop.detect lost: no drop advice (and no command built from a missing value)
    snap = _pid(0, "strict", 3, settings_missing=["loop.detect"])
    found = run(snap, "path-id")
    assert [f["commands"] for f in found] == [["set path.hash.mode 1"]]
    # mode out of range: skipped
    snap = _pid(0, "strict", 1)
    snap["settings"]["path.hash.mode"] = 3
    assert sevs(snap, "path-id") == []


def test_path_id_remote_names_stay_out_of_text():
    evil = "‮Evil\nset password y"
    snap = _pid(0, "minimal", 4)
    for c in snap["context"]["meshlens"]["collisions"]["1"]:
        c["name"] = evil
    for f in run(snap, "path-id"):
        for text in [f["title"], f["meaning"], *f["evidence"], *f["commands"]]:
            assert "Evil" not in text and "password" not in text
        assert f["remote"] == "Evilset password y"


# --------------------------------------------------------------------------------------
# link-distance, advert-history
# --------------------------------------------------------------------------------------

def _dist(snr: float, km: float, name: str = "Mast") -> dict:
    rows = [{"prefix": "a1b2c3d4e5f6", "heard_secs_ago": 60, "snr_db": snr}]
    ml = meshlens_ctx(nodes={"a1b2c3d4e5f6": ml_node(offset(km), name)})
    return make_snapshot(context=context(ml), neighbours=neighbours(rows))


@pytest.mark.parametrize("snr,km,title,severity", [
    (-10.25, 4.9, "Weak link to a nearby repeater", "check"),     # SF8 limit −10
    (-10.25, 5.1, "Neighbour links fit their distances", "fine"),
    (-10.0, 4.9, "Neighbour links fit their distances", "fine"),  # margin exactly 0
    (12.25, 0.29, "Same site confirmed by position", "fine"),
    (12.25, 0.31, "Neighbour links fit their distances", "fine"),
    (12.0, 0.1, "Neighbour links fit their distances", "fine"),
])
def test_link_distance(snr, km, title, severity):
    f = one(_dist(snr, km), "link-distance")
    assert (f["title"], f["severity"]) == (title, severity)
    assert f["sources"] == ["repeater", "meshlens"] and not f["commands"]
    if title != "Neighbour links fit their distances":
        assert f["remote"] == "Mast"
        assert f["evidence"][0].startswith("neighbour a1b2c3d4: ")
        assert f["evidence"][0].endswith(" km (Mesh Lens)")


def test_link_distance_needs_positions():
    snap = _dist(-10.25, 1.0)
    snap["context"]["meshlens"]["target"] = None
    assert sevs(snap, "link-distance") == []
    snap = _dist(-10.25, 1.0)
    snap["context"]["meshlens"]["nodes"] = {"ffffffffffff": ml_node(offset(1))}
    assert sevs(snap, "link-distance") == []
    snap = _dist(-10.25, 1.0)
    snap["context"]["meshlens"]["target"].update(lat=0.0, lon=0.0)    # no GPS fix
    assert sevs(snap, "link-distance") == []


def _adv(last_seen, interval=47, **kw) -> dict:
    ml = meshlens_ctx(target=ml_node(HERE, last_seen=last_seen))
    return make_snapshot(context=context(ml),
                         settings=with_settings(flood_advert_interval=interval), **kw)


def test_advert_history():
    taken = T0 + WINDOW_S
    assert one(_adv(taken - 2 * 47 * 3600), "advert-history")["severity"] == "fine"
    f = one(_adv(taken - 2 * 47 * 3600 - 1), "advert-history")
    assert f["severity"] == "check" and f["title"] == "Its adverts aren't reaching this repeater"
    assert f["heuristic"] and not f["commands"] and f["sources"] == ["repeater", "meshlens"]
    assert f["evidence"][0] == "last advert from it heard here: 94 h ago (Mesh Lens)"
    old = taken - 10 * DAY
    assert sevs(_adv(old, interval=0), "advert-history") == []
    assert sevs(_adv(old, interval=None), "advert-history") == []
    assert sevs(_adv(old, settings_missing=["flood.advert.interval"]), "advert-history") == []
    assert sevs(_adv(old, role="guest"), "advert-history") == []
    assert sevs(_adv(None), "advert-history") == []
    assert sevs(_adv(taken + 3600), "advert-history") == []


# --------------------------------------------------------------------------------------
# link-asymmetry, heard-trend
# --------------------------------------------------------------------------------------

def _asym(heard_at: list[float], hears: float = 0.0, heard_by: list | None = None) -> dict:
    """``heard_at[i]`` (None: no observer row) is what observer i reports via health;
    ``heard_by`` is [(i, median_snr_db)] analytics rows for the same observers."""
    rows = _rows([hears] * len(heard_at))
    obs = [{"prefix": r["prefix"], "name": "O", "snr_db": b}
           for r, b in zip(rows, heard_at) if b is not None]
    obs.append({"prefix": "ffffffffffff", "name": "stranger", "snr_db": 30.0})
    hb = None if heard_by is None else [
        {"prefix": rows[i]["prefix"], "name": "H", "count": 50, "median_snr_db": m}
        for i, m in heard_by] + [{"prefix": "eeeeeeeeeeee", "name": "stranger", "count": 9,
                                  "median_snr_db": 30.0}]
    return make_snapshot(context=context(corescope=corescope_ctx(observers=obs, heard_by=hb)),
                         neighbours=neighbours(rows))


def test_link_asymmetry():
    f = one(_asym([6.0, 6.0, 9.0]), "link-asymmetry")
    assert f["severity"] == "check" and f["title"] == "Receive side weaker than transmit side"
    assert "transmit with less power" in f["meaning"] and f["heuristic"]
    assert f["sources"] == ["repeater", "corescope"] and not f["commands"]
    assert f["evidence"][-1] == "median (heard at − hears): 6 dB over 3 links"
    assert one(_asym([5.99, 5.99, 9.0]), "link-asymmetry")["severity"] == "fine"
    assert sevs(_asym([20.0, 20.0]), "link-asymmetry") == []
    assert sevs(_asym([20.0, 20.0, float("nan")]), "link-asymmetry") == []
    assert all("(observer average)" in e for e in f["evidence"][:-1])


def test_link_asymmetry_prefers_heard_by_medians():
    # the health averages say "matched"; the per-observer 7-day medians say otherwise
    f = one(_asym([1.0, 1.0, 1.0], heard_by=[(0, 6.0), (1, 7.0), (2, 9.0)]), "link-asymmetry")
    assert f["severity"] == "check"
    assert f["evidence"][-1] == "median (heard at − hears): 7 dB over 3 links"
    assert all("(heard-by median)" in e for e in f["evidence"][:-1])
    assert f.get("remote") is None                  # remote names stay out (C9)
    # and the other way round
    assert one(_asym([9.0, 9.0, 9.0], heard_by=[(0, 1.0), (1, 1.0), (2, 1.0)]),
               "link-asymmetry")["severity"] == "fine"


def test_link_asymmetry_pair_only_from_heard_by():
    # observer 2 has no health row: its pair comes only from heard_by, making 3 pairs
    f = one(_asym([6.0, 6.0, None], heard_by=[(2, 9.0)]), "link-asymmetry")
    assert f["severity"] == "check"
    assert f["evidence"][-1] == "median (heard at − hears): 6 dB over 3 links"
    by = sorted(e.split(" (")[1].split(")")[0] for e in f["evidence"][:-1])
    assert by == ["heard-by median", "observer average", "observer average"]
    # without heard_by only two pairs: nothing to say
    assert sevs(_asym([6.0, 6.0, None]), "link-asymmetry") == []


def test_link_asymmetry_bad_heard_by_falls_back_to_observers():
    for bad in (None, float("nan"), 99.0, "9", True):
        f = one(_asym([6.0, 6.0, 9.0], heard_by=[(0, bad), (1, -20.0)]), "link-asymmetry")
        # row 0 falls back to its observer average (6), row 1 uses its median (-20)
        assert f["evidence"][-1] == "median (heard at − hears): 6 dB over 3 links"
        assert "(observer average)" in f["evidence"][0]
        assert "(heard-by median)" in f["evidence"][1]
    for junk in ("x", 5, [None, "x", 3], {"prefix": "a1"}):
        snap = _asym([6.0, 6.0, 9.0])
        snap["context"]["corescope"]["heard_by"] = junk
        assert one(snap, "link-asymmetry")["severity"] == "check"


@pytest.mark.parametrize("recent,earlier,count,expected", [
    (-5.5, -2.5, 20, ["check"]), (-5.49, -2.5, 20, ["fine"]), (-5.5, -2.5, 19, []),
    (-5.5, -2.5, True, []), (-5.5, None, 50, []),
])
def test_heard_trend(recent, earlier, count, expected):
    cs = corescope_ctx(heard_trend={"recent_median_snr_db": recent,
                                    "earlier_median_snr_db": earlier, "count": count})
    found = run(make_snapshot(context=context(corescope=cs)), "heard-trend")
    assert [f["severity"] for f in found] == expected
    for f in found:
        assert f["sources"] == ["corescope"] and f["heuristic"] and not f["commands"]


# --------------------------------------------------------------------------------------
# noise history, battery trend, clock drift (CoreScope)
# --------------------------------------------------------------------------------------

def _local(day: int, hour: int) -> float:
    """Local wall time on 2025-12-<day> at <hour>:00 (rules classify by local time)."""
    return time.mktime((2025, 12, day, hour, 0, 0, 0, 0, -1))


def _hours(days: int, value, first_day: int = 8) -> list[tuple[int, int, float]]:
    return [(first_day + d, h, value(d, h)) for d in range(days) for h in range(24)]


def _noise_hist(points) -> dict:
    hist = [{"t": _local(d, h), "dbm": v} for d, h, v in points]
    return make_snapshot(context=context(corescope=corescope_ctx(noise_history=hist)))


def _history_line(snap: dict) -> str | None:
    lines = [e for e in one(snap, "noise-floor")["evidence"] if e.startswith("noise history")]
    return lines[0] if lines else None


def test_noise_history_classes():
    steady = _history_line(_noise_hist(_hours(3, lambda d, h: -115.0)))
    assert steady == f"noise history over 3 days: steady; median -115 dBm (CoreScope: {INSTANCE})"
    daynight = _history_line(_noise_hist(_hours(3, lambda d, h: -109.0 if 10 <= h < 16
                                                 else -115.0)))
    assert "day-night, 6 dB higher 10:00-16:00 than 00:00-05:00" in daynight
    # 5.5 dB: not day-night, and the 6-hour medians move by 5.5 at most: steady
    under = _history_line(_noise_hist(_hours(3, lambda d, h: -109.5 if 10 <= h < 16
                                              else -115.0)))
    assert ": steady;" in under
    step = _history_line(_noise_hist(_hours(3, lambda d, h: -105.0 if d == 2 else -115.0)))
    assert "step change of 10 dB around 2025-12-10" in step
    # under 48 h of history: not classified
    assert _history_line(_noise_hist(_hours(2, lambda d, h: -115.0)[:48])) is None
    # the history never changes the repeater's own verdict
    assert one(_noise_hist(_hours(3, lambda d, h: -60.0)), "noise-floor")["severity"] == "fine"


def _batt(night_mv, days: int = 4, voltage: float | None = 4.0) -> dict:
    hist = [{"t": _local(d, h), "mv": night_mv(d - 8) if h < 6 else 4100}
            for d, h, _ in _hours(days, lambda d, h: 0)]
    return make_snapshot(context=context(corescope=corescope_ctx(battery=hist)),
                         telemetry={"voltage": voltage, "mcu_temp_c": None})


def test_battery_trend():
    f = one(_batt(lambda d: 4000 - 50 * d), "battery")      # exactly −0.05 V a day
    assert f["severity"] == "check" and f["title"] == "Battery isn't keeping up overnight"
    assert f["heuristic"] and f["sources"] == ["repeater", "corescope"]
    assert f["evidence"][0] == "supply voltage: 4 V (from telemetry)"
    assert f["evidence"][1] == ("overnight low: 4 V → 3.85 V over 4 nights, -0.05 V a day"
                                f" (CoreScope: {INSTANCE})")
    assert one(_batt(lambda d: 4000 - 49 * d), "battery")["title"] == "Battery voltage normal"
    # the repeater's own problem stays, the trend sits beside it
    found = run(_batt(lambda d: 4000 - 100 * d, voltage=2.9), "battery")
    assert [(f["severity"], f.get("sources")) for f in found] == [
        ("problem", None), ("check", ["corescope"])]
    # under 3 days of samples (3 days hourly spans 71 h), or fewer than 3 nights: no trend
    assert one(_batt(lambda d: 4000 - 100 * d, days=3), "battery")["severity"] == "fine"
    two_nights = _batt(lambda d: 4000 - 100 * d)
    hist = two_nights["context"]["corescope"]["battery"]
    hist[:] = [x for x in hist if x["mv"] == 4100 or x["t"] < _local(10, 0)]
    assert one(two_nights, "battery")["severity"] == "fine"


@pytest.mark.parametrize("drift,expected", [
    (60.0, "fine"), (-60.0, "fine"), (60.5, "check"), (-61.0, "check"), (None, "fine"),
    (float("inf"), "fine"),
])
def test_clock_drift(drift, expected):
    cs = corescope_ctx(clock={"median_skew_s": 0.0, "drift_s_per_day": drift})
    f = one(make_snapshot(context=context(corescope=cs)), "clock")
    assert f["severity"] == expected
    if expected == "check":
        assert f["title"] == "Clock drifts" and f["commands"] == ["clock sync"]
        assert f["sources"] == ["repeater", "corescope"]
        assert f["evidence"][-1].endswith(f"s a day (CoreScope: {INSTANCE})")
    found = run(make_snapshot(context=context(corescope=cs), server_time_skew_s=900.0), "clock")
    assert [x["title"] for x in found] == (
        ["Repeater clock is off", "Clock drifts"] if expected == "check"
        else ["Repeater clock is off"])


# --------------------------------------------------------------------------------------
# C9: outside data never yields a problem or a command beyond the allowed ones
# --------------------------------------------------------------------------------------

C9_COMMANDS = re.compile(r"set path\.hash\.mode 1|set loop\.detect (off|minimal|moderate|strict)"
                         r"|clock sync")


def test_c9_backstop_in_run_rules(monkeypatch):
    monkeypatch.setitem(rules._RULES, "heard-trend", lambda s: [common.finding(
        "heard-trend", "problem", "x", "y", commands=["set repeat on", "clock sync"],
        sources=["corescope", "bogus"], remote="a\nb", basis="b")])
    f = one(make_snapshot(), "heard-trend")
    assert f["severity"] == "check" and f["commands"] == ["clock sync"]
    assert f["sources"] == ["corescope"] and f["remote"] == "ab"


def test_c9_backstop_on_merged_findings(monkeypatch):
    """A finding that merges the repeater's data with CoreScope's (sources repeater +
    corescope) is held to C9 whatever its rule id: it can't become a problem or carry another
    command on the strength of the outside data."""
    real = rules._RULES["clock"]

    def merged(s):
        if common.source_data(s, "corescope") is None:
            return real(s)              # the repeater's own data alone: as the real rule
        return [common.finding(
            "clock", "problem", "Clock drifts", "m", evidence=["e"],
            commands=["clock sync", "set repeat on", "set agc.reset.interval 4"],
            sources=["repeater", "corescope"], basis="b")]
    monkeypatch.setitem(rules._RULES, "clock", merged)
    snap = make_snapshot(context=context(corescope=corescope_ctx()))
    assert [f["severity"] for f in rules._RULES["clock"]({**snap, "context": None})] == ["fine"]
    assert all(command_is_allowed(c) for c in merged(snap)[0]["commands"])   # A10 keeps all
    f = one(snap, "clock")
    assert f["severity"] == "check" and f["commands"] == ["clock sync"]
    assert f["sources"] == ["repeater", "corescope"]
    # meshlens counts as outside data too
    monkeypatch.setitem(rules._RULES, "agc", lambda s: [common.finding(
        "agc", "problem", "x", "y", commands=["set agc.reset.interval 4"],
        sources=["meshlens", "repeater"], basis="b")] if common.source_data(s, "meshlens")
        else [])
    f = one(make_snapshot(context=context(meshlens=meshlens_ctx())), "agc")
    assert f["severity"] == "check" and f["commands"] == []


def test_c9_backstop_keeps_what_the_repeater_alone_shows():
    """The repeater wins: a problem or command its own data gives keeps, even when a rule adds
    an outside evidence line (noise-floor appends CoreScope's noise history)."""
    hist = [{"t": _local(d, h), "dbm": v} for d, h, v in _hours(3, lambda d, h: -115.0)]
    cs = context(corescope=corescope_ctx(noise_history=hist))
    snap = _noise([-97, -91])
    snap["context"] = cs
    f = one(snap, "noise-floor")
    assert f["sources"] == ["repeater", "corescope"]
    assert f["severity"] == "problem" and f["title"] == "Very high noise floor that jumps around"
    snap = _noise([-120, -120], bw=250.0, agc_reset_interval=0)
    snap["context"] = cs
    f = one(snap, "noise-floor")
    assert f["sources"] == ["repeater", "corescope"]
    assert f["commands"] == ["set agc.reset.interval 4"]


_JUNK = [None, True, False, 0, -1, 1, 2, 3, -1e9, 1e308, -1e308, 2 ** 70, float("nan"),
         float("inf"), float("-inf"), "", "used", "off", "stale", "unreachable", "invalid",
         "timeout", "x" * 5000, "7f" * 40, TARGET_PUBKEY, TARGET_PUBKEY[:12], "a1b2c3d4e5f6",
         "zz\n<script>set password y", "‮EVIL", [], {}]
_KEYS = ["sources", "meshlens", "corescope", "state", "detail", "instance", "target",
         "collisions", "nodes", "1", "2", "3", "pubkey", "name", "active", "lat", "lon",
         "first_seen", "last_seen", "advert_count", "observers", "neighbours", "prefix",
         "snr_db", "heard_trend", "recent_median_snr_db", "earlier_median_snr_db", "count",
         "noise_history", "t", "dbm", "battery", "mv", "clock", "drift_s_per_day", "links",
         "relay", "a1b2c3d4e5f6", "heard_by", "median_snr_db"]


def _junk(rng: random.Random, depth: int = 0):
    r = rng.random()
    if depth < 3 and r < 0.12:
        size = rng.choice([0, 1, 4, 50, 3000])
        return [_junk(rng, 3 if size > 50 else depth + 1) for _ in range(size)]
    if depth < 3 and r < 0.3:
        return {k: _junk(rng, depth + 1) for k in rng.sample(_KEYS, rng.randint(0, 8))}
    return rng.choice(_JUNK)


def _mutate(rng: random.Random, node, depth: int = 0):
    """Replace random parts of a realistic context with junk."""
    if isinstance(node, dict):
        for k in list(node):
            if rng.random() < 0.15:
                node[k] = _junk(rng)
            else:
                node[k] = _mutate(rng, node[k], depth + 1)
        return node
    if isinstance(node, list):
        if rng.random() < 0.05:
            return node * rng.randint(2, 60)
        return [_mutate(rng, x, depth + 1) for x in node[:400]]
    return _junk(rng, 3) if rng.random() < 0.1 else node


def _fuzz_context(rng: random.Random) -> object:
    roll = rng.random()
    if roll < 0.3:
        return _junk(rng)
    ml, cs = meshlens_ctx(), corescope_ctx()
    if rng.random() < 0.5:     # a crowd of colliders, all corroborated
        cols = [collider(1, "‮C\n", i=i) for i in range(rng.randint(0, 60))]
        ml["collisions"]["1"] = cols
        for c in cols:
            ml["nodes"][c["pubkey"][:12]] = ml_node(offset(5), first_seen=T0 - 9 * DAY)
    ctx = context(ml, cs, meshlens_state=rng.choice(["used", "used", "stale", "x", None]),
                  corescope_state=rng.choice(["used", "used", "unreachable", "invalid", None]),
                  corescope_detail=rng.choice(["timeout", None, "zz\n<script>"]))
    return _mutate(rng, ctx) if roll < 0.9 else ctx


def test_c9_fuzz_outside_data():
    rng = random.Random(20261215)
    base = {f["id"]: f["severity"] for f in run_rules(make_snapshot())}
    repeater_only = set(RULE_ORDER) - set(CONTEXT_RULES) - {"noise-floor", "battery", "clock"}
    rows = neighbours(NEIGHBOURS + [{"prefix": TARGET_PUBKEY[:2] + "c0eeeeeeee",
                                     "heard_secs_ago": 5, "snr_db": 13.0}])
    for i in range(300):
        snap = make_snapshot(neighbours=rows if i % 2 else neighbours())
        snap["context"] = _fuzz_context(rng)
        found = run_rules(snap)
        own = run_rules({**snap, "context": None})
        assert not [f for f in found if f["title"].startswith("Rule ")], i
        for f in found:
            outside = set(f.get("sources") or []) & {"meshlens", "corescope"}
            if f["id"] in CONTEXT_RULES or outside:
                mine = [g for g in own if g["id"] == f["id"] and f["id"] not in CONTEXT_RULES
                        and "repeater" in (f.get("sources") or [])]
                assert f["severity"] != "problem" or any(
                    g["severity"] == "problem" for g in mine), (i, f)
                assert all(C9_COMMANDS.fullmatch(c) or any(c in g["commands"] for g in mine)
                           for c in f["commands"]), (i, f)
            for text in (f["title"], *f["commands"]):
                assert "<script>" not in text and "EVIL" not in text and "\n" not in text
            assert all("<script>" not in e and "\n" not in e for e in f["evidence"])
            assert "\n" not in (f.get("remote") or "")
        if i % 2 == 0:
            # outside data never changes what the repeater's own data says
            for f in found:
                if f["id"] in repeater_only:
                    assert f["severity"] == base[f["id"]], (i, f)


def test_path_id_never_contradicts_loop_detect():
    """At loop.detect minimal, path-id must not suggest `set loop.detect off` (the loop-detect
    rule recommends minimal): no report may tell the operator to do both."""
    for mode in (0, 1, 2):
        for k in range(0, 8):
            found = run(_pid(mode, "minimal", k), "path-id")
            assert "set loop.detect off" not in [c for f in found for c in f["commands"]]
