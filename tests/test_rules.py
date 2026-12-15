"""Rules: one test (or more) per rule id pinning each threshold from just below to just above."""

from __future__ import annotations

import logging
import math

import pytest

from advisor import rules
from advisor.contracts import RULE_ORDER, SEVERITY_ORDER, command_is_allowed
from advisor.rules import common, run_rules, start_here, summary
from snapshots import (
    FIRST, SETTINGS, TARGET_PUBKEY, make_snapshot, neighbours, samples, with_settings,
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
