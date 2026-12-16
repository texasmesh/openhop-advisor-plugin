"""Audit additions (1.0.0 readiness): the rules fed the extremes a parser can really produce
(every CLI value at the edge of its accepted range, firmware versions at the edges, status
counters at 0 / 65535 / 2**32-1) must neither raise nor print nonsense (nan, inf, negative
shares), and every command they give must match a template (A10)."""

import copy
import json
import re

import pytest

from advisor import contracts, rules
from advisor.contracts import command_is_allowed
from advisor.rules import run_rules
from snapshots import FIRST, make_snapshot

KINDS = {r["key"]: r["parse"] for r in contracts.CLI_READS}
EDGE = {
    "int": [-1000, -1, 0, 1, 255, 100000],
    "float": [-1000.0, -0.5, 0.0, 0.001, 9.0, 9.5, 100000.0],
    "onoff": [True, False],
    "loop": ["off", "minimal", "moderate", "strict"],
    "text": ["", "x", "v0.0.1", "v99.99.99", "garbage"],
    "radio": [{"freq_mhz": 150.0, "bw_khz": 7.0, "sf": 5, "cr": 5},
              {"freq_mhz": 2500.0, "bw_khz": 500.0, "sf": 12, "cr": 8},
              {"freq_mhz": 869.618, "bw_khz": 62.5, "sf": 12, "cr": 8}],
}
NONSENSE = re.compile(r"\b(nan|inf|infinity)\b|-\d+(\.\d+)? ?%|\bNone\b")


def _text(findings):
    out = []
    for f in findings:
        out.append(f["title"])
        out.append(f["meaning"])
        out.extend(str(e) for e in f["evidence"])
    return out


def _check(snap, label):
    for rid, fn in rules._RULES.items():
        fn(copy.deepcopy(snap))                                    # a rule itself never raises
    found = run_rules(snap)
    assert not [f for f in found if f["title"].startswith("Rule ")], label
    for f in found:
        assert all(command_is_allowed(c) for c in f["commands"]), (label, f["id"], f["commands"])
    for t in _text(found):
        assert not NONSENSE.search(t), (label, t)


@pytest.mark.parametrize("key", sorted(KINDS))
def test_every_setting_at_the_edges_of_what_the_parser_accepts(key):
    for value in EDGE[KINDS[key]] + [None]:
        if key == "af" and isinstance(value, float) and value < 0:
            continue                                  # test_af_below_zero, a known bug
        snap = make_snapshot()
        snap["settings"][key] = value
        _check(snap, "%s=%r" % (key, value))


@pytest.mark.parametrize("af", [-1.0, -1000.0])
def test_af_below_zero(af):
    snap = make_snapshot()
    snap["settings"]["af"] = af
    _check(snap, "af=%r" % af)


@pytest.mark.parametrize("version", [(0, 0, 0), (0, 0, 1), (1, 0, 0), (1, 7, 0), (1, 8, 0),
                                     (1, 12, 0), (1, 14, 1), (1, 19, 0), (99, 99, 99)])
def test_firmware_versions_at_the_gates(version):
    snap = make_snapshot()
    snap["firmware"] = {"text": "v%d.%d.%d" % version, "version": version, "level": 1}
    _check(snap, str(version))
    snap["firmware"] = {"text": "", "version": None, "level": None}
    _check(snap, "unknown firmware")


@pytest.mark.parametrize("field", sorted(FIRST))
def test_status_counters_at_the_extremes_in_either_sample(field):
    for value in (0, 1, 65535, 2**32 - 1):
        for which in (0, 1):
            snap = make_snapshot()
            snap["status"][which]["fields"][field] = value
            _check(snap, "%s=%d sample %d" % (field, value, which))


def test_a_reboot_inside_the_window_is_judged_since_boot_not_by_negative_deltas():
    last = {"recv": 50, "sent": 10, "tx_air_s": 1, "rx_air_s": 3, "uptime_s": 120,
            "sent_flood": 5, "sent_direct": 5, "recv_flood": 40, "recv_direct": 10,
            "recv_errors": 2, "direct_dups": 1, "flood_dups": 10}
    from snapshots import samples
    snap = make_snapshot(status=samples(last=last))
    _check(snap, "reboot")
    found = run_rules(snap)
    assert not [f for f in found if f["severity"] in ("problem", "check")]
    assert any("Too few receptions" in f["title"] for f in found)       # said so, not guessed


@pytest.mark.parametrize("n", [0, 1])
def test_too_few_status_samples_is_not_a_crash(n):
    snap = make_snapshot()
    snap["status"] = snap["status"][:n]
    _check(snap, "samples=%d" % n)


def test_a_snapshot_with_everything_missing_still_yields_a_report_json_can_carry():
    snap = make_snapshot(neighbours=None, status=[], settings={},
                         owner={"name": None, "info": None},
                         telemetry={"voltage": None, "mcu_temp_c": None},
                         server_time_skew_s=None, ours=None, role="guest",
                         missing=["owner", "telemetry", "neighbours", "samples", "settings"])
    found = run_rules(snap)
    json.dumps(found)
    assert rules.start_here(found)["severity"] in ("fine", "check", "problem")
    assert not [f for f in found if f["title"].startswith("Rule ")]
