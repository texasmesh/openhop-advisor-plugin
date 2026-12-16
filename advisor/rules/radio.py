"""Rules on what the radio hears: noise floor, neighbour repeaters and their links."""

from __future__ import annotations

import re
import statistics
import time
from typing import Optional

from ..contracts import REBOOT_RECENT_S, Finding, Snapshot
from .common import (
    SF_LIMIT, dict_rows, field_values, finding, fmt_num, mesh_radio, num, recent_neighbours,
    setting, settings_read, source_data, source_tag, thermal_ref, uptime_s,
)

NOISE_PROBLEM_DB = 20        # above the thermal reference
NOISE_CHECK_DB = 10          # heuristic
NOISE_SWING_DB = 6           # heuristic: spread across samples
NOISE_LIMIT_DBM = -120       # firmware clamps the reading here (RadioLibWrappers.cpp:101-102)
NOISE_LIMIT_REF = -118       # a −120 reading is below thermal noise when ref is above this

NEIGHBOURS_FEW = 3           # heuristic: fewer recent neighbours than this is thin
MARGIN_DB = 6                # heuristic: a link with this much SNR to spare is solid
MARGIN_LINKS_FEW = 3         # heuristic
COLOCATED_SNR_DB = 12        # heuristic: a neighbour this loud is likely on the same site

NOISE_MESH_CAVEAT = ("Weak or garbled mesh traffic also raises this reading, so a busy site reads"
                     " higher even with no interference.")
NOISE_HISTORY_MIN_S = 48 * 3600   # CoreScope observer history needed before classifying it
NOISE_DAY_HOURS = (10, 16)        # local 10:00-16:00
NOISE_NIGHT_HOURS = (0, 5)        # local 00:00-05:00
NOISE_DAY_NIGHT_DB = 6            # heuristic
NOISE_STEP_BIN_S = 6 * 3600
NOISE_STEP_DB = 6                 # heuristic
NOISE_HISTORY_MAX = 400
_T_MAX = 4_102_444_800.0          # 2100-01-01: later timestamps are not real samples


def _noise_floor(s: Snapshot) -> list[Finding]:
    readings = field_values(s, "noise_floor")
    if not readings:
        return [finding("noise-floor", "unknown", "Noise floor not reported",
                        "This firmware does not report a noise floor (it arrived in 1.7.0).",
                        basis="STATUS_FIELDS noise_floor since 1.7.0")]
    radio = mesh_radio(s)
    if radio is None:
        return [finding("noise-floor", "unknown", "Noise floor: bandwidth unknown",
                        "Without the radio bandwidth Advisor cannot tell what a normal noise"
                        " floor is.", evidence=[f"readings: {readings} dBm"],
                        basis="thermal reference needs bandwidth")]
    ref = thermal_ref(radio[1])
    measured = [r for r in readings if r != 0]
    evidence = [f"readings: {', '.join(str(r) for r in readings)} dBm",
                f"expected for {fmt_num(radio[1])} kHz: {fmt_num(ref, 1)} dBm"
                " (thermal noise + 6 dB receiver noise)"]
    if not measured:
        return [finding("noise-floor", "unknown", "Noise floor not measured yet",
                        "The repeater reports 0 until it has measured the noise floor, and again"
                        " just after each receiver gain reset.", evidence=evidence,
                        basis="RadioLibWrappers.cpp:37,85 _noise_floor = 0")]
    reading = statistics.median(measured)
    evidence.append(f"typical reading: {fmt_num(reading, 1)} dBm, {fmt_num(reading - ref, 1)} dB"
                    " above expected")
    if reading == NOISE_LIMIT_DBM and ref > NOISE_LIMIT_REF:
        commands = []
        if settings_read(s) and setting(s, "agc.reset.interval") == 0:
            commands = ["set agc.reset.interval 4"]
        return [finding(
            "noise-floor", "unknown", "Noise floor at the reporting limit",
            "The repeater reports −120 dBm, the lowest value it can report and below the"
            " physical minimum for this bandwidth, so the real noise floor is unknown. A receiver"
            " whose gain got stuck reads like this; a periodic gain reset clears it.",
            evidence=evidence, commands=commands, basis="RadioLibWrappers.cpp:101-102 clamp")]
    over = reading - ref
    swing = max(measured) - min(measured)
    swings = swing >= NOISE_SWING_DB and max(measured) > ref + NOISE_CHECK_DB
    swing_text = (f"The noise floor changed by {swing} dB during the review and rose well above"
                  " normal, which points to something nearby that transmits or switches on and"
                  " off.")
    swing_basis = "rule of thumb: ≥ 6 dB swing reaching 10 dB above thermal"
    if over > NOISE_PROBLEM_DB:
        severity, title, heuristic = "problem", "Very high noise floor", False
        meaning = ("The repeater hears more than 20 dB of noise above what the radio itself"
                   " makes, so it only hears signals that are 100 times stronger than it"
                   " otherwise could. Look for nearby transmitters, electronics or a noisy power"
                   " supply.")
        bases = ["thermal noise −174 dBm/Hz + 10·log10(bw) + 6 dB"]
    elif over > NOISE_CHECK_DB:
        severity, title, heuristic = "check", "High noise floor", True
        meaning = ("The repeater hears more than 10 dB of noise above what the radio itself"
                   " makes, which shortens its range. Look for nearby electronics or a noisy"
                   " power supply.")
        bases = ["rule of thumb: 10 dB above thermal"]
    elif swings:
        return [finding("noise-floor", "check", "Noise floor jumps around",
                        swing_text + " " + NOISE_MESH_CAVEAT, evidence=evidence, heuristic=True,
                        basis=swing_basis)]
    else:
        return [finding("noise-floor", "fine", "Noise floor normal",
                        "The noise the repeater hears is close to what the radio makes itself.",
                        evidence=evidence, basis="thermal noise + 6 dB")]
    if swings:
        title += " that jumps around"
        meaning += " " + swing_text
        heuristic = True
        bases.append(swing_basis)
    return [finding("noise-floor", severity, title, meaning + " " + NOISE_MESH_CAVEAT,
                    evidence=evidence, heuristic=heuristic, basis="; ".join(bases))]


def _noise_history(s: Snapshot) -> Optional[str]:
    """CoreScope's observer noise history for this repeater, classified as steady, day-night
    or a step change; None unless it covers at least 48 hours."""
    cs = source_data(s, "corescope")
    if cs is None:
        return None
    pts: list[tuple[float, float]] = []
    for r in dict_rows(cs.get("noise_history"), NOISE_HISTORY_MAX):
        t, dbm = num(r.get("t"), 0, _T_MAX), num(r.get("dbm"), -160, 0)
        if t is not None and dbm is not None:
            pts.append((t, dbm))
    if len(pts) < 2:
        return None
    pts.sort()
    t0, span = pts[0][0], pts[-1][0] - pts[0][0]
    if span < NOISE_HISTORY_MIN_S:
        return None
    hours = [(time.localtime(t).tm_hour, d) for t, d in pts]
    day = [d for h, d in hours if NOISE_DAY_HOURS[0] <= h < NOISE_DAY_HOURS[1]]
    night = [d for h, d in hours if NOISE_NIGHT_HOURS[0] <= h < NOISE_NIGHT_HOURS[1]]
    kind = "steady"
    if day and night and (statistics.median(day) - statistics.median(night)
                          >= NOISE_DAY_NIGHT_DB):
        diff = statistics.median(day) - statistics.median(night)
        kind = f"day-night, {fmt_num(diff, 1)} dB higher 10:00-16:00 than 00:00-05:00"
    else:
        bins: dict[int, list[float]] = {}
        for t, d in pts:
            bins.setdefault(int((t - t0) // NOISE_STEP_BIN_S), []).append(d)
        order = sorted(bins)
        medians = [statistics.median(bins[i]) for i in order]
        best, at = 0.0, None
        for i in range(1, len(medians)):
            jump = medians[i] - medians[i - 1]
            if abs(jump) > abs(best):
                best, at = jump, order[i]
        if at is not None and abs(best) >= NOISE_STEP_DB:
            when = time.strftime("%Y-%m-%d", time.localtime(t0 + at * NOISE_STEP_BIN_S))
            kind = f"step change of {fmt_num(best, 1)} dB around {when}"
    median = statistics.median(d for _, d in pts)
    return (f"noise history over {fmt_num(span / 86400, 1)} days: {kind}; median"
            f" {fmt_num(median, 1)} dBm {source_tag(s, 'corescope')}")


def noise_floor(s: Snapshot) -> list[Finding]:
    found = _noise_floor(s)
    line = _noise_history(s)
    if line is not None:
        for f in found:
            f["evidence"].append(line)
            f["sources"] = ["repeater", "corescope"]  # type: ignore[typeddict-unknown-key]
    return found


def _after_reboot(s: Snapshot, found: list[Finding]) -> list[Finding]:
    """Fix 7: within REBOOT_RECENT_S of a reboot the neighbour table is still refilling, so a
    thin table is not evidence of anything. Only `check` results are replaced."""
    up = uptime_s(s)
    if up is None or up >= REBOOT_RECENT_S or not any(f["severity"] == "check" for f in found):
        return found
    ago = f"{up // 60} min" if up < 3600 else f"{fmt_num(up / 3600, 1)} h"
    rule_id = found[0]["id"]
    evidence = [e for f in found for e in f["evidence"]] + [f"uptime: {up} s"]
    return [finding(
        rule_id, "unknown",
        f"Rebooted {ago} ago: the neighbour table refills as repeaters advertise",
        "The repeater restarted recently and starts with an empty neighbour table. It fills as"
        " neighbours advertise, which can take hours, so this was not judged. Review again"
        " later.", evidence=evidence, basis="uptime under 6 h (REBOOT_RECENT_S)")]


def neighbours(s: Snapshot) -> list[Finding]:
    return _after_reboot(s, _neighbours(s))


def _neighbours(s: Snapshot) -> list[Finding]:
    nb = s.get("neighbours")
    if nb is None:
        return [finding("neighbours", "unknown", "Neighbour list not read",
                        "The repeater did not return its neighbour list.", basis="no reply")]
    recent = recent_neighbours(s) or []
    total = int(nb.get("total") or 0)
    evidence = [f"neighbour repeaters recorded: {total}",
                f"heard in the last 48 h: {len(recent)}"
                + (" (of the rows returned)" if total > len(nb.get("rows") or []) else "")]
    basis = "MyMesh.cpp:76-99 putNeighbour (zero-hop repeater adverts)"
    if total == 0:
        return [finding(
            "neighbours", "check", "No neighbour repeaters recorded",
            "The repeater has not heard any other repeater directly, or its firmware was built"
            " without a neighbour table. Ask it to look for neighbours.",
            evidence=evidence, commands=["discover.neighbors"], basis=basis)]
    if len(recent) < NEIGHBOURS_FEW:
        title = ("No neighbour repeater heard in 48 hours" if not recent
                 else "Only 1 neighbour repeater heard recently" if len(recent) == 1
                 else "Only 2 neighbour repeaters heard recently")
        return [finding(
            "neighbours", "check", title,
            "Few other repeaters were heard directly in the last 48 hours, so this repeater"
            " has few paths into the mesh and is easily cut off.",
            evidence=evidence, commands=["discover.neighbors"], heuristic=True,
            basis="rule of thumb: at least 3 recent neighbours")]
    return [finding("neighbours", "fine", "Enough neighbour repeaters",
                    "Several other repeaters were heard directly in the last 48 hours.",
                    evidence=evidence, heuristic=True,
                    basis="rule of thumb: at least 3 recent neighbours")]


def _hex(row: dict) -> str:
    """A neighbour's key prefix for evidence: hex digits only, at most 8."""
    return re.sub(r"[^0-9a-f]", "", str(row.get("prefix", "")).lower())[:8]


def _sf(s: Snapshot):
    radio = mesh_radio(s)
    return radio[2] if radio else None


def link_margin(s: Snapshot) -> list[Finding]:
    return _after_reboot(s, _link_margin(s))


def _link_margin(s: Snapshot) -> list[Finding]:
    recent = recent_neighbours(s)
    if recent is None:
        return [finding("link-margin", "unknown", "Link margin not checked",
                        "No neighbour list, so link quality could not be checked.",
                        basis="no reply")]
    sf = _sf(s)
    if sf not in SF_LIMIT:
        return [finding("link-margin", "unknown", "Link margin: spreading factor unknown",
                        "Without the spreading factor Advisor cannot tell how much signal"
                        " each link has to spare.", basis="RadioLibWrappers.cpp:227")]
    lim = SF_LIMIT[sf]
    strong = [r for r in recent if float(r["snr_db"]) - lim >= MARGIN_DB]
    evidence = [f"SF{sf} decodes down to {fmt_num(lim, 1)} dB SNR",
                f"recent neighbours with ≥ {MARGIN_DB} dB to spare: {len(strong)} of {len(recent)}"]
    basis = "RadioLibWrappers.cpp:227 snr_threshold"
    causes = (" Usual causes: antenna low or blocked, lossy cable or connectors, or neighbours"
              " simply far away.")
    if not strong:
        return [finding(
            "link-margin", "check", "No neighbour heard with 6 dB to spare",
            "Every link to a neighbour repeater is close to the weakest signal the radio can"
            " decode, so a little rain, foliage or noise can break them." + causes,
            evidence=evidence, heuristic=True, basis="rule of thumb: 6 dB margin; " + basis)]
    if len(strong) < MARGIN_LINKS_FEW:
        return [finding(
            "link-margin", "check", "Few strong links to neighbours",
            f"Only {len(strong)} neighbour link(s) have 6 dB or more to spare." + causes,
            evidence=evidence, heuristic=True, basis="rule of thumb: 3 links with 6 dB; " + basis)]
    return [finding("link-margin", "fine", "Strong links to neighbours",
                    "Several neighbour links have signal to spare.", evidence=evidence,
                    heuristic=True, basis="rule of thumb: 3 links with 6 dB; " + basis)]


def colocated(s: Snapshot) -> list[Finding]:
    recent = recent_neighbours(s)
    if recent is None:
        return [finding("colocated", "unknown", "Nearby repeaters not checked",
                        "No neighbour list.", basis="no reply")]
    loud = [r for r in recent if float(r["snr_db"]) > COLOCATED_SNR_DB]
    if loud:
        return [finding(
            "colocated", "check", "A neighbour repeater is very close",
            "A neighbour is heard more than 12 dB above the noise, which usually means it is on"
            " the same site or roof. Two repeaters that close cover the same area and mostly"
            " repeat each other's packets.",
            evidence=[f"neighbour {_hex(r)}: {fmt_num(r['snr_db'], 2)} dB SNR"
                      for r in loud], heuristic=True,
            basis="rule of thumb: SNR above 12 dB")]
    return [finding("colocated", "fine", "No neighbour repeater on the same site",
                    "No neighbour is heard loud enough to be right next to it.",
                    heuristic=True, basis="rule of thumb: SNR above 12 dB")]


def prefix_collision(s: Snapshot) -> list[Finding]:
    recent = recent_neighbours(s)
    mine = _hex({"prefix": (s.get("target") or {}).get("pubkey")})[:2]
    if recent is None or len(mine) < 2:
        return [finding("prefix-collision", "unknown", "Path ID clash not checked",
                        "No neighbour list.", basis="no reply")]
    same = [r for r in recent if _hex(r)[:2] == mine]
    basis = "CommonCLI.h:77 path_hash_mode 0 = 1-byte path hashes"
    if same:
        return [finding(
            "prefix-collision", "check", "A neighbour shares this repeater's path ID",
            "Packet paths name each repeater by the first byte of its key unless multi-byte"
            " path hashes are on. A neighbour with the same first byte makes those paths"
            " ambiguous: replies can go the wrong way or be dropped.",
            evidence=[f"this repeater: {mine}"]
            + [f"neighbour {_hex(r)} starts with {mine}" for r in same],
            basis=basis)]
    return [finding("prefix-collision", "fine", "No neighbour shares this repeater's path ID",
                    "Paths through this repeater are unambiguous among its neighbours.",
                    evidence=[f"this repeater: {mine}"], basis=basis)]
