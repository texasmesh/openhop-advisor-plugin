"""Rules on what the radio hears: noise floor, neighbour repeaters and their links."""

from __future__ import annotations

import re
import statistics

from ..contracts import Finding, Snapshot
from .common import (
    SF_LIMIT, field_values, finding, fmt_num, mesh_radio, recent_neighbours, setting,
    settings_read, thermal_ref,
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


def noise_floor(s: Snapshot) -> list[Finding]:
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
    out: list[Finding] = []
    if reading - ref > NOISE_PROBLEM_DB:
        out.append(finding(
            "noise-floor", "problem", "Very high noise floor",
            "The repeater hears more than 20 dB of noise above what the radio itself makes,"
            " so it only hears signals that are 100 times stronger than it otherwise could."
            " Look for nearby transmitters, electronics or a noisy power supply.",
            evidence=evidence, basis="thermal noise −174 dBm/Hz + 10·log10(bw) + 6 dB"))
    elif reading - ref > NOISE_CHECK_DB:
        out.append(finding(
            "noise-floor", "check", "High noise floor",
            "The repeater hears more than 10 dB of noise above what the radio itself makes,"
            " which shortens its range. Look for nearby electronics or a noisy power supply.",
            evidence=evidence, heuristic=True, basis="rule of thumb: 10 dB above thermal"))
    swing = max(measured) - min(measured)
    if swing >= NOISE_SWING_DB and max(measured) > ref + NOISE_CHECK_DB:
        out.append(finding(
            "noise-floor", "check", "Noise floor jumps around",
            f"The noise floor changed by {swing} dB during the review and rose well above"
            " normal, which points to something nearby that transmits or switches on and off.",
            evidence=evidence, heuristic=True,
            basis="rule of thumb: ≥ 6 dB swing reaching 10 dB above thermal"))
    if not out:
        out.append(finding("noise-floor", "fine", "Noise floor normal",
                           "The noise the repeater hears is close to what the radio makes itself.",
                           evidence=evidence, basis="thermal noise + 6 dB"))
    return out


def neighbours(s: Snapshot) -> list[Finding]:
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
