"""Rules on the review itself and the repeater's housekeeping: data, battery, clock, firmware."""

from __future__ import annotations

import re

from ..contracts import DUPS_SATURATE_SINCE, Finding, Snapshot
from .common import (
    clean_text, field_values, finding, fmt_num, fmt_version, fw_before, fw_version, last_field,
)

BATT_NO_READING_V = 2.5      # heuristic: at or below this there is no battery on the ADC
BATT_PROBLEM_V = 3.0         # heuristic
BATT_LOW_V = 3.4             # heuristic: Li-ion nearly empty
BATT_HIGH_V = 4.3            # heuristic: above a full Li-ion cell
CLOCK_SKEW_S = 300

_STEP_NAMES = {
    "self_info": "Advisor's own radio settings",
    "owner": "owner and firmware info",
    "telemetry": "telemetry (battery, temperature)",
    "neighbours": "neighbour list",
    "status": "status",
    "settings": "settings",
    "ver": "firmware version (ver)",
    "login": "login details",
}
_STEP_RE = re.compile(r"[a-z0-9_.\-]{1,32}")


def data(s: Snapshot) -> list[Finding]:
    missing = s.get("missing") or []
    out: list[Finding] = []
    for step in missing:
        step = str(step)
        name = _STEP_NAMES.get(step) or (step if _STEP_RE.fullmatch(step) else "one step")
        out.append(finding("data", "unknown", f"Could not read: {name}",
                           "This part of the review failed (no reply or an unexpected reply),"
                           " so the checks that need it could not run.",
                           evidence=[f"step: {name}"], basis="collect step failed"))
    if not out:
        out.append(finding("data", "fine", "Everything was read",
                           "Every part of the review came back.", basis="collect"))
    return out


def battery(s: Snapshot) -> list[Finding]:
    volts = (s.get("telemetry") or {}).get("voltage")
    source = "telemetry"
    if not volts:
        mv = last_field(s, "batt_mv")
        if mv:
            volts, source = mv / 1000.0, "status"
    if not volts:
        return [finding("battery", "unknown", "No battery voltage",
                        "The repeater reported no supply voltage.", basis="telemetry/status")]
    volts = float(volts)
    evidence = [f"supply voltage: {fmt_num(volts, 2)} V (from {source})"]
    basis = "rule of thumb: single Li-ion cell 3.0-4.2 V"
    if volts <= BATT_NO_READING_V:
        return [finding("battery", "check", "No real battery reading",
                        "A voltage this low usually means there is no battery on the voltage"
                        " sensor (mains or solar powered without one), or the board's voltage"
                        " multiplier is wrong.", evidence=evidence, heuristic=True, basis=basis)]
    if volts < BATT_PROBLEM_V:
        return [finding("battery", "problem", "Battery nearly flat",
                        "Below 3.0 V a Li-ion battery is about to cut out, and the repeater with"
                        " it. Check charging (solar panel, charger, cable).",
                        evidence=evidence, heuristic=True, basis=basis)]
    if volts < BATT_LOW_V:
        return [finding("battery", "check", "Battery low",
                        "Below 3.4 V a Li-ion battery has little charge left. Check that it is"
                        " charging.", evidence=evidence, heuristic=True, basis=basis)]
    if volts > BATT_HIGH_V:
        return [finding("battery", "check", "Battery voltage higher than a Li-ion cell",
                        "Above 4.3 V is more than a full Li-ion cell holds. It may be a different"
                        " battery type, a charger fault, or a wrong voltage multiplier.",
                        evidence=evidence, heuristic=True, basis=basis)]
    return [finding("battery", "fine", "Battery voltage normal", "The supply voltage is normal.",
                    evidence=evidence, heuristic=True, basis=basis)]


def clock(s: Snapshot) -> list[Finding]:
    skew = s.get("server_time_skew_s")
    if skew is None:
        return [finding("clock", "unknown", "Clock not compared",
                        "The login reply had no repeater time to compare with.",
                        basis="login push")]
    skew = float(skew)
    evidence = [f"repeater clock is {fmt_num(abs(skew), 0)} s "
                f"{'ahead of' if skew > 0 else 'behind'} Advisor's"]
    basis = "MyMesh.cpp:436 neighbour ages use the repeater clock"
    if abs(skew) > CLOCK_SKEW_S:
        return [finding(
            "clock", "check", "Repeater clock is off",
            "The repeater's clock is more than 5 minutes out. Neighbour ages, adverts and the"
            " replay protection on logins all use it. `clock sync` sets it from the time on"
            " the device you send the command from.",
            evidence=evidence, commands=["clock sync"], basis=basis)]
    return [finding("clock", "fine", "Repeater clock is right",
                    "The repeater's clock is within 5 minutes.", evidence=evidence, basis=basis)]


def firmware(s: Snapshot) -> list[Finding]:
    v = fw_version(s)
    text = (s.get("firmware") or {}).get("text")
    evidence = [f"version text: {clean_text(text)}"] if text else []
    if v is None:
        return [finding("firmware", "unknown", "Firmware version unknown",
                        "Advisor could not read the firmware version, so version-specific"
                        " checks assumed the newest firmware.", evidence=evidence,
                        basis="owner info / ver")]
    title_v = fmt_version(v)
    notes: list[str] = []
    if v < (1, 12, 0):
        notes.append("This firmware does not count packets that failed to decode, so the"
                     " decode-error check could not run.")
    if fw_before(s, DUPS_SATURATE_SINCE) and field_values(s, "flood_dups"):
        notes.append("Before 1.19.0 the duplicate counters wrap round at 65536, so"
                     " flood-echo figures are skipped once that many floods have arrived.")
    if v < (1, 14, 0):
        return [finding(
            "firmware", "check", f"Older firmware ({title_v})",
            "Older firmware: no loop detection or multi-byte path hashes, both of which reduce"
            " wasted airtime on busy meshes. Advisor does not look up newer versions online. "
            + " ".join(notes), evidence=evidence, basis="loop.detect and path.hash.mode in 1.14.0")]
    return [finding("firmware", "fine", f"Firmware {title_v}",
                    " ".join(notes) or "This firmware has the features Advisor checks for.",
                    evidence=evidence, basis="CLI_READS version gates")]
