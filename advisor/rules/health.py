"""Rules on the review itself and the repeater's housekeeping: data, battery, clock, firmware."""

from __future__ import annotations

import datetime
import re
import time
from typing import Optional

from ..contracts import DUPS_SATURATE_SINCE, Finding, Snapshot
from .common import (
    clean_text, dict_rows, field_values, finding, fmt_num, fmt_version, fw_before, fw_version,
    last_field, num, settings_missing, source_data, source_tag,
)

BATT_NO_READING_V = 2.5      # heuristic: at or below this there is no battery on the ADC
BATT_PROBLEM_V = 3.0         # heuristic
BATT_LOW_V = 3.4             # heuristic: Li-ion nearly empty
BATT_HIGH_V = 4.3            # heuristic: above a full Li-ion cell
CLOCK_SKEW_S = 300

BATT_TREND_MIN_S = 3 * 86400       # CoreScope battery history needed for a trend
BATT_NIGHT_HOURS = (0, 6)          # local 00:00-06:00: no sun, the overnight low
BATT_TREND_MIN_NIGHTS = 3
BATT_FALL_V_PER_DAY = 0.05         # heuristic
CLOCK_DRIFT_S_PER_DAY = 60
HISTORY_MAX = 400
_T_MAX = 4_102_444_800.0           # 2100-01-01: later timestamps are not real samples
TITLE_MAX = 80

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
    lost = settings_missing(s)
    if lost:
        title = "Couldn't read: " + ", ".join(lost)
        if len(title) > TITLE_MAX:
            title = f"Couldn't read {len(lost)} settings"
        out.append(finding("data", "unknown", title,
                           "The repeater did not answer these settings reads, so the checks"
                           " that need them could not run.",
                           evidence=[f"setting: {k}" for k in lost], basis="no reply"))
    if not out:
        out.append(finding("data", "fine", "Everything was read",
                           "Every part of the review came back.", basis="collect"))
    return out


def battery(s: Snapshot) -> list[Finding]:
    return _with_context(_battery(s), _battery_trend(s))


def clock(s: Snapshot) -> list[Finding]:
    return _with_context(_clock(s), _clock_drift(s))


def _with_context(found: list[Finding], extra: Optional[Finding]) -> list[Finding]:
    """Add a CoreScope-based check to the repeater's own finding: it replaces a lone `fine`
    (keeping that finding's evidence first), and sits beside anything else."""
    if extra is None:
        return found
    if len(found) == 1 and found[0]["severity"] == "fine":
        extra["evidence"] = found[0]["evidence"] + extra["evidence"]
        extra["sources"] = ["repeater", "corescope"]  # type: ignore[typeddict-unknown-key]
        return [extra]
    return found + [extra]


def _history(s: Snapshot, key: str, value: str, lo: float, hi: float) -> list[tuple]:
    cs = source_data(s, "corescope")
    if cs is None:
        return []
    pts = []
    for r in dict_rows(cs.get(key), HISTORY_MAX):
        t, v = num(r.get("t"), 0, _T_MAX), num(r.get(value), lo, hi)
        if t is not None and v is not None:
            pts.append((t, v))
    return sorted(pts)


def _slope(xs: list[float], ys: list[float]) -> float:
    """Least-squares slope of ys on xs (xs not all equal)."""
    mx, my = sum(xs) / len(xs), sum(ys) / len(ys)
    return (sum((x - mx) * (y - my) for x, y in zip(xs, ys))
            / sum((x - mx) ** 2 for x in xs))


def _battery_trend(s: Snapshot) -> Optional[Finding]:
    """CoreScope battery history: the overnight minimum falling ≥ 0.05 V a day over 3 days."""
    pts = _history(s, "battery", "mv", 1000, 10000)
    if len(pts) < 2 or pts[-1][0] - pts[0][0] < BATT_TREND_MIN_S:
        return None
    nights: dict[int, float] = {}
    for t, mv in pts:
        lt = time.localtime(t)
        if BATT_NIGHT_HOURS[0] <= lt.tm_hour < BATT_NIGHT_HOURS[1]:
            day = datetime.date(lt.tm_year, lt.tm_mon, lt.tm_mday).toordinal()
            nights[day] = min(nights.get(day, mv), mv)
    if len(nights) < BATT_TREND_MIN_NIGHTS:
        return None
    days = sorted(nights)
    lows = [nights[d] / 1000.0 for d in days]
    slope = _slope([float(d) for d in days], lows)
    if slope > -BATT_FALL_V_PER_DAY + 1e-9:
        return None
    return finding(
        "battery", "check", "Battery isn't keeping up overnight",
        "The lowest voltage each night keeps falling, so the battery ends each night emptier"
        " than the one before: the day's charge doesn't cover what the repeater uses. Check the"
        " solar panel (dirt, shade, winter sun), the charger and the cable.",
        evidence=[f"overnight low: {fmt_num(lows[0], 2)} V → {fmt_num(lows[-1], 2)} V over"
                  f" {len(lows)} nights, {fmt_num(slope, 3)} V a day"
                  f" {source_tag(s, 'corescope')}"],
        sources=["corescope"], heuristic=True,
        basis="rule of thumb: overnight minimum falling 0.05 V a day over 3 days")


def _clock_drift(s: Snapshot) -> Optional[Finding]:
    cs = source_data(s, "corescope")
    clk = cs.get("clock") if cs else None
    drift = num(clk.get("drift_s_per_day"), -1e7, 1e7) if isinstance(clk, dict) else None
    if drift is None or abs(drift) <= CLOCK_DRIFT_S_PER_DAY:
        return None
    return finding(
        "clock", "check", "Clock drifts",
        f"Its clock gains or loses about {fmt_num(abs(drift), 0)} s a day by the times on"
        " packets others hear from it. `clock sync` sets it right for now, but it will drift"
        " off again, so sync it now and then.",
        evidence=[f"clock drift: {fmt_num(drift, 1)} s a day {source_tag(s, 'corescope')}"],
        commands=["clock sync"], sources=["corescope"],
        basis="MyMesh.cpp:436 neighbour ages use the repeater clock")


def _battery(s: Snapshot) -> list[Finding]:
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


def _clock(s: Snapshot) -> list[Finding]:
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
