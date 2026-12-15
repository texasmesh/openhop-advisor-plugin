"""Shared helpers for the rules: finding builder, number formatting, radio maths, rates.

Everything here is pure. Thresholds live in the rule modules next to the rule that uses them;
the facts here (thermal reference, SF decode limits, band limits) are cited where defined.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from typing import Any, Iterable, Optional

from ..contracts import Finding, Snapshot, Version

# Thermal noise floor + 6 dB receiver noise figure: −174 dBm/Hz + 10·log10(bw_hz) + 6.
NOISE_FIGURE_DB = 6.0

# Lowest SNR each spreading factor decodes (RadioLibWrappers.cpp:227 snr_threshold).
SF_LIMIT: dict[int, float] = {7: -7.5, 8: -10.0, 9: -12.5, 10: -15.0, 11: -17.5, 12: -20.0}

RECENT_S = 172800                      # a neighbour heard within 48 h counts as "recent"
WINDOW_MIN_S = 59                      # shorter windows fall back to since-boot totals

MODE_WINDOW = "window"
MODE_BOOT = "since boot"


def finding(rule_id: str, severity: str, title: str, meaning: str, *,
            evidence: Iterable[str] = (), commands: Iterable[str] = (),
            heuristic: bool = False, basis: str = "") -> Finding:
    return {
        "id": rule_id, "severity": severity, "title": title, "meaning": meaning,
        "evidence": list(evidence), "commands": list(commands),
        "heuristic": heuristic, "basis": basis,
    }


def fmt_num(x: float, decimals: int = 3) -> str:
    """A number for a command or evidence: at most ``decimals`` places, no trailing zeros."""
    text = f"{round(float(x), decimals):.{decimals}f}"
    if "." in text:
        text = text.rstrip("0").rstrip(".")
    return "0" if text in ("-0", "") else text


def fmt_pct(share: float) -> str:
    return f"{share * 100:.1f} %"


def fmt_version(v: Optional[Version]) -> str:
    return ".".join(str(int(p)) for p in v) if v else "unknown"


_CTRL = re.compile(r"[\x00-\x1f\x7f-\x9f‎‏‪-‮⁦-⁩]")


_VERSION_TEXT = re.compile(r"[^A-Za-z0-9 ._+()/-]")


def clean_text(text: Any, limit: int = 32) -> str:
    """Defence in depth for remote version text shown in evidence (never titles/commands):
    controls removed, then only characters a version string uses, capped."""
    return _VERSION_TEXT.sub("", _CTRL.sub("", str(text)))[:limit]


# ----------------------------------------------------------------------------------------
# Snapshot access
# ----------------------------------------------------------------------------------------

def fw_version(s: Snapshot) -> Optional[Version]:
    v = (s.get("firmware") or {}).get("version")
    return tuple(v) if v else None  # type: ignore[return-value]


def fw_before(s: Snapshot, v: Version) -> Optional[bool]:
    """True/False when the firmware version is known, None when it isn't."""
    have = fw_version(s)
    return None if have is None else have < v


def is_admin(s: Snapshot) -> bool:
    return s.get("role") == "admin"


def settings_read(s: Snapshot) -> bool:
    """Admin settings rules run only when logged in as admin and at least one setting came back."""
    settings = s.get("settings") or {}
    return is_admin(s) and any(v is not None for v in settings.values())


def setting(s: Snapshot, key: str) -> Any:
    return (s.get("settings") or {}).get(key)


def as_bool(value: Any) -> Optional[bool]:
    """An on/off setting as a bool (None stays None)."""
    if value is None:
        return None
    if isinstance(value, str):
        return value.strip().lower() in ("on", "true", "1")
    return bool(value)


def radio_tuple(value: Any) -> Optional[tuple[float, float, int, int]]:
    """A radio setting as (freq_mhz, bw_khz, sf, cr), from a Radio dict or a 4-sequence."""
    if value is None:
        return None
    try:
        if isinstance(value, dict):
            return (float(value["freq_mhz"]), float(value["bw_khz"]),
                    int(value["sf"]), int(value["cr"]))
        f, bw, sf, cr = value
        return float(f), float(bw), int(sf), int(cr)
    except (KeyError, TypeError, ValueError):
        return None


def mesh_radio(s: Snapshot) -> Optional[tuple[float, float, int, int]]:
    """The mesh's radio (our companion's), else the repeater's saved radio."""
    return radio_tuple(s.get("ours")) or radio_tuple(setting(s, "radio"))


def samples(s: Snapshot) -> list[dict]:
    return [x for x in (s.get("status") or []) if isinstance(x.get("fields"), dict)]


def field_values(s: Snapshot, name: str) -> list[int]:
    return [x["fields"][name] for x in samples(s) if x["fields"].get(name) is not None]


def last_field(s: Snapshot, name: str) -> Optional[int]:
    vals = field_values(s, name)
    return vals[-1] if vals else None


def recent_neighbours(s: Snapshot) -> Optional[list[dict]]:
    nb = s.get("neighbours")
    if nb is None:
        return None
    return [r for r in nb.get("rows") or [] if r.get("heard_secs_ago") is not None
            and r["heard_secs_ago"] <= RECENT_S]


# ----------------------------------------------------------------------------------------
# Radio maths
# ----------------------------------------------------------------------------------------

def thermal_ref(bw_khz: float) -> float:
    """Expected noise floor in dBm: −174 + 10·log10(bw_hz) + 6 (−120.0 at 62.5 kHz)."""
    return -174.0 + 10.0 * math.log10(bw_khz * 1000.0) + NOISE_FIGURE_DB


def band_limit(freq_mhz: Optional[float]) -> Optional[float]:
    """EU 868 duty-cycle limit in percent for the sub-band holding freq_mhz, else None."""
    if freq_mhz is None:
        return None
    if 869.40 <= freq_mhz <= 869.65:
        return 10.0
    if 863.0 <= freq_mhz <= 870.0:
        return 1.0
    return None


def wilson_lower(errors: int, n: int, z: float = 1.96) -> float:
    """Wilson score 95 % lower bound for errors/n (0 when n is 0)."""
    if n <= 0:
        return 0.0
    p = errors / n
    z2 = z * z
    centre = p + z2 / (2 * n)
    spread = z * math.sqrt(p * (1 - p) / n + z2 / (4 * n * n))
    return max(0.0, (centre - spread) / (1 + z2 / n))


def aloha_loss(rx_share: float) -> float:
    """Unslotted ALOHA collision probability for a channel busy rx_share of the time."""
    return 1.0 - math.exp(-2.0 * rx_share)


# ----------------------------------------------------------------------------------------
# Rates
# ----------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Rate:
    value: float        # counter delta (window) or total (since boot)
    elapsed: float      # seconds the value covers
    mode: str           # MODE_WINDOW or MODE_BOOT

    @property
    def share(self) -> float:
        return self.value / self.elapsed

    @property
    def precision(self) -> float:
        """Airtime counters are whole seconds: a share is good to ±1/elapsed."""
        return 1.0 / self.elapsed

    def label(self) -> str:
        if self.mode == MODE_WINDOW:
            return f"over the {fmt_num(self.elapsed, 0)} s review window"
        return f"since boot ({fmt_num(self.elapsed, 0)} s up)"


def _window(s: Snapshot) -> Optional[tuple[dict, dict, float]]:
    """(first fields, last fields, seconds) when a window delta is allowed at all."""
    ss = samples(s)
    if len(ss) < 2:
        return None
    first, last = ss[0], ss[-1]
    elapsed = float(last["t"]) - float(first["t"])
    up0, up1 = first["fields"].get("uptime_s"), last["fields"].get("uptime_s")
    if elapsed < WINDOW_MIN_S or up0 is None or up1 is None or up1 < up0:
        return None
    return first["fields"], last["fields"], elapsed


def _boot(s: Snapshot, names: Iterable[str]) -> Optional[dict[str, Rate]]:
    ss = samples(s)
    if not ss:
        return None
    last = ss[-1]["fields"]
    uptime = last.get("uptime_s")
    if not uptime or any(last.get(n) is None for n in names):
        return None
    return {n: Rate(float(last[n]), float(uptime), MODE_BOOT) for n in names}


def counters(s: Snapshot, names: Iterable[str], base: str) -> Optional[dict[str, Rate]]:
    """Rates for several counters in one mode, chosen by ``base``.

    Window deltas (first → last sample) when the window is ≥ 59 s, uptime didn't go backwards
    and ``base`` advanced (and no other counter went backwards); otherwise since-boot totals over
    uptime_s. None when the fields aren't provided.
    """
    names = list(dict.fromkeys([base, *names]))
    w = _window(s)
    if w is not None:
        first, last, elapsed = w
        if all(first.get(n) is not None and last.get(n) is not None for n in names):
            deltas = {n: last[n] - first[n] for n in names}
            if deltas[base] > 0 and all(d >= 0 for d in deltas.values()):
                return {n: Rate(float(d), elapsed, MODE_WINDOW) for n, d in deltas.items()}
    return _boot(s, names)


def rates(s: Snapshot) -> dict[str, Rate]:
    """Per-field rate for every counter field, each judged on its own."""
    out: dict[str, Rate] = {}
    for name in ("recv", "sent", "tx_air_s", "rx_air_s", "sent_flood", "sent_direct",
                 "recv_flood", "recv_direct", "recv_errors", "flood_dups", "direct_dups"):
        r = counters(s, [name], name)
        if r is not None:
            out[name] = r[name]
    return out


def share_evidence(what: str, r: Rate) -> str:
    return (f"{what}: {fmt_num(r.value, 0)} s {r.label()} = {fmt_pct(r.share)} "
            f"(± {fmt_pct(r.precision)}, the counter counts whole seconds)")
