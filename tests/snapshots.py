"""Snapshot builders for the rules tests.

`make_snapshot()` is a healthy admin review of a firmware 1.19.0 repeater on the EU narrow
preset (869.618 MHz, 62.5 kHz, SF8, CR8): run_rules finds nothing to change. Keyword arguments
replace top-level snapshot keys; `samples()` builds a status list from field overrides.

One departure from firmware defaults: af is 9.0, not 1.0. 869.618 MHz is in the 869.40-869.65
sub-band with a 10 % duty-cycle limit, and af 1.0 allows 50 %, which the duty-cycle rule
rightly reports.

Context (Revision 3): `make_snapshot()` has no "context" (both sources off) unless given one.
`context(meshlens=..., corescope=...)` builds it; `meshlens_ctx()` and `corescope_ctx()` are a
realistic, healthy Mesh Lens and CoreScope picture of the same repeater, under which every
context rule reports fine.
"""

from __future__ import annotations

import copy
import math

TARGET_PUBKEY = "7f" + "0123456789abcdef" * 3 + "0123456789abcd"
T0 = 1_765_800_000.0
WINDOW = 300

FIRST: dict = {
    "batt_mv": 4000, "tx_queue": 0, "noise_floor": -115, "last_rssi": -100,
    "recv": 10_000, "sent": 3_000, "tx_air_s": 1_000, "uptime_s": 86_400,
    "sent_flood": 2_000, "sent_direct": 1_000, "recv_flood": 8_000, "recv_direct": 2_000,
    "err_flags": 0, "last_snr_x4": 20, "direct_dups": 100, "flood_dups": 4_000,
    "rx_air_s": 5_000, "recv_errors": 300,
}
# Over the 300 s window: 500 good + 20 bad receptions, 30 s receiving (10 %), 10 s sending,
# 400 flood receptions of which 150 duplicates (each flood heard 1.6 times).
DELTA: dict = {
    "recv": 500, "recv_errors": 20, "sent": 100, "tx_air_s": 10, "rx_air_s": 30,
    "uptime_s": WINDOW, "recv_flood": 400, "flood_dups": 150, "recv_direct": 100,
    "sent_flood": 80, "sent_direct": 20,
}

SETTINGS: dict = {
    "ver": "v1.19.0", "radio": {"freq_mhz": 869.618, "bw_khz": 62.5, "sf": 8, "cr": 8},
    "tx": 14, "repeat": True, "txdelay": 0.5, "direct.txdelay": 0.3, "rxdelay": 0.0,
    "af": 9.0, "advert.interval": 0, "flood.max": 64, "flood.advert.interval": 47,
    "int.thresh": 0, "agc.reset.interval": 0, "multi.acks": 0, "loop.detect": "minimal",
    "path.hash.mode": 0, "radio.rxgain": True, "flood.max.unscoped": 64,
    "flood.max.advert": 8, "cad": False,
}

NEIGHBOURS: list = [
    {"prefix": "a1b2c3d4e5f6", "heard_secs_ago": 60, "snr_db": 8.0},
    {"prefix": "b2c3d4e5f6a1", "heard_secs_ago": 600, "snr_db": 5.0},
    {"prefix": "c3d4e5f6a1b2", "heard_secs_ago": 3_600, "snr_db": 3.0},
    {"prefix": "d4e5f6a1b2c3", "heard_secs_ago": 40_000, "snr_db": 1.0},
    {"prefix": "e5f6a1b2c3d4", "heard_secs_ago": 86_400, "snr_db": -2.0},
]


def samples(first: dict | None = None, last: dict | None = None, *, window: float = WINDOW,
            count: int = 2) -> list[dict]:
    """Status samples from FIRST/FIRST+DELTA with per-sample field overrides."""
    f0 = {**FIRST, **(first or {})}
    f1 = {k: (v + DELTA.get(k, 0) if isinstance(v, int) else v) for k, v in FIRST.items()}
    f1.update(last or {})
    if count == 1:
        return [{"t": T0, "fields": f1}]
    return [{"t": T0, "fields": f0}, {"t": T0 + window, "fields": f1}]


def neighbours(rows: list | None = None, total: int | None = None) -> dict:
    rows = copy.deepcopy(NEIGHBOURS if rows is None else rows)
    return {"total": len(rows) if total is None else total, "rows": rows}


def make_snapshot(context: dict | None = None, settings_missing: list | None = None,
                  **overrides) -> dict:
    snap = {
        "schema": 1,
        "taken_at": T0 + WINDOW,
        "window_s": WINDOW,
        "role": "admin",
        "target": {"pubkey": TARGET_PUBKEY, "name": "Hilltop"},
        "advisor_key": "ab" * 32,
        "ours": {"freq_mhz": 869.618, "bw_khz": 62.5, "sf": 8, "cr": 8},
        "firmware": {"text": "v1.19.0-abcdef", "version": (1, 19, 0), "level": 1},
        "owner": {"name": "Hilltop", "info": "ops@example"},
        "telemetry": {"voltage": 4.0, "mcu_temp_c": 21.5},
        "server_time_skew_s": 2.0,
        "neighbours": neighbours(),
        "status": samples(),
        "settings": copy.deepcopy(SETTINGS),
        "missing": [],
        "settings_missing": list(settings_missing or []),
    }
    if context is not None:
        snap["context"] = context
    snap.update(copy.deepcopy(overrides))
    return snap


def with_settings(**kv) -> dict:
    """SETTINGS with replacements; dotted keys use underscores (flood_max -> flood.max)."""
    out = copy.deepcopy(SETTINGS)
    for k, v in kv.items():
        key = k if k in out else k.replace("_", ".")
        out[key] = v
    return out


# --------------------------------------------------------------------------------------
# Context sources (Revision 3)
# --------------------------------------------------------------------------------------

HERE = (51.5000, -0.1000)               # the target's position in Mesh Lens
INSTANCE = "scope.txme.sh"
DAY = 86400.0


def offset(km_north: float, km_east: float = 0.0, origin: tuple = HERE) -> tuple:
    """A position km_north / km_east of origin (small distances)."""
    lat = origin[0] + km_north / 111.195
    lon = origin[1] + km_east / (111.195 * math.cos(math.radians(origin[0])))
    return lat, lon


def ml_node(pos: tuple, name: str = "Node", *, first_seen: float | None = T0 - 30 * DAY,
            last_seen: float | None = T0, advert_count: int | None = 50,
            type: str = "Repeater") -> dict:
    return {"name": name, "type": type, "lat": pos[0], "lon": pos[1],
            "first_seen": first_seen, "last_seen": last_seen, "advert_count": advert_count}


def collider(n: int, name: str = "Clash", *, i: int = 0, active: bool = True) -> dict:
    """A Mesh Lens collision entry sharing the target's first n bytes."""
    tail = f"{0xc0 + i:02x}" + "e" * 62
    return {"pubkey": (TARGET_PUBKEY[:2 * n] + tail)[:64], "name": name, "active": active}


def meshlens_ctx(target: dict | None | str = "default", collisions: dict | None = None,
                 nodes: dict | None = None) -> dict:
    """Mesh Lens: the target placed at HERE, last heard just before the review; the five
    default neighbours as positioned repeaters 3, 6, 9, 12 and 15 km away; no collisions."""
    if target == "default":
        target = ml_node(HERE, "Hilltop", last_seen=T0)
    if nodes is None:
        nodes = {row["prefix"]: ml_node(offset(3.0 * (i + 1)), f"N{i}")
                 for i, row in enumerate(NEIGHBOURS)}
    return {"target": target,
            "collisions": {"1": [], "2": [], "3": []} if collisions is None else collisions,
            "nodes": nodes}


def _hourly(days: int, value) -> list[dict]:
    """One sample an hour for ``days`` days before T0, value(t) at each."""
    start = T0 - days * DAY
    return [{"t": start + h * 3600.0, **value(start + h * 3600.0)} for h in range(days * 24)]


def corescope_ctx(**overrides) -> dict:
    """CoreScope: three neighbours also observe the target at about the SNR it hears them;
    a steady week of noise, battery and clock; heard-by trend flat."""
    ctx = {
        "instance": INSTANCE,
        "observers": [{"prefix": r["prefix"], "name": f"N{i}", "snr_db": r["snr_db"] + 1.0}
                      for i, r in enumerate(NEIGHBOURS[:3])],
        "neighbours": [{"prefix": r["prefix"], "name": f"N{i}", "count": 40,
                        "avg_snr_db": r["snr_db"], "distance_km": 3.0 * (i + 1)}
                       for i, r in enumerate(NEIGHBOURS)],
        "links": {"bidirectional": 4, "total": 5},
        "heard_trend": {"recent_median_snr_db": -2.0, "earlier_median_snr_db": -2.5,
                        "count": 120},
        "noise_history": _hourly(7, lambda t: {"dbm": -115.0 + (int(t) // 3600) % 2}),
        "battery": _hourly(7, lambda t: {"mv": 3950}),
        "clock": {"median_skew_s": 1.0, "drift_s_per_day": 2.0},
        "relay": {"count_24h": 300, "observers": 6},
        "heard_by": None,           # per-observer analytics medians: tests opt in
    }
    ctx.update(copy.deepcopy(overrides))
    return ctx


def context(meshlens: dict | None = None, corescope: dict | None = None, *,
            meshlens_state: str | None = None, corescope_state: str | None = None,
            corescope_detail: str | None = None) -> dict:
    """Snapshot["context"]: a source given data is "used", otherwise "off" (or the state given)."""
    ml_state = meshlens_state or ("used" if meshlens is not None else "off")
    cs_state = corescope_state or ("used" if corescope is not None else "off")
    return {
        "sources": {
            "meshlens": {"state": ml_state, "detail": None, "updated_at": T0, "instance": None},
            "corescope": {"state": cs_state, "detail": corescope_detail, "updated_at": T0,
                          "instance": INSTANCE},
        },
        "meshlens": copy.deepcopy(meshlens),
        "corescope": copy.deepcopy(corescope),
    }
