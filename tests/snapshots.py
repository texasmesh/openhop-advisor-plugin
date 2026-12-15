"""Snapshot builders for the rules tests.

`make_snapshot()` is a healthy admin review of a firmware 1.19.0 repeater on the EU narrow
preset (869.618 MHz, 62.5 kHz, SF8, CR8): run_rules finds nothing to change. Keyword arguments
replace top-level snapshot keys; `samples()` builds a status list from field overrides.

One departure from firmware defaults: af is 9.0, not 1.0. 869.618 MHz is in the 869.40-869.65
sub-band with a 10 % duty-cycle limit, and af 1.0 allows 50 %, which the duty-cycle rule
rightly reports.
"""

from __future__ import annotations

import copy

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


def make_snapshot(**overrides) -> dict:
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
    }
    snap.update(copy.deepcopy(overrides))
    return snap


def with_settings(**kv) -> dict:
    """SETTINGS with replacements; dotted keys use underscores (flood_max -> flood.max)."""
    out = copy.deepcopy(SETTINGS)
    for k, v in kv.items():
        key = k if k in out else k.replace("_", ".")
        out[key] = v
    return out
