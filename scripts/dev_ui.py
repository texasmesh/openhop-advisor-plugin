#!/usr/bin/env python3
"""Serve ui/ with a fake openHop behind it, to work on the page without a repeater.

    python3 scripts/dev_ui.py [--port 8765] [--companion] [--scenario k=v ...]
    open http://127.0.0.1:8765/

Fakes, with the shapes the page expects (see the frontend ticket and docs/DESIGN.md):
  GET  /api/identities, POST /api/create_identity, DELETE /api/delete_identity, GET /api/stats
  GET  /api/adverts_by_contact_type   (two repeaters called "Hilltop", a long name, a bidi name, \
~80 rows)
  POST /api/companion/login           password "admin" -> admin, "" -> guest, "ro" -> read-only, \
else fails
  GET/POST /api/plugins/settings, GET /api/plugins/runtime   (the _cmd mailbox and a scripted \
review)

Scenario switches (also settable live: GET /_dev/set?key=value, GET /_dev/reset):
  companion=1      start with an Advisor companion already connected
  bind=0.0.0.0     bind address openHop reports for companions created from now on (A4 test)
  adverts=ok|empty|error|slow
  auth=1           every /api/ call answers 401
  service=down     runtime.json is empty (service not running)
  ledger=0         start with an empty revocation ledger (default: one entry of each status)
  cap=1            prepare fails: too many repeaters awaiting access removal
  damaged=1        prepare fails: the access list file is damaged
  mismatch=1       prepare echoes a different pubkey (A5 abort test)
  limit=1          the hourly review limit is used up
  restart=1        create_identity answers "restart required"
  delfail=1        delete_identity fails
  speed=14         seconds a scripted review takes

Local development only: binds 127.0.0.1, never logs request bodies (the login carries a password).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import string
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

ROOT = Path(__file__).resolve().parents[1]
UI = (ROOT / "ui").resolve()
TYPES = {
    ".html": "text/html; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".json": "application/json",
    ".png": "image/png",
    ".ttf": "font/ttf",
    ".txt": "text/plain; charset=utf-8",
}
LOCK = threading.RLock()


def key(seed: str) -> str:
    return hashlib.sha256(seed.encode()).hexdigest()


HILL_A, HILL_B, RIDGE, HARBOUR = key("hilltop-a"), key("hilltop-b"), key("ridge"), key("harbour")
DEFAULT_SCENARIO = {
    "companion": "0", "bind": "127.0.0.1", "adverts": "ok", "auth": "0",
    "service": "up", "ledger": "1", "mismatch": "0", "limit": "0", "cap": "0", "damaged": "0",
    "restart": "0", "delfail": "0", "speed": "14",
}


def ledger_entry(pk: str, name: str, status: str, now: float, **kw) -> dict:
    e = {
        "pubkey": pk, "name": name, "since": now - 5 * 3600, "advisor_key": key("advisor"),
        "status": status, "last_error": None, "last_try": now - 120, "next_try": now + 600,
        "tries": 2,
    }
    e.update(kw)
    return e


def ledger_fixture(now: float) -> list[dict]:
    """One entry of each status, as the service reports them."""
    return [
        ledger_entry(RIDGE, "Ridge Top", "pending", now),
        ledger_entry(key("valley"), "Valley Node", "still_admin", now,
                     last_error="The repeater still lists Advisor as admin"),
        ledger_entry(key("quarry"), "Quarry", "unconfirmed", now,
                     last_error="The check login got no reply", next_try=None),
        ledger_entry(key("old-key"), "Old Mill", "key_changed", now,
                     advisor_key=key("older-advisor")),
        ledger_entry(key("lost"), "Lost Key Hut", "unconfirmed", now,
                     advisor_key=None, next_try=None),
    ]


def rid(t: float) -> str:
    chars = string.ascii_lowercase + string.digits
    return "r-%13d-%s" % (int(t * 1000), "".join(random.choices(chars, k=6)))


# ---------------------------------------------------------------------------------- reports
def findings_for(role: str) -> list[dict]:
    f = []
    if role == "admin":
        f += [
            {
                "id": "repeat",
                "severity": "problem",
                "title": "Forwarding is off",
                "meaning": (
                    "This repeater hears packets but doesn't pass them on, so it isn't "
                    "relaying anything for the mesh."
                ),
                "evidence": ["get repeat → off"],
                "commands": ["set repeat on"],
                "heuristic": False,
                "basis": "firmware: MyMesh.cpp:412 (allowPacketForward)",
            },
            {
                "id": "rxdelay",
                "severity": "problem",
                "title": "Receive delay is inverted",
                "meaning": (
                    "A receive delay between 0 and 1 holds back the strongest packets instead "
                    "of the weakest, which is the opposite of what it's for."
                ),
                "evidence": ["get rxdelay → 0.5"],
                "commands": ["set rxdelay 0"],
                "heuristic": False,
                "basis": "firmware: Mesh.cpp:96 (calcRxDelay)",
            },
        ]
    f += [
        {
            "id": "channel-load",
            "severity": "problem",
            "title": "The channel is busy more than half the time",
            "meaning": (
                "The repeater spends over 50 % of its time receiving. Packets collide often "
                "at this load, so messages get lost and retried."
            ),
            "evidence": [
                "Receiving 54 % of the 5-minute window (±0.3 %)",
                "Expected loss from collisions (unslotted ALOHA): about 66 %",
                "Each flood arrives 3.4 times on average",
            ],
            "commands": [],
            "heuristic": True,
            "basis": "rule of thumb: above 50 % receive share, collisions dominate",
        },
        {
            "id": "err-flags",
            "severity": "check",
            "title": "It sent on a busy channel after waiting 4 s",
            "meaning": (
                "The channel stayed busy so long that the repeater gave up waiting and "
                "transmitted anyway. That usually means heavy traffic or a noisy site."
            ),
            "evidence": [
                "err_flags = 2 (CAD timeout)",
                "Flags stay set until 'clear stats' or a reboot",
            ],
            "commands": ["clear stats"],
            "heuristic": False,
            "basis": "firmware: Dispatcher.cpp:180 (ERR_EVENT_CAD_TIMEOUT)",
        },
        {
            "id": "neighbours",
            "severity": "check",
            "title": "Only 2 neighbour repeaters heard in 48 h",
            "meaning": (
                "With fewer than 3 neighbours, one link going down can cut this repeater off "
                "from the rest of the mesh."
            ),
            "evidence": [
                "Neighbour table: 2 recent of 4 total",
                "Strongest: a1b2c3 at 9.5 dB SNR, heard 12 min ago",
            ],
            "commands": ["discover.neighbors"],
            "heuristic": True,
            "basis": "rule of thumb: 3 or more independent links",
        },
    ]
    if role == "admin":
        f += [
            {
                "id": "txdelay",
                "severity": "check",
                "title": "Transmit delay is 0",
                "meaning": (
                    "With no random delay, repeaters that hear the same packet retransmit at "
                    "the same moment and collide."
                ),
                "evidence": ["get txdelay → 0"],
                "commands": ["set txdelay 0.5"],
                "heuristic": False,
                "basis": "firmware: MyMesh.cpp:88 (default 0.5)",
            },
            {
                "id": "duty-cycle",
                "severity": "check",
                "title": "Airtime budget is above the 10 % band limit",
                "meaning": (
                    "On 869.525 MHz the legal duty cycle is 10 %. With airtime factor 5 the "
                    "repeater may transmit up to 16.7 % of the time."
                ),
                "evidence": [
                    "get radio → 869.525,250,11,5",
                    "get af → 5",
                    "Budget 100/(1+5) = 16.7 %",
                ],
                "commands": ["set af 9"],
                "heuristic": False,
                "basis": "ETSI EN 300 220 band P (869.40-869.65 MHz): 10 %",
            },
        ]
    else:
        f.append({
            "id": "permissions",
            "severity": "unknown",
            "title": "Settings not checked (log in as admin)",
            "meaning": (
                "A guest login can read status, neighbours and telemetry, but not the "
                "settings. Tick 'Also check settings' next time to include them."
            ),
            "evidence": [],
            "commands": [],
            "heuristic": False,
            "basis": "firmware: MyMesh.cpp:147 (CLI needs admin)",
        })
    f += [
        {
            "id": "battery",
            "severity": "unknown",
            "title": "No battery reading",
            "meaning": (
                "The repeater reported 0 V. It may run from mains power, or have no voltage "
                "sensor."
            ),
            "evidence": ["Telemetry channel 1 voltage: 0.00 V"],
            "commands": [],
            "heuristic": False,
            "basis": "firmware: sensors/EnvironmentSensorManager.cpp:61",
        },
        {
            "id": "noise-floor",
            "severity": "fine",
            "title": "Noise floor is normal",
            "meaning": (
                "The background noise is close to what the radio itself produces, so weak "
                "signals get through."
            ),
            "evidence": [
                "−108 dBm (reference −114 dBm at 250 kHz)",
                "Steady across 5 samples (±1 dB)",
            ],
            "commands": [],
            "heuristic": True,
            "basis": "rule of thumb: within 10 dB of thermal + 6 dB noise figure",
        },
        {
            "id": "decode-errors",
            "severity": "fine",
            "title": "Few damaged packets",
            "meaning": "Under 2 % of received packets failed to decode.",
            "evidence": ["31 errors in 2 140 receptions (95 % lower bound 1.0 %)"],
            "commands": [],
            "heuristic": True,
            "basis": "rule of thumb: lower bound under 15 %",
        },
        {
            "id": "tx-queue",
            "severity": "fine",
            "title": "Transmit queue stays short",
            "meaning": "Packets don't pile up waiting to be sent.",
            "evidence": ["Largest queue seen: 1"],
            "commands": [],
            "heuristic": False,
            "basis": "firmware: Dispatcher.cpp:60",
        },
        {
            "id": "firmware",
            "severity": "fine",
            "title": "Firmware v1.19.0",
            "meaning": "Recent enough for loop detection and the newer flood limits.",
            "evidence": ["ver → v1.19.0 (Build: 12-Nov-2026)"],
            "commands": [],
            "heuristic": False,
            "basis": "firmware release notes",
        },
    ]
    return f


def make_report(pubkey: str, name: str, role: str, t: float, review_id: str,
                previous: dict | None) -> dict:
    f = findings_for(role)
    first = next((x for x in f if x["severity"] == "problem"), None) or next(
        (x for x in f if x["severity"] == "check"), None
    )
    return {
        "review_id": review_id,
        "pubkey": pubkey,
        "name": name,
        "finished_at": t,
        "findings": f,
        "start_here": (
            {"severity": first["severity"], "title": first["title"], "finding_id": first["id"]}
            if first
            else {"severity": "fine", "title": "Nothing to change", "finding_id": None}
        ),
        "summary": {
            "noise_floor_dbm": -108,
            "rx_share": 0.54,
            "tx_share": 0.061,
            "neighbours_recent": 2,
            "firmware": "v1.19.0",
            "uptime_s": 302400 + int(t) % 1000,
            "role": role,
        },
        "previous": previous,
    }


def counts(f: list[dict]) -> dict:
    c = {"problem": 0, "check": 0, "unknown": 0, "fine": 0}
    for x in f:
        c[x["severity"]] += 1
    return c


# ---------------------------------------------------------------------------------- state
def fresh_state(sc: dict) -> dict:
    now = time.time()
    st = {
        "scenario": dict(sc),
        "config": {
            "schema_version": 1,
            "companion": {"name": "", "host": "127.0.0.1", "port": 0},
            "setup": {"retired": [], "remove_failed": []},
        },
        "identities": [{
            "name": "OpenBot",
            "type": "companion",
            "public_key": key("openbot"),
            "settings": {"node_name": "OpenBot", "tcp_port": 5001, "bind_address": "127.0.0.1"},
        }],
        "processed": [], "results": {},
        "review": {"state": "idle", "review_id": None, "pubkey": None, "name": None, "step": None,
                   "progress": 0, "started_at": None, "eta_s": None, "error": None,
                   "report": None},
        "job": None,
        "ledger": ledger_fixture(now) if sc.get("ledger") != "0" else [],
        "pins": {"Ridge Top": RIDGE, "Hilltop": HILL_A},
        "history": {}, "reports": {}, "reviews_at": [], "next_allowed": {}, "prepared": {},
    }
    for pk, name, ages, role in (
        (RIDGE, "Ridge Top", (3 * 86400, 86400), "admin"),
        (HILL_A, "Hilltop", (2 * 86400,), "guest"),
    ):
        prev = None
        for age in ages:
            t = now - age
            r = rid(t)
            rep = make_report(pk, name, role, t, r, prev)
            if prev is None:   # an older review with more trouble: "since last review" shows change
                rep["findings"][-1]["severity"] = "check"
            st["reports"][r] = rep
            st["history"].setdefault(pk, []).insert(0, {
                "review_id": r, "finished_at": t, "window_s": 300, "role": role,
                "fw": "v1.19.0", "counts": counts(rep["findings"]),
            })
            prev = {"review_id": r, "finished_at": t, "counts": counts(rep["findings"])}
    if sc.get("companion") == "1":
        add_identity(st, "Advisor", 5002, "Advisor")
        st["config"]["companion"] = {"name": "Advisor", "host": "127.0.0.1", "port": 5002}
    return st


def add_identity(st: dict, name: str, port: int, node: str) -> dict:
    ident = {
        "name": name,
        "type": "companion",
        "public_key": key("adv-" + name + str(time.time())),
        "settings": {
            "node_name": node,
            "tcp_port": port,
            "bind_address": st["scenario"].get("bind", "127.0.0.1"),
        },
    }
    st["identities"].append(ident)
    return ident


STATE: dict = {}


def advisor_key(st: dict) -> str | None:
    port = st["config"].get("companion", {}).get("port")
    for i in st["identities"]:
        if i["settings"]["tcp_port"] == port:
            return i["public_key"]
    return None


def adverts() -> list[dict]:
    now = time.time()
    rows = [
        {"pubkey": HILL_A, "node_name": "Hilltop", "last_seen": now - 240, "snr": 9.5,
         "rssi": -71, "zero_hop": True},
        # node_name uses a Cyrillic i: a look-alike of "Hilltop"
        {"pubkey": HILL_B, "node_name": "H\u0456lltop", "last_seen": now - 7200, "snr": -3.25,
         "rssi": -112, "zero_hop": False},
        {"pubkey": RIDGE, "node_name": "Ridge Top", "last_seen": now - 900, "snr": 6.0,
         "rssi": -88, "zero_hop": True},
        {"pubkey": HARBOUR, "node_name": "Harbour Light", "last_seen": now - 3 * 3600,
         "snr": 2.25, "rssi": -101, "zero_hop": False},
        {"pubkey": key("valley"), "node_name": "Valley Relay", "last_seen": now - 2 * 86400,
         "snr": -12.5, "rssi": -118, "zero_hop": False},
        {"pubkey": key("long"), "node_name": "Very Long Repeater Name For Test",
         "last_seen": now - 5000, "snr": 1.0, "rssi": -100, "zero_hop": False},
        {"pubkey": key("bidi"), "node_name": "Evil‮Repeater<b>x</b>",
         "last_seen": now - 6000, "snr": None, "rssi": None, "zero_hop": False},
        {"pubkey": key("noname"), "node_name": None, "last_seen": now - 8000, "snr": 0.5,
         "rssi": -105, "zero_hop": False},
        {"pubkey": "not-a-key", "node_name": "Broken row", "last_seen": now, "snr": 1,
         "rssi": -1, "zero_hop": False},
    ]
    for i in range(75):
        rows.append({
            "pubkey": key("n%d" % i),
            "node_name": "Node %02d" % i,
            "last_seen": now - 86400 - i * 1800,
            "snr": round(-10 + i % 20 * 0.75, 2),
            "rssi": -110,
            "zero_hop": i % 7 == 0,
        })
    return rows


# ------------------------------------------------------------------------- the service's side
REVIEW_STEPS = {
    "guest": ["connect", "revoke", "owner", "telemetry", "neighbours", "status", "sampling",
              "analyse"],
    "admin": ["connect", "revoke", "owner", "telemetry", "neighbours", "status", "ver",
              "settings", "sampling", "setperm", "analyse"],
}
ALLOWED_ARGS = {
    "ping": set(),
    "prepare": {"pubkey", "name", "admin"},
    "review": {"pubkey", "window_s", "role", "fw_level"},
    "cancel": set(),
    "history": {"pubkey"},
    "report": {"review_id"},
    "forget": {"pubkey"},
    "forget_all": set(),
    "revoke_retry": set(),
    "ledger_dismiss": {"pubkey"},
}


def run_cmd(st: dict, cmd: dict) -> dict:
    action, args = cmd.get("action"), cmd.get("args") or {}
    if action not in ALLOWED_ARGS:
        return {"ok": False, "error": "unknown action"}
    if set(args) - ALLOWED_ARGS[action]:
        extra = sorted(set(args) - ALLOWED_ARGS[action])
        return {"ok": False, "error": "unexpected args: " + ", ".join(extra)}
    now = time.time()
    if action == "ping":
        return {"ok": True, "result": {"pong": True}}
    if action == "prepare":
        pk = args.get("pubkey", "")
        if len(pk) != 64:
            return {"ok": False, "error": "pubkey must be 64 hex"}
        if not advisor_key(st):
            return {"ok": False, "error": "no companion configured"}
        if st["scenario"].get("cap") == "1":
            return {"ok": False, "error": "too many repeaters awaiting access removal"}
        if st["scenario"].get("damaged") == "1":
            return {"ok": False, "error": "the access list file is damaged"}
        st["prepared"][pk] = now
        if not any(e["pubkey"] == pk for e in st["ledger"]):
            st["ledger"].append(ledger_entry(
                pk, args.get("name", ""), "pending", now, advisor_key=advisor_key(st),
                last_try=None, next_try=now + 30, tries=0,
            ))
        echo = key("someone-else") if st["scenario"].get("mismatch") == "1" else pk
        return {"ok": True, "result": {
            "ready": True, "pubkey": echo, "name": args.get("name", ""),
            "advisor_key": advisor_key(st),
        }}
    if action == "review":
        pk = args.get("pubkey", "")
        if now - st["prepared"].get(pk, 0) > 600:
            return {"ok": False, "error": "not prepared"}
        if st["review"]["state"] in ("preparing", "running"):
            return {"ok": False, "error": "a review is already running"}
        if st["next_allowed"].get(pk, 0) > now:
            return {"ok": False, "error": "this repeater was reviewed less than 10 minutes ago"}
        if args.get("window_s") not in (60, 300, 1800) or args.get("role") not in (
            "guest", "read_only", "read_write", "admin"
        ):
            return {"ok": False, "error": "bad window_s or role"}
        if args["role"] != "admin":   # the review's own login showed no admin access
            st["ledger"] = [e for e in st["ledger"] if e["pubkey"] != pk]
        r = rid(now)
        name = (
            next((a["node_name"] for a in adverts() if a["pubkey"] == pk and a["node_name"]), "")
            or next((n for n, k in st["pins"].items() if k == pk), pk[:8])
        )
        st["job"] = {
            "pubkey": pk, "name": name, "role": args["role"], "window_s": args["window_s"],
            "t0": now, "review_id": r,
        }
        st["review"] = {
            "state": "running", "review_id": r, "pubkey": pk, "name": name, "step": "connect",
            "progress": 0, "started_at": now, "eta_s": args["window_s"] + 40, "error": None,
            "report": None,
        }
        return {"ok": True, "result": {"started": True, "review_id": r}}
    if action == "cancel":
        on = st["review"]["state"] in ("preparing", "running")
        if on:
            st["review"].update(state="cancelled", step=None)
            st["job"] = None
        return {"ok": True, "result": {"cancelled": on}}
    if action == "history":
        return {"ok": True, "result": {"reviews": st["history"].get(args.get("pubkey"), [])[:20]}}
    if action == "report":
        rep = st["reports"].get(args.get("review_id"))
        if rep:
            return {"ok": True, "result": {"report": rep}}
        return {"ok": False, "error": "no such review"}
    if action == "forget":
        pk = args.get("pubkey")
        for r in st["history"].pop(pk, []):
            st["reports"].pop(r["review_id"], None)
        st["pins"] = {n: k for n, k in st["pins"].items() if k != pk}
        return {"ok": True, "result": {"forgotten": True}}
    if action == "forget_all":
        st["history"].clear()
        st["reports"].clear()
        st["pins"].clear()
        return {"ok": True, "result": {"forgotten": True}}
    if action == "revoke_retry":
        time.sleep(1.5)
        busy = st["review"]["state"] in ("preparing", "running") and st["review"]["pubkey"]
        st["ledger"] = [e for e in st["ledger"] if e["pubkey"] == busy]
        return {"ok": True, "result": {"pending": st["ledger"]}}
    if action == "ledger_dismiss":
        pk = args.get("pubkey")
        if (st["review"]["state"] in ("preparing", "running") and st["review"]["pubkey"] == pk) or (
            now - st["prepared"].get(pk, 0) < 60
        ):
            return {"ok": False, "error": "that repeater is being reviewed right now"}
        st["ledger"] = [e for e in st["ledger"] if e.get("pubkey") != args.get("pubkey")]
        return {"ok": True, "result": {"pending": st["ledger"]}}
    return {"ok": False, "error": "unhandled"}


def tick(st: dict) -> None:
    """Advance the scripted review."""
    job = st["job"]
    if not job:
        return
    dur = float(st["scenario"].get("speed", "14")) * {60: 0.7, 300: 1.0, 1800: 1.4}[job["window_s"]]
    el = time.time() - job["t0"]
    steps = REVIEW_STEPS["admin" if job["role"] == "admin" else "guest"]
    if el < dur:
        p = el / dur
        st["review"].update(
            progress=round(p, 3),
            step=steps[min(len(steps) - 1, int(p * len(steps)))],
            eta_s=round((1 - p) * (job["window_s"] + 40)),
        )
        return
    now = time.time()
    pk = job["pubkey"]
    hist = st["history"].setdefault(pk, [])
    prev = {
        "review_id": hist[0]["review_id"], "finished_at": hist[0]["finished_at"],
        "counts": hist[0]["counts"],
    } if hist else None
    rep = make_report(pk, job["name"], job["role"], now, job["review_id"], prev)
    st["reports"][job["review_id"]] = rep
    hist.insert(0, {
        "review_id": job["review_id"], "finished_at": now, "window_s": job["window_s"],
        "role": job["role"], "fw": "v1.19.0", "counts": counts(rep["findings"]),
    })
    st["pins"][job["name"]] = pk
    st["reviews_at"].append(now)
    st["next_allowed"][pk] = now + 600
    # After the revoke the service confirms removal and drops the entry.
    st["ledger"] = [e for e in st["ledger"] if e["pubkey"] != pk]
    st["review"].update(state="done", progress=1, step=None, eta_s=0, report=rep)
    st["job"] = None


def runtime(st: dict) -> dict:
    if st["scenario"].get("service") == "down":
        return {}
    tick(st)
    now = time.time()
    st["reviews_at"] = [t for t in st["reviews_at"] if now - t < 3600]
    comp_port = st["config"].get("companion", {}).get("port") or 0
    comp_state = "unset" if not advisor_key(st) else ("connected" if st["job"] else "idle")
    return {
        "version": "0.1.0-dev", "updated_at": now, "problems": [],
        "manager": {"reachable": True, "error": None, "state": "running", "checked_at": now},
        "mailbox": {
            "processed": st["processed"][-200:],
            "results": dict(list(st["results"].items())[-50:]),
        },
        "advisor_key": advisor_key(st),
        "companion": {
            "state": comp_state,
            "error": None,
            "name": st["config"].get("companion", {}).get("name") or None,
            "port": comp_port,
        },
        "ledger": {"pending": st["ledger"]},
        "pins": st["pins"],
        "limits": {
            "reviews_last_hour": 6 if st["scenario"].get("limit") == "1" else len(st["reviews_at"]),
            "max_per_hour": 6,
            "next_allowed": {k: v for k, v in st["next_allowed"].items() if v > now},
        },
        "review": st["review"],
    }


def process_later(cmd: dict) -> None:
    def go():
        with LOCK:
            st = STATE
            if cmd["id"] in st["processed"]:
                return
            st["processed"].append(cmd["id"])
        res = run_cmd(st, cmd)          # outside the lock: revoke_retry sleeps
        with LOCK:
            st["results"][cmd["id"]] = res
    threading.Timer(0.6, go).start()


# ---------------------------------------------------------------------------------- HTTP
class Handler(BaseHTTPRequestHandler):
    server_version = "advisor-dev-ui"

    def log_message(self, fmt, *args):   # method and path only; never bodies
        print("%s %s" % (self.command, urlparse(self.path).path))

    def send_json(self, obj, status=200):
        b = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def body(self) -> dict:
        n = int(self.headers.get("Content-Length") or 0)
        try:
            v = json.loads(self.rfile.read(n) or b"{}")
            return v if isinstance(v, dict) else {}
        except ValueError:
            return {}

    def do_GET(self):
        self.route("GET")

    def do_POST(self):
        self.route("POST")

    def do_DELETE(self):
        self.route("DELETE")

    def route(self, method: str):
        u = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        path = u.path
        if path.startswith("/_dev/"):
            return self.dev(path, q)
        if path.startswith("/api/"):
            with LOCK:
                if STATE["scenario"].get("auth") == "1":
                    return self.send_json({"success": False, "error": "Unauthorized"}, 401)
            return self.api(method, path, q)
        if method != "GET":
            return self.send_json({"error": "not found"}, 404)
        return self.static(path)

    def dev(self, path, q):
        global STATE
        with LOCK:
            if path == "/_dev/reset":
                sc = dict(DEFAULT_SCENARIO)
                sc.update(BASE_SCENARIO)
                sc.update(q)
                STATE = fresh_state(sc)
            elif path == "/_dev/set":
                STATE["scenario"].update(q)
                if q.get("ledger") == "0":
                    STATE["ledger"] = []
            return self.send_json({"ok": True, "scenario": STATE["scenario"]})

    def api(self, method, path, q):
        if path == "/api/companion/login" and method == "POST":
            b = self.body()                      # holds the password: used for the check only
            time.sleep(1.2)
            with LOCK:
                known = any(i["name"] == b.get("companion_name") for i in STATE["identities"])
            pw = b.get("password")
            if not known or len(str(b.get("pub_key", ""))) != 64:
                return self.send_json({"success": False, "error": "unknown companion"}, 400)
            if pw == "admin":
                d = {"success": True, "is_admin": True, "acl_permissions": 3,
                     "firmware_ver_level": 3, "reason": None}
            elif pw == "":
                d = {"success": True, "is_admin": False, "acl_permissions": 0,
                     "firmware_ver_level": 3, "reason": None}
            elif pw == "ro":
                d = {"success": True, "is_admin": False, "acl_permissions": 1,
                     "firmware_ver_level": 3, "reason": None}
            else:
                d = {"success": False, "is_admin": False, "acl_permissions": 0,
                     "firmware_ver_level": None, "reason": "timeout"}
            return self.send_json({"success": True, "data": d})
        with LOCK:
            st = STATE
            if path == "/api/identities":
                return self.send_json({"success": True,
                                       "data": {"configured_companions": st["identities"]}})
            if path == "/api/stats":
                return self.send_json({"success": True,
                                       "data": {"uptime_seconds": 86400, "version": "1.2.0-dev"}})
            if path == "/api/create_identity" and method == "POST":
                b = self.body()
                s = b.get("settings") or {}
                if any(i["name"] == b.get("name") or i["settings"]["tcp_port"] == s.get("tcp_port")
                       for i in st["identities"]):
                    return self.send_json(
                        {"success": False, "error": "name or port already in use"}, 409)
                add_identity(st, b.get("name"), s.get("tcp_port"), s.get("node_name"))
                msg = ("Identity created; restart required"
                       if st["scenario"].get("restart") == "1" else "Identity created")
                return self.send_json({"success": True, "message": msg,
                                       "data": {"name": b.get("name")}})
            if path == "/api/delete_identity" and method == "DELETE":
                if st["scenario"].get("delfail") == "1":
                    return self.send_json({"success": False, "error": "identity is in use"}, 500)
                st["identities"] = [i for i in st["identities"] if i["name"] != q.get("name")]
                return self.send_json({"success": True, "message": "Identity deleted"})
            if path == "/api/adverts_by_contact_type":
                mode = st["scenario"].get("adverts")
                if mode == "error":
                    return self.send_json({"success": False, "error": "Database is locked"}, 500)
                if mode == "slow":
                    time.sleep(4)
                return self.send_json({"success": True,
                                       "data": [] if mode == "empty" else adverts()})
            if path == "/api/plugins/settings":
                if method == "GET":
                    return self.send_json({"success": True, "config": st["config"]})
                b = self.body()
                cfg = b.get("config")
                if b.get("id") != "advisor" or not isinstance(cfg, dict):
                    return self.send_json({"success": False, "error": "bad request"}, 400)
                st["config"] = cfg
                cmd = cfg.get("_cmd")
                if isinstance(cmd, dict) and isinstance(cmd.get("id"), str) \
                        and cmd["id"] not in st["processed"]:
                    process_later(cmd)
                return self.send_json({"success": True})
            if path == "/api/plugins/runtime":
                return self.send_json({"success": True, "runtime": runtime(st)})
        return self.send_json({"success": False, "error": "not found"}, 404)

    def static(self, path):
        rel = "index.html" if path in ("/", "") else path.lstrip("/")
        f = (UI / rel).resolve()
        if UI not in f.parents and f != UI or not f.is_file():
            return self.send_json({"error": "not found"}, 404)
        b = f.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", TYPES.get(f.suffix, "application/octet-stream"))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)


BASE_SCENARIO: dict = {}


def main() -> None:
    global STATE, BASE_SCENARIO
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--companion", action="store_true",
                    help="start with Advisor's companion set up")
    ap.add_argument("--scenario", nargs="*", default=[], metavar="KEY=VALUE")
    a = ap.parse_args()
    BASE_SCENARIO = dict(kv.split("=", 1) for kv in a.scenario)
    if a.companion:
        BASE_SCENARIO["companion"] = "1"
    sc = dict(DEFAULT_SCENARIO)
    sc.update(BASE_SCENARIO)
    STATE = fresh_state(sc)
    srv = ThreadingHTTPServer(("127.0.0.1", a.port), Handler)
    print(
        "Advisor page with a fake openHop: http://127.0.0.1:%d/  "
        "(passwords: 'admin', '' for guest, 'ro')" % a.port
    )
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
