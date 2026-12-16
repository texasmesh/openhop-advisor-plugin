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
  speed=45         seconds a scripted review takes
  freeze=0.5       hold a running review at this fraction (for screenshots); freeze=0 runs on
  meshlens=used    Mesh Lens as the service finds it: used|not_installed|stale|invalid
  cs=ok            CoreScope during a review (when on in Settings): ok|timeout
  zerohop=1        Harbour Light is a verified zero-hop target (no 10-minute wait, no hourly cap)
  cstest=ok        the Test button: ok|timeout|tls|not_public|connect|not_corescope|budget|...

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
    "restart": "0", "delfail": "0", "speed": "45", "freeze": "0", "meshlens": "used",
    "cs": "ok", "cstest": "ok", "zerohop": "1",
}
CS_INSTANCES = ("scope.txme.sh", "analyzer.meshtexas.org")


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
def findings_for(role: str, ctx: dict | None = None) -> list[dict]:
    ctx = ctx or {"meshlens": "off", "cs_on": False, "cs": "ok", "instance": None}
    cs_used = ctx["cs_on"] and ctx["cs"] == "ok"
    tag = " (CoreScope: %s)" % ctx["instance"]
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
    if cs_used:
        f += [
            {
                "id": "link-asymmetry",
                "severity": "check",
                "title": "Receive side weaker than transmit side",
                "meaning": (
                    "Neighbours hear this repeater about 7 dB better than it hears them. That "
                    "points at the receive side: local noise, receive gain, or the feedline."
                ),
                "evidence": [
                    "3 neighbours heard both ways; median difference 7 dB" + tag,
                    "Transmit powers differ between repeaters, so treat this as a hint",
                ],
                "commands": [],
                "heuristic": True,
                "basis": "rule of thumb: 6 dB or more over at least 3 pairs",
                "sources": ["repeater", "corescope"],
                "remote": "Hill East, Tower 3, Water Tank",
            },
            {
                "id": "heard-trend",
                "severity": "check",
                "title": "Heard less well lately",
                "meaning": "Observers hear it about 3 dB weaker this week than before.",
                "evidence": ["Median SNR −4 dB recently, −1 dB earlier, 342 receptions" + tag],
                "commands": [],
                "heuristic": True,
                "basis": "rule of thumb: 3 dB drop with 20 or more receptions",
                "sources": ["corescope"],
                "remote": None,
            },
        ]
    if ctx["meshlens"] == "used":
        f.append({
            "id": "path-id",
            "severity": "fine",
            "title": "Path ID is unique enough",
            "meaning": (
                "Two other active repeaters share its first byte, but it uses 3-byte path IDs, "
                "so loop detection won't drop good floods."
            ),
            "evidence": ["path.hash.mode 2 (3-byte IDs)", "2 sharing the first byte (Mesh Lens)"],
            "commands": [],
            "heuristic": False,
            "basis": "firmware: Mesh.cpp (loop detection drop table)",
            "sources": ["repeater", "meshlens"],
            "remote": "DD-Relay, Dallas Hill",
        })
    if role == "admin":
        f.append({
            "id": "loop-detect",
            "severity": "unknown",
            "title": "Could not read loop.detect",
            "meaning": "The repeater didn't answer this read, so Advisor can't judge it.",
            "evidence": ["get loop.detect → no answer"],
            "commands": [],
            "heuristic": False,
            "basis": "",
        })
    missing = ["loop.detect"] if role == "admin" else []
    data_ev = ["Couldn't read: " + ", ".join(missing)] if missing else []
    if ctx["cs_on"] and ctx["cs"] != "ok":
        data_ev.append("CoreScope didn't answer (timeout)" + tag)
    f.append({
        "id": "data",
        "severity": "unknown" if data_ev else "fine",
        "title": "Some data is missing" if data_ev else "Everything was read",
        "meaning": (
            "Findings that needed it say \"not enough data\"." if data_ev
            else "Every read Advisor tried got an answer."
        ),
        "evidence": data_ev,
        "commands": [],
        "heuristic": False,
        "basis": "",
    })
    f += [
        {
            "id": "clock",
            "severity": "fine",
            "title": "Clock is close",
            "meaning": "The repeater's clock is within 2 s of this repeater's.",
            "evidence": ["2 s behind at login"],
            "commands": [],
            "heuristic": False,
            "basis": "",
        },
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
                previous: dict | None, ctx: dict | None = None,
                events: dict | None = None) -> dict:
    f = findings_for(role, ctx)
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
        "events": events,
    }


def counts(f: list[dict]) -> dict:
    c = {"problem": 0, "check": 0, "unknown": 0, "fine": 0}
    for x in f:
        c[x["severity"]] += 1
    return c


# ------------------------------------------------------------------------- the scripted review
PHASES = ("login", "identify", "neighbours", "settings", "counters", "history", "cleanup")
ROLE_WORD = {"guest": "Guest", "read_only": "Read-only", "read_write": "Read-write",
             "admin": "Admin"}


def short(pk: str) -> str:
    return pk[:6] + "…"


def step(phase, name, source, title, *, why=None, request=None, reply=None, secs=0.8,
         state="answered", takeaway=None, topic=None, instance=None, remote=None, learn=None,
         gap=0.4):
    """One exchange. secs: how long it takes (script seconds); learn: (topic, key, text,
    sources, remote) put on the board once it finishes."""
    return {
        "phase": phase, "step": name, "source": source, "title": title, "why": why,
        "request": request, "reply": reply, "secs": 0 if state in ("note", "skipped") else secs,
        "final": state, "takeaway": takeaway, "topic": topic, "instance": instance,
        "remote": remote, "learn": learn, "gap": gap,
    }


def script(pk: str, role: str, ctx: dict, advisor: str) -> tuple[list[dict], dict, dict]:
    """The exchanges of a review in order, the phases skipped (with reasons) and each phase's
    one-line result."""
    admin = role == "admin"
    k, inst = short(pk), ctx["instance"]
    cs_on, cs_ok, ml = ctx["cs_on"], ctx["cs"] == "ok", ctx["meshlens"]
    s: list[dict] = []
    skipped: dict[str, str] = {}
    a = s.append
    a(step("login", "login", "repeater", "Log in with Advisor’s key",
           why="shows what access Advisor has", request="login (no password)",
           reply="OK: %s, firmware level 3" % role.replace("_", "-"), secs=1.8,
           takeaway="Logged in as %s." % ROLE_WORD[role]))
    a(step("login", "clock", "advisor", "Compare the repeater’s clock", state="note",
           takeaway="Its clock is 2 s behind this repeater’s.", topic="power_clock",
           learn=("power_clock", "clock", "Clock within 2 s.", ["repeater"], None)))
    a(step("identify", "owner", "repeater", "Read owner info", request="get owner.info",
           reply="no answer, retrying in 1 s", secs=8, state="retrying"))
    a(step("identify", "owner.retry", "repeater", "Read owner info (retry 1 of 2)",
           request="get owner.info", reply="name, firmware and owner received", secs=1.2,
           takeaway="Firmware v1.16.0.", remote="SGRR-LHTX", gap=1.0))
    a(step("identify", "telemetry", "repeater", "Read telemetry", request="telemetry",
           reply="battery 4.16 V, 1 sensor", secs=1.4, takeaway="Battery 4.16 V.",
           topic="power_clock",
           learn=("power_clock", "battery", "Battery 4.16 V.", ["repeater"], None)))
    a(step("neighbours", "neighbours.0", "repeater", "Read its neighbour table",
           why="who it hears directly, and how well", request="neighbors 0",
           reply="8 entries", secs=2.1, takeaway="8 neighbours, 5 heard in the last 48 h.",
           topic="links",
           learn=("links", "count", "5 neighbours heard in the last 48 h.", ["repeater"], None)))
    a(step("neighbours", "neighbours.8", "repeater", "Read the next page", request="neighbors 8",
           reply="no more entries", secs=1.5))
    if ml == "used":
        a(step("neighbours", "meshlens.read", "meshlens", "Read Mesh Lens on this repeater",
               why="positions and path IDs it has collected", request="read meshlens runtime.json",
               reply="updated 12 s ago, 214 nodes", secs=0.1,
               takeaway="Positions for 6 of 8 neighbours.", topic="links"))
        a(step("neighbours", "meshlens.collisions", "meshlens", "Check who shares its path ID",
               state="note", topic="path_ids", remote="DD-Relay, Dallas Hill",
               takeaway="2 other active repeaters start with dd; it uses 3-byte IDs.",
               learn=("path_ids", "share", "2 other active repeaters share its first byte; "
                      "3-byte IDs keep loop detection safe.", ["repeater", "meshlens"],
                      "DD-Relay, Dallas Hill")))
    elif ml in ("not_installed", "stale", "invalid"):
        a(step("neighbours", "meshlens.read", "meshlens", "Read Mesh Lens on this repeater",
               state="skipped", takeaway={
                   "not_installed": "Mesh Lens isn't installed here; carrying on without it.",
                   "stale": "Mesh Lens data is over 10 minutes old, so it isn't used.",
                   "invalid": "Mesh Lens data couldn't be read, so it isn't used.",
               }[ml]))
    if cs_on and cs_ok:
        a(step("neighbours", "corescope.health", "corescope", "Who hears it, from outside",
               why="observers' view of this repeater", instance=inst,
               request="GET /api/nodes/%s/health" % k, reply="11 observers", secs=0.9))
        a(step("neighbours", "corescope.reach", "corescope", "How many links it has",
               instance=inst, request="GET /api/nodes/%s/reach?days=7" % k,
               reply="no answer, retrying in 0.5 s", secs=2, state="retrying"))
        a(step("neighbours", "corescope.reach.retry", "corescope",
               "How many links it has (retry 1 of 2)",
               instance=inst, request="GET /api/nodes/%s/reach?days=7" % k,
               reply="14 links, 9 both ways", secs=1.1, topic="links"))
        a(step("neighbours", "corescope.neighbors", "corescope",
               "Its neighbours, seen from outside", instance=inst,
               request="GET /api/nodes/%s/neighbors" % k, reply="12 neighbours", secs=1.2,
               takeaway="It hears 3 neighbours about 7 dB worse than they hear it.",
               topic="links", remote="Hill East, Tower 3, Water Tank",
               learn=("links", "asym", "It hears 3 neighbours ~7 dB worse than they hear it: "
                      "points at the receive side.", ["repeater", "corescope"],
                      "Hill East, Tower 3, Water Tank")))
    elif cs_on:
        a(step("neighbours", "corescope.health", "corescope", "Who hears it, from outside",
               why="observers' view of this repeater", instance=inst,
               request="GET /api/nodes/%s/health" % k, reply="timeout", secs=8,
               state="failed", takeaway="CoreScope didn't answer in 8 s."))
        a(step("neighbours", "corescope.stop", "advisor", "Stop asking CoreScope",
               state="skipped", instance=inst,
               takeaway="The review carries on with the repeater's own data."))
        skipped["history"] = "CoreScope didn't answer earlier in this review"
    else:
        skipped["history"] = "CoreScope is off (Settings → Context)"
    if admin:
        a(step("settings", "ver", "repeater", "Read the firmware version", request="ver",
               reply="v1.16.0 (Build: 02-Oct-2026)", secs=0.9))
        reads = [
            ("txdelay", "Flood retransmit delay", "0.5", "Firmware default.", None),
            ("direct.txdelay", "Direct retransmit delay", "0.2", "Firmware default.", None),
            ("rxdelay", "Receive delay", "0", "Off, which is right for most repeaters.", None),
            ("repeat", "Forwarding", "on", "It passes packets on.", None),
            ("flood.max", "Flood hop limit", "64", None, None),
            ("flood.advert.interval", "How often it floods its advert", "12", "Every 12 h.",
             "far-away nodes find it through these"),
            ("loop.detect", "Loop detection", None, "No reply; shown as not read.", None),
            ("path.hash.mode", "Path ID size", "2", "3-byte path IDs.", None),
            ("af", "Airtime factor", "1.0", None, None),
            ("radio", "Radio settings", "869.525,250,11,5", None, None),
        ]
        for i, (key_, title, val, take, why) in enumerate(reads):
            a(step("settings", "cli." + key_, "repeater", title, why=why,
                   request="get " + key_, reply=val, secs=3.2 if why else 0.7,
                   state="answered" if val else "no_answer", takeaway=take,
                   learn=("settings", "summary", "Delays at firmware defaults; forwarding on"
                          + ("; flood limits normal." if i >= 4 else "."), ["repeater"], None)
                   if i in (0, 3, 4) else None))
    else:
        skipped["settings"] = ("Needs the admin password: this review logged in as %s"
                               % ROLE_WORD[role])
    for i in range(5):
        a(step("counters", "status.%d" % (i + 1), "repeater", "Status sample %d of 5" % (i + 1),
               request="status", reply="rx %d %%, tx 6 %%, noise −%d dBm" % (52 + i, 106 + i % 2),
               secs=1.0, gap=7 if i < 4 else 0.4,
               takeaway="Noise floor −106 dBm." if i == 0 else None,
               learn=("radio", "noise", "Noise floor −106 dBm, 14 dB above a quiet receiver.",
                      ["repeater"], None) if i == 0 else
               ("traffic", "rx", "Receiving about 54 % of the time.", ["repeater"], None)))
    if cs_on and cs_ok:
        a(step("history", "corescope.moves", "corescope", "Where it has moved",
               why="a repeater that moved can change its links", instance=inst,
               request="GET /api/nodes/%s/moves" % k, reply="nothing on record", secs=0.8,
               takeaway="No recorded moves, which is normal."))
        a(step("history", "corescope.analytics", "corescope", "Heard-by trend over 7 days",
               instance=inst, request="GET /api/nodes/%s/analytics?days=7" % k,
               reply="342 receptions; median −4 dB now, −1 dB before", secs=1.3,
               learn=("links", "trend", "Heard about 3 dB less well this week.", ["corescope"],
                      None)))
        a(step("history", "corescope.noise", "corescope", "Noise history from observers",
               instance=inst, request="GET /api/observers/%s/metrics?resolution=1h" % k,
               reply="168 hourly points", secs=1.6,
               learn=("radio", "noise7d", "Noise steady over 7 days.", ["corescope"], None)))
        a(step("history", "corescope.battery", "corescope", "Battery over 7 days",
               instance=inst, request="GET /api/nodes/%s/battery?days=7" % k,
               reply="7 days of samples", secs=1.0,
               learn=("power_clock", "battery7d", "Battery holds up overnight.",
                      ["corescope"], None)))
        a(step("history", "corescope.extra", "corescope", "Hourly airtime from observers",
               instance=inst, state="skipped", reply="not needed",
               takeaway="The repeater's own counters already answered this."))
    if admin:
        a(step("cleanup", "setperm", "repeater", "Remove Advisor’s admin access",
               request="setperm %s 0" % short(advisor), reply="OK", secs=1.4,
               takeaway="The repeater confirmed the removal."))
        a(step("cleanup", "confirm", "repeater", "Check the access is gone",
               why="a blank login shows what Advisor can still do",
               request="login (no password)", reply="OK: guest", secs=1.6,
               takeaway="Advisor is a guest again: nothing left to remove."))
    a(step("cleanup", "disconnect", "advisor", "Disconnect", state="note",
           takeaway="Done with the mesh."))
    results = {
        "login": "%s · clock 2 s behind" % ROLE_WORD[role],
        "identify": "v1.16.0 · 4.16 V",
        "neighbours": "5 recent · %d sources" % (1 + (ml == "used") + (cs_on and cs_ok)),
        "settings": "10 of 11 read",
        "counters": "5 samples",
        "history": "3 calls · %s" % inst,
        "cleanup": "access removed · confirmed" if admin else "nothing to remove",
    }
    return s, skipped, results


def plan_job(job: dict) -> None:
    steps, skipped, results = script(job["pubkey"], job["role"], job["ctx"], job["advisor"])
    t = 0.0
    for x in steps:
        x["at"] = t
        t += x["secs"] + x["gap"]
    job.update(steps=steps, skipped=skipped, results=results, script_s=t)


def snapshot(job: dict, el: float, done: bool) -> dict:
    """What the service would publish el seconds into the job."""
    scale = job["dur"] / job["script_s"]
    events, learned, sent = [], {}, 0
    started: dict[str, list[bool]] = {}
    for i, x in enumerate(job["steps"]):
        start = x["at"] * scale
        if not done and el < start:
            break
        fin = done or el >= (x["at"] + x["secs"]) * scale
        if x["source"] == "repeater" and x["request"]:
            sent += 1
        started.setdefault(x["phase"], []).append(fin)
        events.append({
            "seq": i + 1, "t": job["t0"] + start, "phase": x["phase"], "step": x["step"],
            "source": x["source"], "state": x["final"] if fin else "sent", "title": x["title"],
            "why": x["why"], "request": x["request"],
            "reply": x["reply"] if fin and x["final"] in ("answered", "failed", "retrying",
                                                          "skipped") else None,
            "ms": int(x["secs"] * 1000) if fin and x["secs"] else None,
            "takeaway": x["takeaway"] if fin else None, "topic": x["topic"],
            "instance": x["instance"], "remote": x["remote"],
        })
        if fin and x["learn"]:
            topic, k, text, srcs, remote = x["learn"]
            items = [it for it in learned.get(topic, []) if it["_key"] != k]
            items.append({"_key": k, "text": text, "sources": srcs, "provisional": not done,
                          "remote": remote})
            learned[topic] = items
    phases = {}
    order = [p for p in PHASES if p in started]
    for p in PHASES:
        if p in job["skipped"]:
            phases[p] = {"state": "skipped", "result": None, "reason": job["skipped"][p]}
        elif p not in started:
            phases[p] = {"state": "todo", "result": None, "reason": None}
        elif done or (all(started[p]) and order[-1] != p):
            phases[p] = {"state": "done", "result": job["results"][p], "reason": None}
        else:
            phases[p] = {"state": "running", "result": None, "reason": None}
    for items in learned.values():
        for it in items:
            it.pop("_key", None)
    return {"events": events, "phases": phases, "learned": learned,
            "mesh_requests": min(sent, 45)}


def sources_for(ctx: dict, now: float) -> dict:
    ml = ctx["meshlens"]
    cs = "off" if not ctx["cs_on"] else ("used" if ctx["cs"] == "ok" else "unreachable")
    return {
        "meshlens": {"state": ml, "detail": None, "updated_at": now - 12 if ml != "off" else None,
                     "instance": None},
        "corescope": {"state": cs, "detail": None if cs != "unreachable" else "timeout",
                      "updated_at": now if cs == "used" else None,
                      "instance": ctx["instance"] if ctx["cs_on"] else None},
    }


def cs_instance(url: object) -> str | None:
    """The host of a valid https CoreScope address (a loose stand-in for the service's check)."""
    if not isinstance(url, str) or not url:
        return None
    u = urlparse(url.strip())
    host = (u.hostname or "").lower()
    if u.scheme != "https" or u.path not in ("", "/") or u.query or u.fragment or u.username \
            or u.port not in (None, 443) or "." not in host or host.replace(".", "").isdigit():
        return None
    return host


def context_cfg(st: dict) -> dict:
    c = st["config"].get("context")
    c = c if isinstance(c, dict) else {}
    cs = c.get("corescope") if isinstance(c.get("corescope"), dict) else {}
    return {"meshlens": c.get("meshlens") is not False, "cs_on": cs.get("enabled") is True,
            "url": cs.get("url", "")}


def review_ctx(st: dict) -> dict:
    """The context settings a review starts with (C8: snapshotted)."""
    c = context_cfg(st)
    inst = cs_instance(c["url"])
    return {"meshlens": st["scenario"].get("meshlens", "used") if c["meshlens"] else "off",
            "cs_on": c["cs_on"] and inst is not None, "cs": st["scenario"].get("cs", "ok"),
            "instance": inst}


def context_status(st: dict, now: float) -> dict:
    c = context_cfg(st)
    ml = st["scenario"].get("meshlens", "used") if c["meshlens"] else "off"
    inst = cs_instance(c["url"])
    return {
        "meshlens": {
            "state": ml, "detail": "Mesh Lens 1.0.0" if ml == "used" else None,
            "updated_at": {"used": now - 3, "stale": now - 7200}.get(ml), "instance": None,
        },
        "corescope": {
            "state": "off" if not c["cs_on"] else ("configured" if inst else "invalid"),
            "instance": inst if c["cs_on"] else None,
        },
    }


# ---------------------------------------------------------------------------------- state
def fresh_state(sc: dict) -> dict:
    now = time.time()
    st = {
        "scenario": dict(sc),
        "config": {
            "schema_version": 1,
            "companion": {"name": "", "host": "127.0.0.1", "port": 0},
            "setup": {"retired": [], "remove_failed": []},
            "context": {"meshlens": True, "corescope": {"enabled": False, "url": ""}},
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
            ctx = {"meshlens": "used", "cs_on": role == "admin", "cs": "ok",
                   "instance": "scope.txme.sh" if role == "admin" else None}
            job = {"pubkey": pk, "role": role, "ctx": ctx, "advisor": key("advisor"),
                   "t0": t - 340, "dur": 340}
            plan_job(job)
            snap = snapshot(job, 0, True)
            log = {k: snap[k] for k in ("events", "phases", "learned")}
            rep = make_report(pk, name, role, t, r, prev, ctx, log)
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
    "corescope_test": set(),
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
        zero = st["scenario"].get("zerohop") == "1" and pk == HARBOUR
        if st["next_allowed"].get(pk, 0) > now and not zero:
            return {"ok": False, "error": "This repeater was reviewed less than 10 minutes ago. "
                    "Try again in a few minutes."}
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
        zero = st["scenario"].get("zerohop") == "1" and pk == HARBOUR
        if st["next_allowed"].get(pk, 0) > now and not zero:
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
        speed = float(st["scenario"].get("speed", "45"))
        st["job"] = {
            "pubkey": pk, "name": name, "role": args["role"], "window_s": args["window_s"],
            "t0": now, "review_id": r, "ctx": review_ctx(st), "advisor": advisor_key(st),
            "dur": speed * {60: 0.7, 300: 1.0, 1800: 1.4}[args["window_s"]],
        }
        plan_job(st["job"])
        freeze = float(st["scenario"].get("freeze", "0") or 0)
        if 0 < freeze < 1:      # jump straight to the frozen moment
            st["job"]["t0"] = now - freeze * st["job"]["dur"]
        st["review"] = {
            "state": "running", "review_id": r, "pubkey": pk, "name": name, "step": "connect",
            "progress": 0, "started_at": st["job"]["t0"], "eta_s": args["window_s"] + 40,
            "error": None, "report": None, "role": args["role"], "window_s": args["window_s"],
            "sources": sources_for(st["job"]["ctx"], now),
            "events": [], "phases": {}, "learned": {}, "mesh_requests": 0,
        }
        return {"ok": True, "result": {"started": True, "review_id": r}}
    if action == "cancel":
        on = st["review"]["state"] in ("preparing", "running")
        if on:
            st["review"].update(state="cancelled", step=None)
            st["job"] = None
        return {"ok": True, "result": {"cancelled": on}}
    if action == "corescope_test":
        time.sleep(1.2)
        inst = cs_instance(context_cfg(st)["url"])
        mode = st["scenario"].get("cstest", "ok")
        if inst is None:
            return {"ok": False, "error": "invalid_url"}
        if mode != "ok":
            return {"ok": False, "error": mode}
        return {"ok": True, "result": {"ok": True, "instance": inst, "nodes": 5812}}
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
    dur = job["dur"]
    freeze = float(st["scenario"].get("freeze", "0") or 0)
    el = time.time() - job["t0"]
    if 0 < freeze < 1:
        el = min(el, freeze * dur)
    if el < dur:
        p = el / dur
        st["review"].update(
            progress=round(p, 3),
            eta_s=round((1 - p) * (job["window_s"] + 40)),
            **snapshot(job, el, False),
        )
        return
    now = time.time()
    pk = job["pubkey"]
    hist = st["history"].setdefault(pk, [])
    prev = {
        "review_id": hist[0]["review_id"], "finished_at": hist[0]["finished_at"],
        "counts": hist[0]["counts"],
    } if hist else None
    snap = snapshot(job, el, True)
    log = {k: snap[k] for k in ("events", "phases", "learned")}
    rep = make_report(pk, job["name"], job["role"], now, job["review_id"], prev, job["ctx"], log)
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
    st["review"].update(state="done", progress=1, step=None, eta_s=0, report=rep, **snap)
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
            "zero_hop": {HARBOUR: True} if st["scenario"].get("zerohop") == "1" else {},
            "zero_hop_reviews_last_hour": 3 if st["scenario"].get("zerohop") == "1" else 0,
            "zero_hop_max_per_hour": 20,
        },
        "review": st["review"],
        "context_status": context_status(st, now),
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
