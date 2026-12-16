"""One review session over Advisor's own companion -> a snapshot (docs/DESIGN.md "collect").

The caller makes the ``AdvisorCompanion`` (with the review's budget) and closes it; collect
opens it, makes sure the target is a contact, then reads, in order: login, owner info,
telemetry, neighbours, status sample 1, settings (admin only), and the remaining status
samples spread over the window. Each step is independent: one that fails is listed in
``missing`` and the rest carry on. ``Hijacked`` and ``BudgetExceeded`` end the session early
with what was read so far; so does ``cancel``. Within a phase of many requests (neighbour
pages, settings, samples) MAX_CONSECUTIVE_TIMEOUTS requests in a row that got no answer, even
after their retries, skip the rest of it.

Retries (0.0.4): every mesh request but the login is retried when it gets no answer, after
MESH_RETRY_BASE_S * 2 ** (n - 1) (1 s, then 2 s), at most MESH_RETRIES times, and only when
(a) the companion's stored route to the target is known, so the retry goes direct and never
floods, and (b) the budget left after it still covers every first attempt planned for the
rest of the review, so retries spend only spare budget and never end the session early.
A retry of a status, telemetry or CLI request is sent with ``retry=True``, the only kind of
request that may skip the companion's late-reply window (companion.py, "Retries (0.0.4)").

Every exchange is also an event in the review's ``EventLog`` (Revision 3: the live view), with
its title, why and takeaway from ``STEP_TEXT``; what has been learned so far goes on the
board, provisionally. Titles, takeaways and board text are service templates with numbers
formatted here: remote text (names, owner info) never goes into them (C9, C11).

collect never sends the self-revoke: the service does that after it, in a ``finally``.
Nothing here logs remote text, keys or payloads (A18).
"""

from __future__ import annotations

import asyncio
import logging
import os
import statistics
import struct
import time
from typing import Any, Awaitable, Callable, Optional

from .companion import AdvisorCompanion, BudgetExceeded, CompanionError, Hijacked
from .contracts import (
    CLI_READS,
    MAX_CONSECUTIVE_TIMEOUTS,
    MESH_RETRIES,
    MESH_RETRY_BASE_S,
    NEIGHBOURS_MAX_PAGES,
    NEIGHBOURS_PER_PAGE,
    REQ_OWNER_INFO,
    Snapshot,
)
from .events import EventLog
from .wire import (
    ParseError,
    build_neighbours_request,
    parse_cli_value,
    parse_lpp,
    parse_neighbours,
    parse_owner_info,
    parse_status,
    parse_version,
)

logger = logging.getLogger(__name__)

# Tests shrink the wait between status samples with this; 1.0 in the plugin.
SAMPLE_SPACING_SCALE = 1.0
# Tests shrink the wait before a retry with this; 1.0 in the plugin (the event text keeps
# the real 1 s / 2 s).
RETRY_DELAY_SCALE = 1.0
_PROGRESS_TICK_S = 5.0          # progress is reported at least this often while sampling

ACL_ROLES = {0: "guest", 1: "read_only", 2: "read_write", 3: "admin"}
ROLE_WORDS = {"guest": "guest", "read_only": "read-only", "read_write": "read-write",
              "admin": "admin"}

# Step names, as they appear in ``missing`` and in progress reports. Fractions of the bar at
# which each step starts; sampling fills the rest.
_STEPS = ("login", "owner", "telemetry", "neighbours", "status", "settings", "samples")
_AT = {"connect": 0.0, "contact": 0.02, "login": 0.04, "owner": 0.08, "telemetry": 0.12,
       "neighbours": 0.16, "status": 0.24, "ver": 0.28, "settings": 0.3, "samples": 0.5}

# What each setting is and why it is read, in plain words. Keys are CLI_READS keys.
_SETTING_WHY: dict[str, tuple[str, str]] = {
    "radio": ("the radio settings", "Frequency, bandwidth, spreading factor and coding rate"),
    "tx": ("the transmit power", "How loud it transmits, in dBm"),
    "repeat": ("whether it repeats", "A repeater with repeat off forwards nothing"),
    "txdelay": ("the flood retransmit delay", "Spreads out retransmissions of flood packets"),
    "direct.txdelay": ("the direct retransmit delay", "The same, for direct-routed packets"),
    "rxdelay": ("the receive delay", "Lets stronger copies of a packet win"),
    "af": ("the airtime factor", "How long it stays quiet after transmitting"),
    "advert.interval": ("the local advert interval", "How often it advertises to neighbours"),
    "flood.max": ("the flood hop limit", "How far its floods may travel"),
    "flood.advert.interval": ("the flood advert interval", "How often it floods its advert"),
    "int.thresh": ("the interference threshold", "When it treats the channel as busy"),
    "agc.reset.interval": ("the AGC reset interval", "How often the receiver gain resets"),
    "multi.acks": ("extra acks", "Whether it sends extra acknowledgements"),
    "loop.detect": ("loop detection", "Drops floods that look like they loop"),
    "path.hash.mode": ("the path ID size", "How many bytes identify it in a packet's path"),
    "radio.rxgain": ("the receive gain boost", "Whether the radio's extra RX gain is on"),
    "flood.max.unscoped": ("the unscoped flood hop limit", "Hop limit for unscoped floods"),
    "flood.max.advert": ("the advert flood hop limit", "Hop limit for flooded adverts"),
    "cad": ("listen-before-talk", "Whether it checks the channel before transmitting"),
}
_SETTING_TOPIC = {"radio": "radio", "tx": "radio", "radio.rxgain": "radio",
                  "path.hash.mode": "path_ids", "loop.detect": "path_ids"}

# Every step's text (the Revision 3 event templates): "title" and "why" are fixed; "takeaway"
# (answered) and "none" (no answer) are filled with values Advisor formatted, never with
# remote text.
STEP_TEXT: dict[str, dict[str, str]] = {
    "login": {
        "title": "Log in with a blank password",
        "why": "Advisor's own key: the answer gives its role, firmware level and clock",
        "takeaway": "Logged in as {role}; its clock is {skew}",
        "none": "No answer: Advisor carries on with what a guest may read",
    },
    "owner": {
        "title": "Ask for the owner info",
        "why": "It carries the firmware version and the owner's details",
        "takeaway": "Firmware {fw}",
        "none": "No answer to the owner info request",
    },
    "telemetry": {
        "title": "Read battery and temperature",
        "why": "Base telemetry only; a location is never kept",
        "takeaway": "{what}",
        "none": "No answer to the telemetry request",
    },
    "neighbours": {
        "title": "Read the neighbour table, page {page}",
        "why": "Which repeaters it hears directly, and how well",
        "takeaway": "{total} neighbours in its table{best}",
        "none": "No answer to this page",
    },
    "status": {
        "title": "Read the counters, sample {n} of {total}",
        "why": "Counters across the window show load, noise and errors",
        "takeaway": "{what}",
        "none": "No answer to this sample",
    },
    "ver": {
        "title": "Read the firmware version (ver)",
        "why": "It decides which settings this firmware has",
        "takeaway": "Firmware {fw}",
        "none": "No answer to ver",
    },
    "setperm": {
        "title": "Remove Advisor's access",
        "why": "setperm with Advisor's own key is the only write Advisor ever sends",
        "takeaway": "{what}",
        "none": "No answer (normal: the firmware may address its OK to someone else)",
    },
    "setperm.resend": {
        "title": "Remove Advisor's access again",
        "why": "The first setperm got no answer, so it is sent once more",
        "takeaway": "{what}",
        "none": "No answer again; the check decides",
    },
    "confirm": {
        "title": "Check that Advisor's access is gone",
        "why": "A blank login from Advisor's key must come back without admin",
        "takeaway": "{what}",
        "none": "No answer to the check: Advisor keeps the repeater on its list",
    },
    "meshlens": {
        "title": "Read Mesh Lens's map of the mesh",
        "why": "Positions and path-ID collisions this openHop has seen (a local file)",
        "takeaway": "{what}",
    },
    "corescope.health": {
        "title": "Ask CoreScope which observers hear it",
        "why": "Direct observers, and how well they hear this repeater",
        "takeaway": "{what}",
    },
    "corescope.reach": {
        "title": "Ask CoreScope for its links",
        "why": "Links seen in the last 7 days, and how many go both ways",
        "takeaway": "{what}",
    },
    "corescope.neighbors": {
        "title": "Ask CoreScope for its neighbours",
        "why": "Repeaters seen next to it in packet paths",
        "takeaway": "{what}",
    },
    "corescope.analytics": {
        "title": "Ask CoreScope how well it has been heard",
        "why": "The signal trend at the observers over 7 days",
        "takeaway": "{what}",
    },
    "corescope.observer_metrics": {
        "title": "Ask CoreScope for its noise history",
        "why": "Hourly noise floor over 7 days, if it reports as an observer",
        "takeaway": "{what}",
    },
    "corescope.battery": {
        "title": "Ask CoreScope for its battery history",
        "why": "Battery voltage over 7 days",
        "takeaway": "{what}",
    },
    "corescope.clock_skew": {
        "title": "Ask CoreScope about its clock",
        "why": "How far its clock is off, and how fast it drifts",
        "takeaway": "{what}",
    },
    "corescope.node": {
        "title": "Ask CoreScope for its node record",
        "why": "How much it relayed in the last day",
        "takeaway": "{what}",
    },
}
for _r in CLI_READS:
    if _r["key"] != "ver":
        _plain, _why = _SETTING_WHY[_r["key"]]
        STEP_TEXT["cli." + _r["key"]] = {
            "title": "Read " + _plain, "why": _why,
            "takeaway": _r["key"] + ": {value}", "none": "No answer: " + _r["key"] + " unknown",
        }


def step_text(key: str, field: str, **fmt: Any) -> Optional[str]:
    """A template from STEP_TEXT, filled (with values the caller formatted)."""
    t = STEP_TEXT[key].get(field)
    return None if t is None else t.format(**fmt)


def fmt_version(v: Optional[tuple]) -> str:
    return ".".join(str(x) for x in v) if v else "unknown"


def fmt_skew(skew: float) -> str:
    if abs(skew) < 2:
        return "in step with this openHop"
    return "%d s %s" % (round(abs(skew)), "ahead" if skew > 0 else "behind")


def fmt_value(kind: str, value: object) -> str:
    """A parsed setting as plain text. Only parsed (typed, bounded) values reach here."""
    if value is None:
        return "not in this firmware"
    if kind == "radio" and isinstance(value, dict):
        return "%g MHz, %g kHz, SF%d, CR%d" % (value["freq_mhz"], value["bw_khz"],
                                               value["sf"], value["cr"])
    if kind == "onoff":
        return "on" if value else "off"
    if kind in ("int", "float") and isinstance(value, (int, float)):
        return "%g" % value
    if kind == "loop" and value in ("off", "minimal", "moderate", "strict"):
        return str(value)
    return "read"


def samples_for(window_s: int) -> int:
    """Status samples in a review: 5, or 7 over the 30-minute window."""
    return 7 if window_s == 1800 else 5


class _Stop(Exception):
    """Cancel was asked for; end the session with what we have."""


class _Phase:
    """Counts requests in a row within one phase that got no answer after all their retries
    (not single timeouts: a request answered on a retry resets it)."""

    def __init__(self) -> None:
        self.failed = 0

    def answered(self) -> None:
        self.failed = 0

    def unanswered(self) -> None:
        self.failed += 1

    def exhausted(self) -> bool:
        return self.failed >= MAX_CONSECUTIVE_TIMEOUTS


def empty_snapshot(*, pubkey: str, name: str, window_s: int, role: str) -> Snapshot:
    snap: dict[str, Any] = {
        "schema": 1,
        "taken_at": time.time(),
        "window_s": int(window_s),
        "role": role,
        "target": {"pubkey": pubkey, "name": name},
        "advisor_key": None,
        "ours": None,
        "firmware": {"text": None, "version": None, "level": None},
        "owner": {"name": None, "info": None},
        "telemetry": {"voltage": None, "mcu_temp_c": None},
        "server_time_skew_s": None,
        "neighbours": None,
        "status": [],
        "settings": {},
        "missing": [],
        "settings_missing": [],     # Revision 3, fix 3
    }
    return snap  # type: ignore[return-value]


_STOP_REASON = {"cancelled": "the review was cancelled",
                "budget": "the review used up its mesh request budget",
                "hijacked": "another client took the companion"}


async def collect(comp: AdvisorCompanion, *, pubkey: str, name: str, window_s: int,
                  page_role: str, progress: Callable[[str, float], None],
                  cancel: asyncio.Event,
                  on_admin: Optional[Callable[[], Awaitable[Any]]] = None,
                  on_not_admin: Optional[Callable[[], Awaitable[Any]]] = None,
                  events: Optional[EventLog] = None,
                  on_role: Optional[Callable[[str], None]] = None,
                  on_contact: Optional[Callable[[], Awaitable[Any]]] = None,
                  ) -> tuple[Snapshot, dict]:
    """Run one review session. Returns (snapshot, facts).

    facts: ``{"admin": bool, "login": None | "admin" | "not_admin" | "no_reply",
    "stopped": None | "cancelled" | "hijacked" | "budget"}``; ``admin`` is True when the blank
    login came back admin. ``on_admin`` / ``on_not_admin`` are awaited right after that login
    (the first mesh request of the session), before anything else is sent; whether a
    "not admin" can be trusted is the caller's to judge (companion.py, "Unanswered requests").

    ``events`` gets one event per exchange (phases login, identify, neighbours, settings and
    counters, which it also moves along) and the learned board's provisional items.
    ``on_role`` is told the role the login answered with, as soon as it answers.
    ``on_contact`` is awaited once the target is a contact, before the login (nothing has been
    sent to the mesh yet); an exception from it propagates like one from ``ensure_contact``.

    Raises CompanionError (incl. Hijacked / NotLoopback) only when the session can't start:
    the companion doesn't open or won't take the target as a contact.
    """
    log = events if events is not None else EventLog()
    snap = empty_snapshot(pubkey=pubkey, name=name, window_s=window_s, role=page_role)
    lost: list[str] = snap["settings_missing"]  # type: ignore[typeddict-item]
    facts: dict = {"admin": False, "login": None, "stopped": None}
    done: set[str] = set()
    fw: list[Optional[tuple]] = [None]      # firmware version once known
    inflight: list[int] = []                # events sent and not finished yet

    def report(step: str, fraction: Optional[float] = None) -> None:
        try:
            progress(step, _AT.get(step, 0.0) if fraction is None else fraction)
        except Exception:  # a progress sink must never break the review
            logger.exception("progress callback failed")

    def miss(step: str) -> None:
        if step not in snap["missing"]:
            snap["missing"].append(step)

    def lose(key: str) -> None:
        if key not in lost:
            lost.append(key)

    def check_cancel() -> None:
        if cancel.is_set():
            raise _Stop()

    # ---- events
    def ev_start(phase: str, step_id: str, text: str, request: str, *, retry: int = 0,
                 **fmt: Any) -> int:
        title = step_text(text, "title", **fmt) or ""
        if retry:
            title += " (retry %d of %d)" % (retry, MESH_RETRIES)
        seq = log.start(phase, step_id, "repeater", title,
                        why=step_text(text, "why"), request=request)
        inflight.append(seq)
        return seq

    def finish(seq: int, state: str, **kw: Any) -> None:
        """``log.finish`` that never breaks the review: an event no longer in the log is
        only logged (the event log is a view, not the review)."""
        try:
            log.finish(seq, state, **kw)
        except KeyError:
            logger.warning("event %d no longer in the log; not finished", seq)

    def ev_end(seq: int, state: str, text: str, *, reply: Optional[str] = None,
               topic: Optional[str] = None, **fmt: Any) -> None:
        takeaway = None
        if state == "answered":
            takeaway = step_text(text, "takeaway", **fmt)
        elif state in ("no_answer", "retrying"):
            takeaway = step_text(text, "none")
        finish(seq, state, reply=reply, topic=topic, takeaway=takeaway)
        if seq in inflight:
            inflight.remove(seq)

    def ev_abort(state: str = "failed") -> None:
        for seq in inflight:
            finish(seq, state)
        inflight.clear()

    # ---- one mesh request, with its retries
    n_samples = samples_for(window_s)
    _STAGES = ("owner", "telemetry", "neighbours", "status", "settings", "samples")

    def gated_reads() -> int:
        """Settings reads after ver that the firmware known so far may have."""
        return sum(1 for r in CLI_READS if r["command"] != "ver"
                   and (fw[0] is None or r["since"] <= fw[0]))

    def planned_after(stage: str) -> int:
        """First attempts still planned in the stages after ``stage``, at most: every
        neighbour page, and (admin) ver and every setting the firmware known so far may have."""
        per = {"owner": 1, "telemetry": 1, "neighbours": NEIGHBOURS_MAX_PAGES, "status": 1,
               "settings": 1 + gated_reads() if facts["admin"] else 0,
               "samples": n_samples - 1}
        return sum(per[s] for s in _STAGES[_STAGES.index(stage) + 1:])

    async def may_retry(stage: str, within: int) -> bool:
        """A retry is sent only with budget to spare for every first attempt still planned
        (``within``: those left in this stage), and only on a known route (direct, never a
        flood). The route is read from the companion: local, no airtime, no budget."""
        if comp.request_budget - comp.mesh_requests <= planned_after(stage) + within:
            return False
        try:
            route = await comp.contact_route(pubkey)
        except (Hijacked, BudgetExceeded):
            raise
        except CompanionError as exc:
            logger.info("route read failed (%s): not retrying", type(exc).__name__)
            return False
        return bool(route) and route["known"]

    async def attempt(request: Callable[[bool], Awaitable[Any]], *, phase: str, step_id: str,
                      text: str, req: str, stage: str, within: int = 0,
                      track: Optional[_Phase] = None, **fmt: Any) -> tuple[Any, int]:
        """Send ``request(retry)`` (a mesh request returning None on no answer; ``retry`` is
        True on the attempts after the first), retrying it with exponential backoff (see the
        module docstring). Returns (result, seq): on an answer the last attempt's event is
        still open for the caller to finish; on no answer it is finished "no_answer" here.
        ``track`` counts the request for its phase's abort."""
        n = 0
        while True:
            check_cancel()
            seq = ev_start(phase, step_id, text, req, retry=n, **fmt)
            result = await request(n > 0)
            if result is not None:
                if track is not None:
                    track.answered()
                return result, seq
            if n >= MESH_RETRIES or not await may_retry(stage, within):
                ev_end(seq, "no_answer", text)
                if track is not None:
                    track.unanswered()
                return None, seq
            delay = MESH_RETRY_BASE_S * 2 ** n
            ev_end(seq, "retrying", text, reply="no answer, retrying in %g s" % delay)
            n += 1
            try:
                await asyncio.wait_for(cancel.wait(), delay * RETRY_DELAY_SCALE)
            except asyncio.TimeoutError:
                pass
            if cancel.is_set():         # the retry is never sent: "retrying" was untrue
                finish(seq, "no_answer", reply="no answer")
                raise _Stop()

    async def step(name_: str, fn) -> None:
        report(name_)
        try:
            await fn()
        except (Hijacked, BudgetExceeded, _Stop):
            raise
        except (CompanionError, ParseError, ValueError, struct.error) as exc:
            logger.info("review step %s failed (%s)", name_, type(exc).__name__)
            ev_abort()
            miss(name_)
        done.add(name_)

    # ---- connect (not a step: without it there is no session)
    report("connect")
    info = await comp.open()
    snap["advisor_key"] = info["pubkey"]
    snap["ours"] = info["radio"]
    report("contact")
    await comp.ensure_contact(pubkey, name)
    if on_contact is not None:
        await on_contact()

    # ---- the steps
    async def login() -> None:
        check_cancel()
        log.phase("login", "running")
        seq = ev_start("login", "login", "login", "login (blank password)")
        result = await comp.login_blank(pubkey)
        facts["login"] = result["outcome"]
        if result["outcome"] == "no_reply":
            ev_end(seq, "no_answer", "login")
            log.phase("login", "done", result="no answer: carried on as a guest")
            miss("login")       # role stays the page's, but we only try what a guest may
            return
        is_admin = result["outcome"] == "admin"
        role = "admin" if is_admin else ACL_ROLES.get(result["acl_role"], "guest")
        skew = float(result["server_time"]) - time.time()
        ev_end(seq, "answered", "login", topic="power_clock",
               reply="logged in as %s, firmware level %d" % (ROLE_WORDS[role],
                                                             result["fw_level"]),
               role=ROLE_WORDS[role], skew=fmt_skew(skew))
        log.learn("power_clock", "Its clock is " + fmt_skew(skew), ["repeater"], key="clock")
        log.phase("login", "done", result="logged in as " + ROLE_WORDS[role])
        if is_admin and not facts["admin"] and on_admin is not None:
            await on_admin()    # A2: track the admin entry now, not only when the review ends
        if not is_admin and on_not_admin is not None:
            await on_not_admin()
        facts["admin"] = facts["admin"] or is_admin
        snap["role"] = role  # type: ignore[typeddict-item]
        if on_role is not None:
            on_role(role)
        snap["firmware"]["level"] = result["fw_level"]
        snap["server_time_skew_s"] = skew

    async def owner() -> None:
        log.phase("identify", "running")
        data, seq = await attempt(lambda _retry: comp.binary(pubkey, bytes([REQ_OWNER_INFO])),
                                  phase="identify", step_id="owner", text="owner",
                                  req="owner info request", stage="owner")
        if data is None:
            miss("owner")
            return
        parsed = parse_owner_info(data)
        snap["owner"] = {"name": parsed["name"], "info": parsed["info"]}
        text = parsed["firmware"]
        snap["firmware"]["text"] = text
        fw[0] = parse_version(text) if text else None
        snap["firmware"]["version"] = fw[0]
        ev_end(seq, "answered", "owner", topic="settings",
               reply="owner info: firmware %s%s" % (
                   fmt_version(fw[0]), ", owner details" if parsed["info"] else ""),
               fw=fmt_version(fw[0]))
        if fw[0]:
            log.learn("settings", "Firmware " + fmt_version(fw[0]), ["repeater"],
                      key="firmware")

    async def telemetry() -> None:
        log.phase("identify", "running")
        data, seq = await attempt(lambda retry: comp.telemetry(pubkey, retry=retry),
                                  phase="identify", step_id="telemetry", text="telemetry",
                                  req="telemetry request (base)", stage="telemetry")
        if data is None:
            miss("telemetry")
            return
        snap["telemetry"] = parse_lpp(data)
        volts, temp = snap["telemetry"].get("voltage"), snap["telemetry"].get("mcu_temp_c")
        parts = []
        if volts is not None:
            parts.append("battery %.2f V" % volts)
            log.learn("power_clock", "Battery at %.2f V" % volts, ["repeater"], key="battery")
        if temp is not None:
            parts.append("board at %.1f °C" % temp)
            log.learn("power_clock", "Board at %.1f °C" % temp, ["repeater"], key="temp")
        what = ", ".join(parts) or "no battery or temperature reading"
        ev_end(seq, "answered", "telemetry", topic="power_clock", reply=what,
               what=what[:1].upper() + what[1:])

    async def neighbours() -> None:
        log.phase("neighbours", "running")
        phase = _Phase()
        rows: list = []
        total: Optional[int] = None
        offset = 0
        complete = False
        for page in range(NEIGHBOURS_MAX_PAGES):
            check_cancel()
            if phase.exhausted():
                break
            # pages that may follow this one: all of them until the table size is known
            more = NEIGHBOURS_MAX_PAGES - 1 - page
            if total is not None:
                more = min(more, -(-max(0, total - offset - NEIGHBOURS_PER_PAGE)
                                   // NEIGHBOURS_PER_PAGE))
            data, seq = await attempt(
                lambda _retry, at=offset: comp.binary(pubkey, build_neighbours_request(
                    at, os.urandom(4))),
                phase="neighbours", step_id="neighbours.page%d" % (page + 1),
                text="neighbours", req="neighbours request from row %d" % offset,
                stage="neighbours", within=more, track=phase, page=page + 1)
            if data is None:
                break
            try:
                total, page_rows = parse_neighbours(data)
            except ParseError:
                ev_end(seq, "failed", "neighbours", reply="unreadable reply")
                break
            rows.extend(page_rows)
            offset += len(page_rows)
            best = max((r["snr_db"] for r in rows), default=None)
            ev_end(seq, "answered", "neighbours", topic="links",
                   reply="%d rows of %d" % (len(page_rows), total), total=total,
                   best="" if best is None else "; the strongest at %+.1f dB SNR" % best)
            report("neighbours", _AT["neighbours"] + 0.015 * (page + 1))
            if (len(page_rows) < NEIGHBOURS_PER_PAGE or offset >= total
                    or page == NEIGHBOURS_MAX_PAGES - 1):
                complete = True
                break
        if total is None:
            miss("neighbours")
            log.phase("neighbours", "done", result="the repeater's table couldn't be read")
            return
        snap["neighbours"] = {"total": total, "rows": rows}
        log.learn("links", "%d repeaters in its neighbour table" % total, ["repeater"],
                  key="table")
        if not complete:        # a later page didn't come back: keep what we have
            miss("neighbours")
        log.phase("neighbours", "done", result="%d neighbours%s" % (
            total, "" if complete else " (some pages missing)"))

    def learn_samples() -> None:
        fields = [x["fields"] for x in snap["status"]]
        noise = [f["noise_floor"] for f in fields if f.get("noise_floor") not in (None, 0)]
        if noise:
            log.learn("radio", "Noise floor about %d dBm (%d sample%s)" % (
                round(statistics.median(noise)), len(noise), "" if len(noise) == 1 else "s"),
                ["repeater"], key="noise")
        up = fields[-1].get("uptime_s") if fields else None
        if up is not None:
            log.learn("power_clock", "Running %.1f h since its last restart" % (up / 3600),
                      ["repeater"], key="uptime")
        if len(snap["status"]) >= 2:
            a, b = snap["status"][0], snap["status"][-1]
            minutes = (b["t"] - a["t"]) / 60
            ra, rb = a["fields"].get("recv"), b["fields"].get("recv")
            sa, sb = a["fields"].get("sent"), b["fields"].get("sent")
            if (minutes > 0 and None not in (ra, rb, sa, sb)
                    and rb >= ra and sb >= sa):  # type: ignore[operator]
                log.learn("traffic", "Receiving %.1f packets a minute, sending %.1f" % (
                    (rb - ra) / minutes, (sb - sa) / minutes),  # type: ignore[operator]
                    ["repeater"], key="rate")

    async def sample(k: int, track: Optional[_Phase] = None) -> bool:
        raw, seq = await attempt(lambda retry: comp.status(pubkey, retry=retry),
                                 phase="counters",
                                 step_id="status.%d" % k, text="status", req="status request",
                                 stage="status" if k == 1 else "samples",
                                 within=0 if k == 1 else n_samples - k, track=track,
                                 n=k, total=n_samples)
        if raw is None:
            return False
        fields = parse_status(raw, fw[0])
        snap["status"].append({"t": time.time(), "fields": fields})
        nf = fields.get("noise_floor")
        ev_end(seq, "answered", "status", reply="counters received",
               topic="radio" if nf not in (None, 0) else "traffic",
               what=("Noise floor %d dBm" % nf) if nf not in (None, 0) else "Counters read")
        learn_samples()
        return True

    t1: list[float] = [time.monotonic()]

    async def status1() -> None:
        check_cancel()
        log.phase("counters", "running")
        t1[0] = time.monotonic()
        if not await sample(1):
            miss("status")

    async def read_ver() -> Optional[str]:
        reply, seq = await attempt(lambda retry: comp.cli(pubkey, "ver", retry=retry),
                                   phase="settings",
                                   step_id="cli.ver", text="ver", req="ver",
                                   stage="settings", within=gated_reads())
        if reply is not None:
            try:
                parsed = parse_cli_value("text", reply)
            except ParseError:
                parsed = None
            ev_end(seq, "answered", "ver", topic="settings", reply=reply,
                   fw=fmt_version(parse_version(parsed) if parsed else None))
        return reply

    async def settings() -> None:
        report("ver")
        log.phase("settings", "running")
        phase = _Phase()
        reads = [r for r in CLI_READS if r["command"] != "ver"]
        got = [0]

        def learn_count() -> None:
            log.learn("settings", "%d of %d settings read" % (got[0], len(reads)),
                      ["repeater"], key="count")
            if lost:
                log.learn("settings", "Couldn't read: " + ", ".join(lost), ["repeater"],
                          key="lost")

        try:
            ver = await read_ver()
            if ver is None:
                lose("ver")
                miss("settings")
                log.phase("settings", "skipped", reason="no answer to ver: settings unknown")
                return
            try:
                snap["settings"]["ver"] = parse_cli_value("text", ver)
            except ParseError:
                snap["settings"]["ver"] = None
                lose("ver")
            if snap["settings"]["ver"]:
                v = parse_version(snap["settings"]["ver"])
                if fw[0] is None:
                    fw[0] = v
                if snap["firmware"]["version"] is None and v is not None:   # fix 1
                    snap["firmware"]["text"] = snap["settings"]["ver"]
                    snap["firmware"]["version"] = v
                    log.learn("settings", "Firmware " + fmt_version(v), ["repeater"],
                              key="firmware")
            reads = [r for r in reads if fw[0] is None or r["since"] <= fw[0]]
            for i, read in enumerate(reads):
                check_cancel()
                if phase.exhausted():
                    for rest in reads[i:]:
                        snap["settings"][rest["key"]] = None
                        lose(rest["key"])
                    miss("settings")
                    learn_count()
                    log.phase("settings", "done", result="%d of %d read; stopped after %d"
                              " unanswered in a row" % (got[0], len(reads),
                                                        MAX_CONSECUTIVE_TIMEOUTS))
                    return
                key = read["key"]
                reply, seq = await attempt(
                    lambda retry, c=read["command"]: comp.cli(pubkey, c, retry=retry),
                    phase="settings",
                    step_id="cli." + key, text="cli." + key, req=read["command"],
                    stage="settings", within=len(reads) - i - 1, track=phase)
                value = None
                if reply is None:
                    lose(key)
                else:
                    try:
                        value = parse_cli_value(read["parse"], reply)
                    except ParseError:
                        lose(key)
                        ev_end(seq, "failed", "cli." + key, reply="reply too long")
                    else:
                        got[0] += 1
                        ev_end(seq, "answered", "cli." + key, reply=reply,
                               topic=_SETTING_TOPIC.get(key, "settings"),
                               value=fmt_value(read["parse"], value))
                        if key == "radio" and isinstance(value, dict):
                            log.learn("radio", "Radio " + fmt_value("radio", value),
                                      ["repeater"], key="radio")
                snap["settings"][key] = value
                report("settings", _AT["settings"] + 0.2 * (i + 1) / len(reads))
        except (Hijacked, BudgetExceeded, _Stop):
            if "ver" not in snap["settings"]:
                lose("ver")
            else:                           # reads that were planned but never answered
                for rest in reads:
                    if rest["key"] not in snap["settings"]:
                        lose(rest["key"])
            raise
        learn_count()
        log.phase("settings", "done", result="%d of %d read" % (got[0], len(reads)))

    async def samples() -> None:
        log.phase("counters", "running")
        interval = window_s / (n_samples - 1) * SAMPLE_SPACING_SCALE
        span = interval * (n_samples - 1)
        phase = _Phase()
        gone = False
        for k in range(1, n_samples):
            due = t1[0] + k * interval
            while True:
                now = time.monotonic()
                done_frac = 1.0 - max(0.0, t1[0] + span - now) / span if span > 0 else 1.0
                report("samples", _AT["samples"] + 0.5 * min(1.0, max(0.0, done_frac)))
                wait = due - now
                if wait <= 0:
                    break
                try:
                    await asyncio.wait_for(cancel.wait(), min(wait, _PROGRESS_TICK_S))
                except asyncio.TimeoutError:
                    pass
                check_cancel()
            check_cancel()
            if phase.exhausted():
                gone = True
                break
            if not await sample(k + 1, phase):
                gone = True
        if gone:
            miss("samples")
        log.phase("counters", "done", result="%d of %d samples" % (
            len(snap["status"]), n_samples))

    plan = [("login", login), ("owner", owner), ("telemetry", telemetry),
            ("neighbours", neighbours), ("status", status1)]
    try:
        for name_, fn in plan:
            await step(name_, fn)
            if name_ == "telemetry":
                log.phase("identify", "done", result="firmware " + fmt_version(
                    snap["firmware"]["version"]))
        if facts["admin"]:
            await step("settings", settings)
        else:
            log.phase("settings", "skipped", reason=(
                "no login answer: settings need admin" if facts["login"] in (None, "no_reply")
                else "%s login: settings need admin" % ROLE_WORDS.get(snap["role"], "guest")))
        await step("samples", samples)
    except Hijacked:
        facts["stopped"] = "hijacked"
    except BudgetExceeded:
        facts["stopped"] = "budget"
    except _Stop:
        facts["stopped"] = "cancelled"
    if facts["stopped"]:
        logger.info("review session ended early (%s)", facts["stopped"])
        ev_abort("skipped" if facts["stopped"] == "cancelled" else "failed")
        for name_ in _STEPS:
            if name_ == "settings" and not facts["admin"]:
                continue
            if name_ not in done:
                miss(name_)
        phases = log.to_json()["phases"]
        for ph in ("login", "identify", "neighbours", "settings", "counters"):
            if phases[ph]["state"] in ("todo", "running"):
                log.phase(ph, "skipped", reason=_STOP_REASON[facts["stopped"]])
    snap["taken_at"] = time.time()
    return snap, facts
