"""One review session over Advisor's own companion -> a snapshot (docs/DESIGN.md "collect").

The caller makes the ``AdvisorCompanion`` (with the review's budget) and closes it; collect
opens it, makes sure the target is a contact, then reads, in order: login, owner info,
telemetry, neighbours, status sample 1, settings (admin only), and the remaining status
samples spread over the window. Each step is independent: one that fails is listed in
``missing`` and the rest carry on. ``Hijacked`` and ``BudgetExceeded`` end the session early
with what was read so far; so does ``cancel``. Within a phase of many requests (neighbour
pages, settings, samples) MAX_CONSECUTIVE_TIMEOUTS timeouts in a row skip the rest of it.

collect never sends the self-revoke: the service does that after it, in a ``finally``.
Nothing here logs remote text, keys or payloads (A18).
"""

from __future__ import annotations

import asyncio
import logging
import os
import struct
import time
from typing import Any, Awaitable, Callable, Optional

from .companion import AdvisorCompanion, BudgetExceeded, CompanionError, Hijacked
from .contracts import (
    CLI_READS,
    MAX_CONSECUTIVE_TIMEOUTS,
    NEIGHBOURS_MAX_PAGES,
    NEIGHBOURS_PER_PAGE,
    REQ_OWNER_INFO,
    Snapshot,
)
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
_PROGRESS_TICK_S = 5.0          # progress is reported at least this often while sampling

ACL_ROLES = {0: "guest", 1: "read_only", 2: "read_write", 3: "admin"}

# Step names, as they appear in ``missing`` and in progress reports. Fractions of the bar at
# which each step starts; sampling fills the rest.
_STEPS = ("login", "owner", "telemetry", "neighbours", "status", "settings", "samples")
_AT = {"connect": 0.0, "contact": 0.02, "login": 0.04, "owner": 0.08, "telemetry": 0.12,
       "neighbours": 0.16, "status": 0.24, "ver": 0.28, "settings": 0.3, "samples": 0.5}


def samples_for(window_s: int) -> int:
    """Status samples in a review: 5, or 7 over the 30-minute window."""
    return 7 if window_s == 1800 else 5


class _Stop(Exception):
    """Cancel was asked for; end the session with what we have."""


class _Phase:
    """Counts timeouts in a row within one phase, from the companion's own counter."""

    def __init__(self, comp: AdvisorCompanion):
        self.comp = comp
        self.base = comp.consecutive_timeouts

    def exhausted(self) -> bool:
        n = self.comp.consecutive_timeouts
        if n < self.base:           # an answer reset the companion's counter
            self.base = 0
        return n - self.base >= MAX_CONSECUTIVE_TIMEOUTS


def empty_snapshot(*, pubkey: str, name: str, window_s: int, role: str) -> Snapshot:
    return {
        "schema": 1,
        "taken_at": time.time(),
        "window_s": int(window_s),
        "role": role,  # type: ignore[typeddict-item]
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
    }


async def collect(comp: AdvisorCompanion, *, pubkey: str, name: str, window_s: int,
                  page_role: str, progress: Callable[[str, float], None],
                  cancel: asyncio.Event,
                  on_admin: Optional[Callable[[], Awaitable[Any]]] = None,
                  on_not_admin: Optional[Callable[[], Awaitable[Any]]] = None,
                  ) -> tuple[Snapshot, dict]:
    """Run one review session. Returns (snapshot, facts).

    facts: ``{"admin": bool, "login": None | "admin" | "not_admin" | "no_reply",
    "stopped": None | "cancelled" | "hijacked" | "budget"}``; ``admin`` is True when the blank
    login came back admin. ``on_admin`` / ``on_not_admin`` are awaited right after that login
    (the first mesh request of the session), before anything else is sent; whether a
    "not admin" can be trusted is the caller's to judge (companion.py, "Unanswered requests").

    Raises CompanionError (incl. Hijacked / NotLoopback) only when the session can't start:
    the companion doesn't open or won't take the target as a contact.
    """
    snap = empty_snapshot(pubkey=pubkey, name=name, window_s=window_s, role=page_role)
    facts: dict = {"admin": False, "login": None, "stopped": None}
    done: set[str] = set()
    fw: list[Optional[tuple]] = [None]      # firmware version once known

    def report(step: str, fraction: Optional[float] = None) -> None:
        try:
            progress(step, _AT.get(step, 0.0) if fraction is None else fraction)
        except Exception:  # a progress sink must never break the review
            logger.exception("progress callback failed")

    def miss(step: str) -> None:
        if step not in snap["missing"]:
            snap["missing"].append(step)

    def check_cancel() -> None:
        if cancel.is_set():
            raise _Stop()

    async def step(name_: str, fn) -> None:
        report(name_)
        try:
            await fn()
        except (Hijacked, BudgetExceeded, _Stop):
            raise
        except (CompanionError, ParseError, ValueError, struct.error) as exc:
            logger.info("review step %s failed (%s)", name_, type(exc).__name__)
            miss(name_)
        done.add(name_)

    # ---- connect (not a step: without it there is no session)
    report("connect")
    info = await comp.open()
    snap["advisor_key"] = info["pubkey"]
    snap["ours"] = info["radio"]
    report("contact")
    await comp.ensure_contact(pubkey, name)

    # ---- the steps
    async def login() -> None:
        check_cancel()
        result = await comp.login_blank(pubkey)
        facts["login"] = result["outcome"]
        if result["outcome"] == "no_reply":
            miss("login")       # role stays the page's, but we only try what a guest may
            return
        is_admin = result["outcome"] == "admin"
        if is_admin and not facts["admin"] and on_admin is not None:
            await on_admin()    # A2: track the admin entry now, not only when the review ends
        if not is_admin and on_not_admin is not None:
            await on_not_admin()
        facts["admin"] = facts["admin"] or is_admin
        snap["role"] = "admin" if is_admin else ACL_ROLES.get(result["acl_role"], "guest")
        snap["firmware"]["level"] = result["fw_level"]
        snap["server_time_skew_s"] = float(result["server_time"]) - time.time()

    async def owner() -> None:
        check_cancel()
        data = await comp.binary(pubkey, bytes([REQ_OWNER_INFO]))
        if data is None:
            miss("owner")
            return
        parsed = parse_owner_info(data)
        snap["owner"] = {"name": parsed["name"], "info": parsed["info"]}
        text = parsed["firmware"]
        snap["firmware"]["text"] = text
        fw[0] = parse_version(text) if text else None
        snap["firmware"]["version"] = fw[0]

    async def telemetry() -> None:
        check_cancel()
        data = await comp.telemetry(pubkey)
        if data is None:
            miss("telemetry")
            return
        snap["telemetry"] = parse_lpp(data)

    async def neighbours() -> None:
        phase = _Phase(comp)
        rows: list = []
        total: Optional[int] = None
        offset = 0
        complete = False
        for page in range(NEIGHBOURS_MAX_PAGES):
            check_cancel()
            if phase.exhausted():
                break
            data = await comp.binary(pubkey, build_neighbours_request(offset, os.urandom(4)))
            if data is None:
                break
            try:
                total, page_rows = parse_neighbours(data)
            except ParseError:
                break
            rows.extend(page_rows)
            offset += len(page_rows)
            report("neighbours", _AT["neighbours"] + 0.015 * (page + 1))
            if (len(page_rows) < NEIGHBOURS_PER_PAGE or offset >= total
                    or page == NEIGHBOURS_MAX_PAGES - 1):
                complete = True
                break
        if total is None:
            miss("neighbours")
            return
        snap["neighbours"] = {"total": total, "rows": rows}
        if not complete:        # a later page didn't come back: keep what we have
            miss("neighbours")

    async def sample() -> bool:
        raw = await comp.status(pubkey)
        if raw is None:
            return False
        snap["status"].append({"t": time.time(), "fields": parse_status(raw, fw[0])})
        return True

    t1: list[float] = [time.monotonic()]

    async def status1() -> None:
        check_cancel()
        t1[0] = time.monotonic()
        if not await sample():
            miss("status")

    async def settings() -> None:
        report("ver")
        phase = _Phase(comp)
        check_cancel()
        ver = await comp.cli(pubkey, "ver")
        if ver is None:
            check_cancel()
            ver = await comp.cli(pubkey, "ver")
        if ver is None:
            miss("settings")
            return
        try:
            snap["settings"]["ver"] = parse_cli_value("text", ver)
        except ParseError:
            snap["settings"]["ver"] = None
        if fw[0] is None and snap["settings"]["ver"]:
            fw[0] = parse_version(snap["settings"]["ver"])
        reads = [r for r in CLI_READS if r["command"] != "ver"
                 and (fw[0] is None or r["since"] <= fw[0])]
        for i, read in enumerate(reads):
            check_cancel()
            if phase.exhausted():
                for rest in reads[i:]:
                    snap["settings"][rest["key"]] = None
                miss("settings")
                return
            reply = await comp.cli(pubkey, read["command"])
            value = None
            if reply is not None:
                try:
                    value = parse_cli_value(read["parse"], reply)
                except ParseError:
                    value = None
            snap["settings"][read["key"]] = value
            report("settings", _AT["settings"] + 0.2 * (i + 1) / len(reads))

    async def samples() -> None:
        n = samples_for(window_s)
        interval = window_s / (n - 1) * SAMPLE_SPACING_SCALE
        span = interval * (n - 1)
        phase = _Phase(comp)
        lost = False
        for k in range(1, n):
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
                lost = True
                break
            if not await sample():
                lost = True
        if lost:
            miss("samples")

    plan = [("login", login), ("owner", owner), ("telemetry", telemetry),
            ("neighbours", neighbours), ("status", status1)]
    try:
        for name_, fn in plan:
            await step(name_, fn)
        if facts["admin"]:
            await step("settings", settings)
        await step("samples", samples)
    except Hijacked:
        facts["stopped"] = "hijacked"
    except BudgetExceeded:
        facts["stopped"] = "budget"
    except _Stop:
        facts["stopped"] = "cancelled"
    if facts["stopped"]:
        logger.info("review session ended early (%s)", facts["stopped"])
        for name_ in _STEPS:
            if name_ == "settings" and not facts["admin"]:
                continue
            if name_ not in done:
                miss(name_)
    snap["taken_at"] = time.time()
    return snap, facts
