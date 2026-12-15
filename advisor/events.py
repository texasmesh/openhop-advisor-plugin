"""The review's event log: what the page draws the live view from (Revision 3, C11).

Every value is validated against the contract constants and capped. Request/reply text
never carries a full 64-hex key (shortened to 6 hex + "…"); reply and remote are remote-ish
text and pass through clean_text.
"""
from __future__ import annotations

import copy
import re
import time

from .contracts import (
    EVENT_STATES, EVENT_TEXT_MAX, EVENT_TITLE_MAX, EVENT_WHY_MAX, LEARNED_PER_TOPIC_MAX,
    MAX_EVENTS, PHASES, SOURCES, TOPICS,
)
from .wire import clean_text

PHASE_STATES = ("todo", "running", "done", "skipped")
_DROPPABLE = ("answered", "note", "skipped")
_HEX_RUN = re.compile(r"[0-9A-Fa-f]{64,}")


def _short_keys(s: str) -> str:
    return _HEX_RUN.sub(lambda m: m.group(0)[:6] + "…", s)


def _check(value, allowed, what):
    if value not in allowed:
        raise ValueError(f"unknown {what}")
    return value


def _cap(s, n):
    return None if s is None else str(s)[:n]


class EventLog:
    def __init__(self, *, clock=time.time) -> None:
        self._clock = clock
        self._events: list[dict] = []
        self._seq = 0
        self._phases = {p: {"state": "todo", "result": None, "reason": None} for p in PHASES}
        self._learned: dict[str, list[dict]] = {}   # topic -> [{"key", "item"}]

    # -- events ---------------------------------------------------------------------------
    def _add(self, phase, step, source, state, title, *, why=None, request=None, remote=None,
             takeaway=None, topic=None, instance=None) -> int:
        _check(phase, PHASES, "phase")
        _check(source, SOURCES, "source")
        _check(state, EVENT_STATES, "state")
        if topic is not None:
            _check(topic, TOPICS, "topic")
        self._seq += 1
        ev = {
            "seq": self._seq, "t": self._clock(), "phase": phase, "step": _cap(step, 64),
            "source": source, "state": state, "title": _cap(title, EVENT_TITLE_MAX),
            "why": _cap(why, EVENT_WHY_MAX),
            "request": None if request is None
            else _short_keys(str(request))[:EVENT_TEXT_MAX],
            "reply": None, "ms": None, "takeaway": _cap(takeaway, EVENT_TEXT_MAX),
            "topic": topic, "instance": _cap(instance, EVENT_TEXT_MAX),
            "remote": self._remote(remote),
        }
        self._events.append(ev)
        self._evict(phase)
        return ev["seq"]

    @staticmethod
    def _remote(remote):
        return None if remote is None else clean_text(str(remote), EVENT_TEXT_MAX)

    def start(self, phase, step, source, title, *, why=None, request=None, instance=None,
              remote=None) -> int:
        return self._add(phase, step, source, "sent", title, why=why, request=request,
                         instance=instance, remote=remote)

    def note(self, phase, step, source, title, *, takeaway=None, topic=None,
             remote=None) -> int:
        return self._add(phase, step, source, "note", title, takeaway=takeaway, topic=topic,
                         remote=remote)

    def finish(self, seq, state, *, reply=None, takeaway=None, topic=None, ms=None) -> None:
        _check(state, EVENT_STATES, "state")
        if topic is not None:
            _check(topic, TOPICS, "topic")
        ev = next((e for e in self._events if e["seq"] == seq), None)
        if ev is None:
            raise KeyError(seq)
        ev["state"] = state
        if reply is not None:
            ev["reply"] = clean_text(_short_keys(str(reply)), EVENT_TEXT_MAX)
        if takeaway is not None:
            ev["takeaway"] = _cap(takeaway, EVENT_TEXT_MAX)
        if topic is not None:
            ev["topic"] = topic
        if ms is None:
            ms = int((self._clock() - ev["t"]) * 1000)
        ev["ms"] = max(0, int(ms))

    def _evict(self, current_phase: str) -> None:
        while len(self._events) > MAX_EVENTS:
            for i, e in enumerate(self._events):
                if e["state"] in _DROPPABLE and e["phase"] != current_phase:
                    del self._events[i]
                    break
            else:
                # Everything finished is in the current phase: still bound memory, but
                # never drop a step that is in flight (sent) or a failure.
                for i, e in enumerate(self._events):
                    if e["state"] in _DROPPABLE:
                        del self._events[i]
                        break
                else:
                    return

    # -- phases ---------------------------------------------------------------------------
    def phase(self, phase, state, *, result=None, reason=None) -> None:
        _check(phase, PHASES, "phase")
        _check(state, PHASE_STATES, "phase state")
        self._phases[phase] = {"state": state, "result": _cap(result, EVENT_TEXT_MAX),
                               "reason": _cap(reason, EVENT_TEXT_MAX)}

    # -- learned board --------------------------------------------------------------------
    def learn(self, topic, text, sources, *, provisional=True, remote=None, key=None) -> None:
        _check(topic, TOPICS, "topic")
        srcs = [_check(s, SOURCES, "source") for s in sources]
        item = {"text": _cap(text, EVENT_TEXT_MAX),
                "sources": list(dict.fromkeys(srcs)),
                "provisional": bool(provisional), "remote": self._remote(remote)}
        rows = self._learned.setdefault(topic, [])
        if key is not None:
            for row in rows:
                if row["key"] == key:
                    row["item"] = item
                    return
        if len(rows) >= LEARNED_PER_TOPIC_MAX:
            return
        rows.append({"key": key, "item": item})

    def finalise(self) -> None:
        for rows in self._learned.values():
            for row in rows:
                row["item"]["provisional"] = False

    # -- output ---------------------------------------------------------------------------
    def to_json(self) -> dict:
        return {
            "events": copy.deepcopy(self._events),
            "phases": copy.deepcopy(self._phases),
            "learned": {t: [copy.deepcopy(r["item"]) for r in rows]
                        for t, rows in self._learned.items()},
        }
