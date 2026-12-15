import json

import pytest

from advisor.contracts import (
    EVENT_TEXT_MAX, EVENT_TITLE_MAX, EVENT_WHY_MAX, LEARNED_PER_TOPIC_MAX, MAX_EVENTS, PHASES,
)
from advisor.events import EventLog

KEY = "48e651" + "ab" * 29  # 64 hex


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def test_phases_initialised_in_order():
    j = EventLog().to_json()
    assert list(j["phases"]) == list(PHASES)
    assert all(v == {"state": "todo", "result": None, "reason": None}
               for v in j["phases"].values())
    assert j["events"] == [] and j["learned"] == {}


def test_start_finish_and_ms_from_clock():
    c = Clock()
    log = EventLog(clock=c)
    seq = log.start("settings", "cli.txdelay", "repeater", "Read txdelay", why="why",
                    request="get txdelay", remote="Name")
    ev = log.to_json()["events"][0]
    assert seq == 1 and ev["state"] == "sent" and ev["t"] == 1000.0 and ev["ms"] is None
    c.t = 1001.25
    log.finish(seq, "answered", reply="txdelay: 0.5", takeaway="ok", topic="settings")
    ev = log.to_json()["events"][0]
    assert ev["state"] == "answered" and ev["ms"] == 1250
    assert ev["reply"] == "txdelay: 0.5" and ev["topic"] == "settings" and ev["remote"] == "Name"
    log.finish(seq, "failed", ms=7)
    assert log.to_json()["events"][0]["ms"] == 7


def test_finish_unknown_seq_raises():
    with pytest.raises(KeyError):
        EventLog().finish(5, "answered")


def test_note_and_seq_increments():
    log = EventLog()
    a = log.note("login", "n", "advisor", "t", takeaway="x", topic="radio")
    b = log.note("login", "n", "advisor", "t")
    assert (a, b) == (1, 2)
    assert log.to_json()["events"][0]["state"] == "note"


def test_validation():
    log = EventLog()
    with pytest.raises(ValueError):
        log.start("bogus", "s", "repeater", "t")
    with pytest.raises(ValueError):
        log.start("login", "s", "nobody", "t")
    with pytest.raises(ValueError):
        log.note("login", "s", "advisor", "t", topic="nope")
    seq = log.start("login", "s", "repeater", "t")
    with pytest.raises(ValueError):
        log.finish(seq, "weird")
    with pytest.raises(ValueError):
        log.finish(seq, "answered", topic="nope")
    with pytest.raises(ValueError):
        log.phase("login", "bad")
    with pytest.raises(ValueError):
        log.phase("nope", "done")
    with pytest.raises(ValueError):
        log.learn("nope", "t", ["repeater"])
    with pytest.raises(ValueError):
        log.learn("radio", "t", ["nobody"])


def test_caps():
    log = EventLog()
    seq = log.start("login", "s", "repeater", "t" * 500, why="w" * 500, request="r" * 500,
                    remote="n" * 500)
    log.finish(seq, "answered", reply="y" * 500, takeaway="k" * 500)
    log.phase("login", "done", result="z" * 500, reason="q" * 500)
    log.learn("radio", "l" * 500, ["repeater"], remote="m" * 500)
    j = log.to_json()
    ev = j["events"][0]
    assert len(ev["title"]) == EVENT_TITLE_MAX and len(ev["why"]) == EVENT_WHY_MAX
    for f in ("request", "reply", "takeaway", "remote"):
        assert len(ev[f]) == EVENT_TEXT_MAX
    assert len(j["phases"]["login"]["result"]) == EVENT_TEXT_MAX
    assert len(j["learned"]["radio"][0]["text"]) == EVENT_TEXT_MAX
    assert len(j["learned"]["radio"][0]["remote"]) == EVENT_TEXT_MAX


def test_reply_and_remote_cleaned():
    log = EventLog()
    seq = log.start("login", "s", "repeater", "t", remote="a\x00b‮  c")
    log.finish(seq, "answered", reply="line1\nline2\x07‮")
    ev = log.to_json()["events"][0]
    assert ev["remote"] == "a b c" and ev["reply"] == "line1 line2"


def test_key_shortening():
    log = EventLog()
    seq = log.start("cleanup", "s", "repeater", "t", request=f"setperm {KEY} 0")
    log.finish(seq, "answered", reply=f"key {KEY.upper()} and {KEY}")
    ev = log.to_json()["events"][0]
    assert ev["request"] == "setperm 48e651… 0"
    assert ev["reply"] == "key 48E651… and 48e651…"
    assert KEY not in json.dumps(ev)


def test_short_hex_untouched():
    log = EventLog()
    log.start("login", "s", "repeater", "t", request="GET /x/dddd9b12ab34")
    assert log.to_json()["events"][0]["request"] == "GET /x/dddd9b12ab34"


def test_eviction_keeps_300_and_current_phase_and_sent():
    log = EventLog()
    pinned = log.start("login", "pinned", "repeater", "in flight")   # sent, never dropped
    for i in range(150):
        log.note("login", f"a{i}", "advisor", "t")
    for i in range(250):
        log.note("settings", f"b{i}", "advisor", "t")
    evs = log.to_json()["events"]
    assert len(evs) == MAX_EVENTS
    assert any(e["seq"] == pinned for e in evs)
    assert sum(e["phase"] == "settings" for e in evs) == 250
    assert sum(e["phase"] == "login" for e in evs) == 50
    # oldest finished login events went first, order preserved
    seqs = [e["seq"] for e in evs]
    assert seqs == sorted(seqs)
    assert [e["step"] for e in evs if e["phase"] == "login"][1] == "a101"


def test_eviction_never_drops_sent_even_alone():
    log = EventLog()
    for i in range(MAX_EVENTS + 20):
        log.start("login", f"s{i}", "repeater", "t")
    assert len(log.to_json()["events"]) == MAX_EVENTS + 20


def test_phase_updates():
    log = EventLog()
    log.phase("neighbours", "running")
    log.phase("history", "skipped", reason="CoreScope is off")
    log.phase("login", "done", result="Logged in")
    p = log.to_json()["phases"]
    assert p["neighbours"]["state"] == "running"
    assert p["history"] == {"state": "skipped", "result": None, "reason": "CoreScope is off"}
    assert p["login"]["result"] == "Logged in"


def test_learn_key_replaces_and_finalise():
    log = EventLog()
    log.learn("radio", "first", ["repeater"], key="k")
    log.learn("radio", "other", ["repeater"])
    log.learn("radio", "second", ["repeater", "corescope", "corescope"], key="k", remote="N")
    items = log.to_json()["learned"]["radio"]
    assert [i["text"] for i in items] == ["second", "other"]
    assert items[0]["sources"] == ["repeater", "corescope"] and items[0]["remote"] == "N"
    assert all(i["provisional"] for i in items)
    log.finalise()
    assert not any(i["provisional"] for i in log.to_json()["learned"]["radio"])


def test_learned_per_topic_cap():
    log = EventLog()
    for i in range(LEARNED_PER_TOPIC_MAX + 5):
        log.learn("links", f"t{i}", ["repeater"])
    log.learn("traffic", "x", ["repeater"])
    j = log.to_json()["learned"]
    assert len(j["links"]) == LEARNED_PER_TOPIC_MAX and len(j["traffic"]) == 1
    log.learn("links", "replaced", ["repeater"], key="k")  # full: dropped
    assert len(log.to_json()["learned"]["links"]) == LEARNED_PER_TOPIC_MAX


def test_to_json_serialisable_and_deep_copy():
    log = EventLog()
    log.start("login", "s", "repeater", "t", request="r")
    log.learn("radio", "x", ["repeater"])
    j = log.to_json()
    json.dumps(j)
    j["events"][0]["title"] = "mutated"
    j["learned"]["radio"][0]["sources"].append("zzz")
    j["phases"]["login"]["state"] = "done"
    k = log.to_json()
    assert k["events"][0]["title"] == "t"
    assert k["learned"]["radio"][0]["sources"] == ["repeater"]
    assert k["phases"]["login"]["state"] == "todo"
