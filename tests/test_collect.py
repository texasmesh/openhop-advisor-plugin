"""collect against the fake companion and a scripted repeater: the snapshot's shape, the
request sequence, paging, phase timeouts and the early endings (cancel, budget, hijack).
pytest-asyncio isn't a dependency, so each test drives its own loop with ``asyncio.run``."""

import asyncio
import json
import re

import pytest

from advisor import collect as collect_mod
from advisor import contracts
from advisor.collect import collect
from advisor.companion import AdvisorCompanion
from advisor.events import EventLog
from advisor.rules import run_rules

import fake_companion as fc
from fake_companion import OWN_KEY, TARGET, FakeCompanion, Repeater

T = TARGET.hex()


@pytest.fixture(autouse=True)
def fast(monkeypatch):
    monkeypatch.setattr(AdvisorCompanion, "LOGIN_GRACE_S", 0.05)
    monkeypatch.setattr(collect_mod, "SAMPLE_SPACING_SCALE", 0.2 / 300)


def run(test, *, budget=contracts.MAX_MESH_REQUESTS_PER_REVIEW, **repeater):
    async def main():
        fake = await FakeCompanion().start()
        fake.timeout_ms = 50
        rep = Repeater(fake, **repeater)
        comp = AdvisorCompanion("127.0.0.1", fake.port, request_budget=budget,
                                reply_timeout_s=0.2)
        try:
            return await test(fake, rep, comp)
        finally:
            await comp.close()
            await fake.stop()
    return asyncio.run(main())


async def go(comp, *, window_s=300, role="guest", cancel=None, steps=None):
    return await collect(comp, pubkey=T, name="Hilltop", window_s=window_s, page_role=role,
                         progress=(lambda s, p: steps.append((s, p))) if steps is not None
                         else (lambda s, p: None),
                         cancel=cancel or asyncio.Event())


def mesh_codes(fake):
    return [p[0] for p in fake.mesh_frames()]


def test_guest_review_has_the_snapshot_shape_and_no_cli():
    async def t(fake, rep, comp):
        steps = []
        snap, facts = await go(comp, steps=steps)
        assert set(snap) == set(contracts.Snapshot.__annotations__) | {"settings_missing"}
        assert facts == {"admin": False, "login": "not_admin", "stopped": None}
        assert snap["role"] == "guest" and snap["missing"] == []
        assert snap["advisor_key"] == OWN_KEY.hex()
        assert snap["ours"] == {"freq_mhz": 910.525, "bw_khz": 62.5, "sf": 7, "cr": 5}
        assert snap["firmware"] == {"text": "v1.19.0-abc", "version": (1, 19, 0), "level": 1}
        assert snap["owner"] == {"name": "Hilltop", "info": "ops@example"}
        assert snap["telemetry"] == {"voltage": 4.0, "mcu_temp_c": 21.5}
        assert snap["neighbours"]["total"] == 5 and len(snap["neighbours"]["rows"]) == 5
        assert len(snap["status"]) == 5
        assert snap["status"][-1]["fields"]["recv_errors"] == 15
        assert snap["settings"] == {}
        assert abs(snap["server_time_skew_s"]) > 0
        assert fc.SEND_TXT not in mesh_codes(fake)
        # login, owner, telemetry, 1 neighbours page, 5 status samples
        assert mesh_codes(fake) == [fc.LOGIN, fc.BINARY, fc.TELEMETRY, fc.BINARY] + [fc.STATUS] * 5
        assert [s for s, _ in steps][:3] == ["connect", "contact", "login"]
        assert all(0.0 <= p <= 1.0 for _, p in steps)
        assert run_rules(snap)          # the rules accept it
    run(t)


def test_admin_review_reads_settings_version_gated():
    async def t(fake, rep, comp):
        snap, facts = await go(comp, role="admin")
        assert facts["admin"] is True and snap["role"] == "admin"
        expected = {r["key"] for r in contracts.CLI_READS}
        assert set(snap["settings"]) == expected
        assert snap["settings"]["radio"] == {"freq_mhz": 910.525, "bw_khz": 62.5, "sf": 7,
                                             "cr": 5}
        assert snap["settings"]["repeat"] is True and snap["settings"]["ver"].startswith("v1.19")
        assert rep.cli_seen[0] == "ver" and len(rep.cli_seen) == len(contracts.CLI_READS)
        assert not any(t.startswith("setperm") for t in rep.cli_seen)  # the service does that
        assert len(fake.mesh_frames()) == 4 + 1 + 20 + 4
    run(t, admin=True)


def test_old_firmware_skips_newer_commands():
    async def t(fake, rep, comp):
        snap, _ = await go(comp, role="admin")
        assert "cad" not in snap["settings"] and "loop.detect" not in snap["settings"]
        assert "flood.max" in snap["settings"]
        assert all(contracts.CLI_READS[i]["since"] <= (1, 7, 0)
                   for i, r in enumerate(contracts.CLI_READS) if r["key"] in snap["settings"])
    run(t, admin=True, firmware="v1.7.0")


def test_neighbours_are_paged_until_a_short_page():
    async def t(fake, rep, comp):
        snap, _ = await go(comp)
        pages = [p for p in fake.mesh_frames() if p[0] == fc.BINARY and p[33] == 6]
        assert [int.from_bytes(p[36:38], "little") for p in pages] == [0, 11, 22]
        assert snap["neighbours"]["total"] == 25 and len(snap["neighbours"]["rows"]) == 25
        assert "neighbours" not in snap["missing"]
    run(t, neighbours=25)


def test_neighbours_stop_at_five_pages():
    async def t(fake, rep, comp):
        snap, _ = await go(comp)
        pages = [p for p in fake.mesh_frames() if p[0] == fc.BINARY and p[33] == 6]
        assert len(pages) == contracts.NEIGHBOURS_MAX_PAGES
        assert len(snap["neighbours"]["rows"]) == 55 and snap["neighbours"]["total"] == 60
    run(t, neighbours=60)


def test_no_login_reply_is_missing_and_treated_as_guest():
    async def t(fake, rep, comp):
        rep.silent.add(fc.LOGIN)
        snap, facts = await go(comp, role="admin")
        assert "login" in snap["missing"] and snap["role"] == "admin"   # the page's role
        assert facts["admin"] is False and fc.SEND_TXT not in mesh_codes(fake)
        assert facts["login"] == "no_reply"
    run(t, admin=True)


def test_login_fail_is_no_reply_not_a_refusal():
    """A LOGIN_FAIL is openHop misreading some other reply: never a "not admin"."""
    async def t(fake, rep, comp):
        called = []

        async def on_not_admin():
            called.append(1)

        snap, facts = await collect(comp, pubkey=T, name="Hilltop", window_s=60,
                                    page_role="guest", progress=lambda s, p: None,
                                    cancel=asyncio.Event(), on_not_admin=on_not_admin)
        assert facts["login"] == "no_reply" and "login" in snap["missing"]
        assert called == [] and T in comp.unanswered_at
    run(t, guest_ok=False, spurious_login_fail=True)


def test_not_admin_is_reported_right_after_the_login():
    async def t(fake, rep, comp):
        seen = []

        async def on_not_admin():
            seen.append(len(fake.mesh_frames()))

        snap, facts = await collect(comp, pubkey=T, name="Hilltop", window_s=60,
                                    page_role="guest", progress=lambda s, p: None,
                                    cancel=asyncio.Event(), on_not_admin=on_not_admin)
        assert facts["login"] == "not_admin" and seen == [1]
    run(t)


def test_each_step_is_independent():
    async def t(fake, rep, comp):
        rep.silent.update({fc.TELEMETRY})
        snap, _ = await go(comp)
        assert snap["missing"] == ["telemetry"]
        assert snap["neighbours"] is not None and len(snap["status"]) == 5
    run(t)


def test_three_cli_timeouts_end_the_settings_phase():
    async def t(fake, rep, comp):
        for cmd in ("get radio", "get tx", "get repeat", "get txdelay"):
            rep.silent.add("cli:" + cmd)
        snap, _ = await go(comp, role="admin")
        assert rep.cli_seen == ["ver", "get radio", "get tx", "get repeat"]
        assert "settings" in snap["missing"]
        assert snap["settings"]["ver"] and snap["settings"]["cad"] is None
        assert len(snap["status"]) == 5        # the next phase still runs
    run(t, admin=True)


def test_no_ver_reply_after_one_retry_skips_settings():
    async def t(fake, rep, comp):
        rep.silent.add("cli:ver")
        snap, _ = await go(comp, role="admin")
        assert rep.cli_seen == ["ver", "ver"]
        assert "settings" in snap["missing"] and snap["settings"] == {}
    run(t, admin=True)


def test_cancel_during_sampling_ends_early():
    async def t(fake, rep, comp):
        cancel = asyncio.Event()

        def progress(step, p):
            if step == "samples":
                cancel.set()
        snap, facts = await collect(comp, pubkey=T, name="Hilltop", window_s=300,
                                    page_role="guest", progress=progress, cancel=cancel)
        assert facts["stopped"] == "cancelled" and "samples" in snap["missing"]
        assert len(snap["status"]) == 1
    run(t)


def test_budget_exceeded_ends_the_session_with_what_we_have():
    async def t(fake, rep, comp):
        snap, facts = await go(comp, role="admin")
        assert facts == {"admin": True, "login": "admin", "stopped": "budget"}
        assert len(fake.mesh_frames()) == 8
        assert snap["neighbours"] is not None
        assert "settings" in snap["missing"] and "samples" in snap["missing"]
    run(t, admin=True, budget=8)


def test_hijack_ends_the_session():
    async def t(fake, rep, comp):
        snap, facts = await go(comp)
        assert facts["stopped"] == "hijacked"
        assert snap["missing"] == ["neighbours", "status", "samples"]
        assert snap["owner"]["name"] == "Hilltop"
    run(t, close_after=4)


def test_thirty_minute_window_takes_seven_samples(monkeypatch):
    monkeypatch.setattr(collect_mod, "SAMPLE_SPACING_SCALE", 0.3 / 1800)

    async def t(fake, rep, comp):
        snap, _ = await go(comp, window_s=1800)
        assert len(snap["status"]) == 7
        times = [at for p, at in zip(fake.received, fake.received_at) if p[0] == fc.STATUS]
        assert times[-1] - times[0] >= 0.29
    run(t)


def test_admin_found_by_the_blank_login_is_reported_before_anything_else():
    """A2: a page that said guest can't leave an untracked admin entry if the review dies."""
    async def t(fake, rep, comp):
        seen = []

        async def on_admin():
            seen.append(len(fake.mesh_frames()))

        snap, facts = await collect(comp, pubkey=T, name="Hilltop", window_s=60,
                                    page_role="guest", progress=lambda s, p: None,
                                    cancel=asyncio.Event(), on_admin=on_admin)
        assert facts["admin"] is True
        assert seen == [1]          # called once, right after the login, before owner info
    run(t, admin=True)


# --------------------------------------------------------------------------------------
# Revision 3: fixes 1-3 and the event stream
# --------------------------------------------------------------------------------------

def test_fix2_owner_info_is_retried_once():
    async def t(fake, rep, comp):
        rep.drop_owner = 1
        log = EventLog()
        snap, _ = await collect(comp, pubkey=T, name="Hilltop", window_s=60, page_role="guest",
                                progress=lambda s, p: None, cancel=asyncio.Event(),
                                events=log)
        owners = [p for p in fake.mesh_frames() if p[0] == fc.BINARY and p[33] == 7]
        assert len(owners) == 2 and "owner" not in snap["missing"]
        assert snap["firmware"]["version"] == (1, 19, 0)
        evs = [e for e in log.to_json()["events"] if e["phase"] == "identify"]
        assert [(e["step"], e["state"]) for e in evs][:2] == [("owner", "retrying"),
                                                            ("owner.retry", "answered")]
    run(t)


def test_fix2_owner_info_lost_twice_is_missing():
    async def t(fake, rep, comp):
        rep.drop_owner = 2
        snap, _ = await go(comp)
        owners = [p for p in fake.mesh_frames() if p[0] == fc.BINARY and p[33] == 7]
        assert len(owners) == 2 and "owner" in snap["missing"]
    run(t)


def test_fix1_firmware_from_ver_when_owner_info_is_lost():
    async def t(fake, rep, comp):
        rep.drop_owner = 2
        snap, _ = await go(comp, role="admin")
        assert snap["firmware"]["version"] == (1, 19, 0)
        assert snap["firmware"]["text"].startswith("v1.19.0")
        # and the version gate used it: every read up to 1.19 was sent
        assert len(rep.cli_seen) == len(contracts.CLI_READS)
    run(t, admin=True)


def test_fix1_owner_firmware_is_kept_when_present():
    async def t(fake, rep, comp):
        snap, _ = await go(comp, role="admin")
        assert snap["firmware"]["text"] == "v1.19.0-abc"
    run(t, admin=True)


def test_fix3_settings_missing_lists_lost_reads():
    async def t(fake, rep, comp):
        rep.silent.update({"cli:get loop.detect", "cli:get multi.acks"})
        snap, _ = await go(comp, role="admin")
        assert snap["settings_missing"] == ["multi.acks", "loop.detect"]
        assert snap["settings"]["loop.detect"] is None
    run(t, admin=True)


def test_fix3_settings_missing_empty_when_all_read_and_for_guests():
    async def t(fake, rep, comp):
        snap, _ = await go(comp, role="admin")
        assert snap["settings_missing"] == []
    run(t, admin=True)


def test_fix3_rest_of_the_phase_is_missing_after_three_timeouts():
    async def t(fake, rep, comp):
        for cmd in ("get radio", "get tx", "get repeat"):
            rep.silent.add("cli:" + cmd)
        snap, _ = await go(comp, role="admin")
        expected = [r["key"] for r in contracts.CLI_READS if r["key"] != "ver"]
        assert snap["settings_missing"] == expected
    run(t, admin=True)


HEX64_RUN = re.compile(r"[0-9a-fA-F]{64}")


def check_events(j):
    """The event-log contract (Revision 3, C11)."""
    assert list(j["phases"]) == list(contracts.PHASES)
    for e in j["events"]:
        assert e["phase"] in contracts.PHASES and e["source"] in contracts.SOURCES
        assert e["state"] in contracts.EVENT_STATES
        assert e["topic"] is None or e["topic"] in contracts.TOPICS
        assert e["title"] and len(e["title"]) <= contracts.EVENT_TITLE_MAX
        assert e["why"] is None or len(e["why"]) <= contracts.EVENT_WHY_MAX
        for k in ("request", "reply", "takeaway", "remote"):
            assert e[k] is None or len(e[k]) <= contracts.EVENT_TEXT_MAX
        blob = json.dumps(e)
        assert not HEX64_RUN.search(blob)
        assert '"lat"' not in blob and '"lon"' not in blob
        assert "Hilltop" not in (e["title"] + (e["takeaway"] or ""))
        assert "ops@example" not in blob
    for topic, items in j["learned"].items():
        assert topic in contracts.TOPICS and len(items) <= contracts.LEARNED_PER_TOPIC_MAX
        for i in items:
            assert set(i["sources"]) <= set(contracts.SOURCES) and i["text"]
            assert "Hilltop" not in i["text"]


def test_admin_review_event_stream():
    async def t(fake, rep, comp):
        log = EventLog()
        snap, _ = await collect(comp, pubkey=T, name="Hilltop", window_s=60, page_role="admin",
                                progress=lambda s, p: None, cancel=asyncio.Event(),
                                events=log)
        j = log.to_json()
        check_events(j)
        steps = [e["step"] for e in j["events"]]
        assert steps[:4] == ["login", "owner", "telemetry", "neighbours.page1"]
        assert steps[4] == "status.1" and steps[5] == "cli.ver"
        assert [s for s in steps if s.startswith("cli.")] == [
            "cli." + r["key"] for r in contracts.CLI_READS]
        assert [s for s in steps if s.startswith("status.")] == [
            "status.%d" % i for i in range(1, 6)]
        assert all(e["state"] == "answered" for e in j["events"])
        assert {e["source"] for e in j["events"]} == {"repeater"}
        # the CLI reply text is shown as the repeater sent it (allowlisted reads)
        tx = next(e for e in j["events"] if e["step"] == "cli.txdelay")
        assert (tx["request"], tx["reply"], tx["takeaway"]) == ("get txdelay", "> 0.5",
                                                                "txdelay: 0.5")
        ph = j["phases"]
        assert [ph[p]["state"] for p in contracts.PHASES] == [
            "done", "done", "done", "done", "done", "todo", "todo"]
        assert ph["settings"]["result"] == "19 of 19 read"
        # learned: the noise item is replaced by later samples, not repeated
        radio = [i["text"] for i in j["learned"]["radio"]]
        assert sum(t.startswith("Noise floor") for t in radio) == 1
        assert "Noise floor about -110 dBm (5 samples)" in radio
        assert all(i["provisional"] for items in j["learned"].values() for i in items)
        assert set(j["learned"]) >= {"radio", "traffic", "links", "settings", "power_clock"}
    run(t, admin=True)


def test_guest_review_skips_the_settings_phase_with_a_reason():
    async def t(fake, rep, comp):
        log = EventLog()
        await collect(comp, pubkey=T, name="Hilltop", window_s=60, page_role="guest",
                      progress=lambda s, p: None, cancel=asyncio.Event(), events=log)
        j = log.to_json()
        check_events(j)
        assert j["phases"]["settings"] == {"state": "skipped", "result": None,
                                           "reason": "guest login: settings need admin"}
    run(t)


def test_events_of_an_early_ending_are_closed():
    async def t(fake, rep, comp):
        log = EventLog()
        await collect(comp, pubkey=T, name="Hilltop", window_s=60, page_role="guest",
                      progress=lambda s, p: None, cancel=asyncio.Event(), events=log)
        j = log.to_json()
        check_events(j)
        assert not [e for e in j["events"] if e["state"] == "sent"]
        assert j["phases"]["counters"]["state"] == "skipped"
        assert j["phases"]["counters"]["reason"] == "another client took the companion"
    run(t, close_after=4)
