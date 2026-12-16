"""Audit additions (1.0.0 readiness): the A12 request budget as a whole (collect retries plus
the self-revoke) under total packet loss, for each review window and role."""


import pytest

from advisor import collect as collect_mod
from advisor import contracts
from advisor.ledger import Ledger

import fake_companion as fc
from test_service import Clock, OWN, T, fast, ok, review, runtime, wait_review, with_fake  # noqa: F401


@pytest.fixture(autouse=True)
def quick_retries(monkeypatch):
    monkeypatch.setattr(collect_mod, "RETRY_DELAY_SCALE", 0.01)


@pytest.mark.parametrize("window_s", [60, 1800])
@pytest.mark.parametrize("admin", [False, True])
def test_total_loss_with_a_known_route_never_exceeds_45_mesh_requests(openhop, window_s, admin):
    """Every request but the login is lost, the route is known so retries are allowed: the
    whole review, self-revoke included, stays within MAX_MESH_REQUESTS_PER_REVIEW, and an
    admin login is never forgotten."""
    async def t(service, fake, rep):
        await review(service, admin=admin, window_s=window_s)
        r = await wait_review(service)
        assert r["state"] in ("done", "failed")
        frames = fake.mesh_frames()
        assert len(frames) <= contracts.MAX_MESH_REQUESTS_PER_REVIEW, len(frames)
        rt = runtime(openhop)
        if admin:
            setperm = [p for p in frames if p[0] == fc.SEND_TXT
                       and p[13:].decode() == "setperm %s 0" % OWN]
            assert 1 <= len(setperm) <= 2                       # sent, and resent at most once
            # the setperm reply was lost too and the login still says admin: kept, not cleared
            assert [e["pubkey"] for e in rt["ledger"]["pending"]] == [T]
    with_fake(t, openhop, admin=admin, route_after_login=0, lose=lambda code: True)


def test_total_loss_on_an_unknown_route_never_retries(openhop):
    async def t(service, fake, rep):
        await review(service, admin=False, window_s=300)
        await wait_review(service)
        # login, owner info, telemetry, neighbours, then status until its phase gives up (the
        # first sample plus three more): each exactly once, a retry would add frames
        assert [p[0] for p in fake.mesh_frames()] == [fc.LOGIN, fc.BINARY, fc.TELEMETRY,
                                                      fc.BINARY, fc.STATUS, fc.STATUS,
                                                      fc.STATUS, fc.STATUS]
    with_fake(t, openhop, route_after_login=None, lose=lambda code: True)


@pytest.mark.parametrize("budget", [10, 20, 30, 45])
def test_a_small_review_budget_still_leaves_room_for_the_self_revoke(openhop, monkeypatch, budget):
    monkeypatch.setattr(contracts, "MAX_MESH_REQUESTS_PER_REVIEW", budget)

    async def t(service, fake, rep):
        await review(service, admin=True, window_s=300)
        await wait_review(service)
        frames = fake.mesh_frames()
        assert len(frames) <= budget
        assert frames[-1][0] == fc.LOGIN and frames[-2][0] == fc.SEND_TXT
        assert frames[-2][13:].decode() == "setperm %s 0" % OWN
        assert Ledger(openhop.data / "revoke.json").pending() == []
    with_fake(t, openhop, admin=True, route_after_login=0)
