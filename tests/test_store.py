import inspect
import os
import stat

import pytest

from advisor.store import Store

PK = "ab" * 32
PK2 = "cd" * 32


def rid(i):
    return f"r-{1700000000000 + i:013d}-abc123"


def make(i, pubkey=PK, name="Hilltop", sev=("problem", "fine")):
    report = {"review_id": rid(i), "pubkey": pubkey, "name": name, "finished_at": 1000.0 + i,
              "findings": [{"id": "x", "severity": s} for s in sev]}
    snap = {"firmware": {"text": "v1.19.0"}, "target": {"pubkey": pubkey}}
    return report, snap


def save(st, i, **kw):
    r, s = make(i, **kw)
    st.save_review(r, s, started_at=900.0 + i, window_s=300, role="admin")


@pytest.fixture
def st(tmp_path):
    s = Store(str(tmp_path / "data" / "advisor.db"))
    yield s
    s.close()


def mode(p):
    return stat.S_IMODE(os.stat(p).st_mode)


def test_modes(tmp_path):
    p = tmp_path / "d" / "advisor.db"
    Store(str(p)).close()
    assert mode(p) == 0o600
    assert mode(p.parent) == 0o700


def test_pragmas(st):
    assert st._db.execute("PRAGMA secure_delete").fetchone()[0] == 1
    assert st._db.execute("PRAGMA journal_mode").fetchone()[0] == "wal"


def test_per_pubkey_cap(st):
    for i in range(21):
        save(st, i)
    h = st.history(PK)
    assert len(h) == 20
    assert st.report(rid(0)) is None
    assert st.report(rid(1)) is not None


def test_total_cap(st):
    for i in range(501):
        save(st, i, pubkey=f"{i % 100:02x}" * 32, name=f"n{i}")
    n = st._db.execute("SELECT COUNT(*) FROM reviews").fetchone()[0]
    assert n == 500
    assert st.report(rid(0)) is None
    assert st.report(rid(500)) is not None


def test_history_counts_and_order(st):
    save(st, 1, sev=("problem", "problem", "check"))
    save(st, 2, sev=("fine", "unknown"))
    h = st.history(PK)
    assert [x["review_id"] for x in h] == [rid(2), rid(1)]
    assert h[1]["counts"] == {"problem": 2, "check": 1, "unknown": 0, "fine": 0}
    assert h[0]["counts"] == {"problem": 0, "check": 0, "unknown": 1, "fine": 1}
    assert h[0]["fw"] == "v1.19.0" and h[0]["window_s"] == 300 and h[0]["role"] == "admin"


def test_report_and_previous(st):
    for i in (1, 2, 3):
        save(st, i)
    assert st.report(rid(2))["review_id"] == rid(2)
    assert st.report("nope") is None
    assert st.previous_report(PK, 1003.0)["review_id"] == rid(2)
    assert st.previous_report(PK, 1001.0) is None
    assert st.previous_report(PK2, 9999.0) is None


def test_forget(st):
    save(st, 1)
    save(st, 2, pubkey=PK2, name="Other")
    assert st.forget(PK) == 1
    assert st.history(PK) == []
    assert st.pinned("Hilltop") is None
    assert st.pinned("Other") == PK2
    assert st.forget_all() == 1
    assert st.pins() == {}


def test_pins(st):
    save(st, 1)
    assert st.pinned("Hilltop") == PK
    save(st, 2, pubkey=PK2)  # same name, new key: first pin stays
    assert st.pinned("Hilltop") == PK
    st.pin("Hilltop", PK2)
    assert st.pins() == {"Hilltop": PK2}
    with pytest.raises(ValueError):
        st.pin("x", "nothex")


def test_pin_cap(st):
    for i in range(505):
        st.pin(f"n{i}", PK)
    assert len(st.pins()) == 500


def test_invalid_inputs(st):
    r, s = make(1)
    for bad in ("", "AB" * 32, "ab" * 31, None):
        r2 = dict(r, pubkey=bad)
        with pytest.raises(ValueError):
            st.save_review(r2, s, started_at=1.0, window_s=60, role="guest")
    for bad in ("r-1-abc123", "x", None, "r-1700000000001-ABC123"):
        with pytest.raises(ValueError):
            st.save_review(dict(r, review_id=bad), s, started_at=1.0, window_s=60,
                           role="guest")
    with pytest.raises(ValueError):
        st.history("zz")
    assert st.history(PK) == []


def test_hostile_name_is_inert(st):
    evil = "x'); DROP TABLE reviews;--"
    save(st, 1, name=evil)
    assert st.pinned(evil) == PK
    assert st.report(rid(1))["name"] == evil
    assert len(st.history(PK)) == 1


def test_no_password_api():
    for name, fn in inspect.getmembers(Store, inspect.isfunction):
        if name.startswith("_"):
            continue
        for p in inspect.signature(fn).parameters:
            assert "pass" not in p.lower() and "secret" not in p.lower(), (name, p)


def test_db_has_no_stray_secret(tmp_path):
    p = tmp_path / "advisor.db"
    s = Store(str(p))
    save(s, 1)
    s.close()
    assert b"hunter2" not in p.read_bytes()
