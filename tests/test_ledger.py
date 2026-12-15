import json
import os
import stat
import time

import pytest

from advisor.constants import LEDGER_MAX
from advisor.ledger import KeyConflict, Ledger, LedgerError, LedgerFull

PK = "ab" * 32
PK2 = "cd" * 32
KEY = "10" * 32
KEY2 = "20" * 32


def test_missing_is_empty(tmp_path):
    assert Ledger(str(tmp_path / "l.json")).pending() == []


def test_add_writes_the_full_entry(tmp_path):
    led = Ledger(str(tmp_path / "l.json"))
    before = time.time()
    led.add(PK, "Hilltop", KEY)
    [e] = led.pending()
    assert e == {"pubkey": PK, "name": "Hilltop", "since": e["since"], "advisor_key": KEY,
                 "status": "pending", "last_error": None, "last_try": None,
                 "next_try": None, "tries": 0}
    assert e["since"] >= before


def test_add_again_rearms_with_a_later_since(tmp_path):
    led = Ledger(str(tmp_path / "l.json"))
    led.add(PK, "Hilltop", KEY)
    first = led.pending()[0]["since"]
    led.update(PK, status="still_admin", last_error="x", tries=3, next_try=5.0, last_try=4.0)
    led.add(PK, "Renamed", KEY)
    [e] = led.pending()
    assert e["since"] > first and e["name"] == "Hilltop"
    assert (e["status"], e["last_error"], e["tries"], e["next_try"]) == ("pending", None, 0, None)
    assert e["last_try"] == 4.0


def test_add_for_another_key_is_a_conflict(tmp_path):
    led = Ledger(str(tmp_path / "l.json"))
    led.add(PK, "a", KEY)
    with pytest.raises(KeyConflict):
        led.add(PK, "a", KEY2)
    assert led.pending()[0]["advisor_key"] == KEY


def test_persists_mode_and_name_cap(tmp_path):
    path = tmp_path / "l.json"
    Ledger(str(path)).add(PK, "n" * 50, KEY)
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert len(Ledger(str(path)).pending()[0]["name"]) == 32
    assert json.loads(path.read_text())["schema"] == 1
    assert [f.name for f in tmp_path.iterdir()] == ["l.json"]


def test_update_and_clear(tmp_path):
    led = Ledger(str(tmp_path / "l.json"))
    led.add(PK, "a", KEY)
    led.add(PK2, "b", KEY)
    assert led.update(PK, last_error="e" * 500, status="unconfirmed") is True
    assert led.update("ef" * 32, last_error="ignored") is False
    assert len(led.pending()[0]["last_error"]) == 120
    assert led.pending()[0]["status"] == "unconfirmed"
    assert led.clear(PK) is True
    assert [e["pubkey"] for e in led.pending()] == [PK2]
    assert led.clear(PK) is False


@pytest.mark.parametrize("fields", [
    {"status": "gone"}, {"tries": -1}, {"tries": True}, {"next_try": "soon"},
    {"last_error": 7}, {"since": 1.0}, {"advisor_key": KEY2}, {"name": "x"},
])
def test_update_refuses_bad_or_fixed_fields(tmp_path, fields):
    led = Ledger(str(tmp_path / "l.json"))
    led.add(PK, "a", KEY)
    with pytest.raises(ValueError):
        led.update(PK, **fields)


def test_compare_and_clear(tmp_path):
    led = Ledger(str(tmp_path / "l.json"))
    led.add(PK, "a", KEY)
    read = led.pending()[0]["since"]
    led.add(PK, "a", KEY)                   # a newer login was tracked after the check began
    assert led.clear(PK, if_since_le=read) is False
    assert len(led.pending()) == 1
    assert led.clear(PK, if_since_le=led.pending()[0]["since"]) is True
    assert led.pending() == []


def test_cap_refuses_new_entries_and_never_evicts(tmp_path):
    led = Ledger(str(tmp_path / "l.json"))
    keys = ["%064x" % (i + 1) for i in range(LEDGER_MAX)]
    for k in keys:
        led.add(k, "x", KEY)
    with pytest.raises(LedgerFull):
        led.add(PK, "x", KEY)
    assert [e["pubkey"] for e in led.pending()] == keys
    led.add(keys[0], "x", KEY)              # re-arming one already tracked is fine


def test_older_entries_are_migrated(tmp_path):
    path = tmp_path / "l.json"
    path.write_text(json.dumps({"schema": 1, "pending": [
        {"pubkey": PK, "name": "Old", "since": 5, "last_error": "x"}]}))
    [e] = Ledger(str(path)).pending()
    assert e == {"pubkey": PK, "name": "Old", "since": 5.0, "advisor_key": None,
                 "status": "pending", "last_error": "x", "last_try": None, "next_try": None,
                 "tries": 0}
    with pytest.raises(KeyConflict):         # an unknown old key is never silently re-keyed
        Ledger(str(path)).add(PK, "Old", KEY)


def test_invalid_pubkey(tmp_path):
    led = Ledger(str(tmp_path / "l.json"))
    for bad in ("", "AB" * 32, "ab", None):
        with pytest.raises(ValueError):
            led.add(bad, "x", KEY)
        with pytest.raises(ValueError):
            led.add(PK, "x", bad)


@pytest.mark.skipif(not hasattr(os, "O_NOFOLLOW"), reason="no O_NOFOLLOW")
def test_symlink_refused(tmp_path):
    target = tmp_path / "real.json"
    target.write_text("{}")
    link = tmp_path / "l.json"
    link.symlink_to(target)
    led = Ledger(str(link))
    with pytest.raises(LedgerError):
        led.pending()
    with pytest.raises(LedgerError):
        led.add(PK, "a", KEY)
    assert target.read_text() == "{}"


@pytest.mark.parametrize("content", [
    "{not json",
    json.dumps({"schema": 1, "pending": [{"pubkey": "bad"}]}),
    json.dumps({"schema": 2, "pending": []}),
    json.dumps({"schema": 1, "pending": [{"pubkey": PK, "since": 1, "status": "gone"}]}),
    json.dumps({"schema": 1, "pending": [{"pubkey": PK, "since": 1, "advisor_key": "x"}]}),
    json.dumps({"schema": 1, "pending": [{"pubkey": PK, "since": 1},
                                         {"pubkey": PK, "since": 2}]}),
])
def test_corrupt_fails_closed_and_is_left_untouched(tmp_path, caplog, content):
    path = tmp_path / "l.json"
    path.write_text(content)
    led = Ledger(str(path))
    with caplog.at_level("WARNING"):
        with pytest.raises(LedgerError):
            led.pending()
    assert "unreadable" in caplog.text
    for call in (lambda: led.add(PK, "a", KEY), lambda: led.clear(PK),
                 lambda: led.update(PK, status="pending")):
        with pytest.raises(LedgerError):
            call()
    assert path.read_text() == content
    assert [f.name for f in tmp_path.iterdir()] == ["l.json"]
