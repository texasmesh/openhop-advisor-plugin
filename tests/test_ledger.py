import json
import os
import stat

import pytest

from advisor.ledger import Ledger, LedgerError

PK = "ab" * 32
PK2 = "cd" * 32


def test_missing_is_empty(tmp_path):
    assert Ledger(str(tmp_path / "l.json")).pending() == []


def test_add_idempotent_keeps_since(tmp_path):
    led = Ledger(str(tmp_path / "l.json"))
    led.add(PK, "Hilltop")
    first = led.pending()[0]["since"]
    led.add(PK, "Renamed")
    p = led.pending()
    assert len(p) == 1 and p[0]["since"] == first and p[0]["name"] == "Hilltop"
    assert p[0]["last_error"] is None


def test_persists_mode_and_name_cap(tmp_path):
    path = tmp_path / "l.json"
    Ledger(str(path)).add(PK, "n" * 50)
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert len(Ledger(str(path)).pending()[0]["name"]) == 32
    assert json.loads(path.read_text())["schema"] == 1
    assert [f.name for f in tmp_path.iterdir()] == ["l.json"]


def test_set_error_and_clear(tmp_path):
    led = Ledger(str(tmp_path / "l.json"))
    led.add(PK, "a")
    led.add(PK2, "b")
    led.set_error(PK, "e" * 500)
    led.set_error("ef" * 32, "ignored")
    assert len(led.pending()[0]["last_error"]) == 120
    led.clear(PK)
    assert [e["pubkey"] for e in led.pending()] == [PK2]
    led.clear(PK)


def test_invalid_pubkey(tmp_path):
    led = Ledger(str(tmp_path / "l.json"))
    for bad in ("", "AB" * 32, "ab", None):
        with pytest.raises(ValueError):
            led.add(bad, "x")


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
        led.add(PK, "a")
    assert target.read_text() == "{}"


def test_corrupt_recovered(tmp_path, caplog):
    path = tmp_path / "l.json"
    path.write_text("{not json")
    led = Ledger(str(path))
    with caplog.at_level("WARNING"):
        assert led.pending() == []
    assert any(f.name.startswith("l.json.corrupt-") for f in tmp_path.iterdir())
    assert "unreadable" in caplog.text
    led.add(PK, "a")
    assert len(led.pending()) == 1


def test_wrong_shape_is_corrupt(tmp_path):
    path = tmp_path / "l.json"
    path.write_text(json.dumps({"schema": 1, "pending": [{"pubkey": "bad"}]}))
    assert Ledger(str(path)).pending() == []
    assert not path.exists()
