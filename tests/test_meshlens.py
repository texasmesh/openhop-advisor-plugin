import json
import os
import time

import pytest

from advisor.contracts import MESHLENS_MAX_BYTES, MESHLENS_NODES_MAX, MESHLENS_RUNTIME
from advisor.meshlens import read_meshlens

NOW = 1_797_370_600.0
TARGET = "48e651" + "ab" * 28 + "cd"          # 64 hex
assert len(TARGET) == 64


def pk(prefix: str, n: int = 0) -> str:
    return (prefix + f"{n:06x}").ljust(64, "0")


def doc(**over):
    d = {
        "version": "1.0.0", "updated_at": NOW - 12,
        "collisions": {"1": [], "2": [], "3": []},
        "map": {"nodes": [{
            "pubkey": TARGET, "name": "Target", "type": "Repeater", "lat": 30.5, "lon": -97.7,
            "last_seen": NOW - 100, "first_seen": NOW - 9e5, "advert_count": 40,
            "has_trail": False}]},
    }
    d.update(over)
    return d


@pytest.fixture
def plugins(tmp_path):
    return tmp_path


def runtime(plugins):
    p = plugins.joinpath(*MESHLENS_RUNTIME)
    p.parent.mkdir(parents=True, exist_ok=True)
    return p


def put(plugins, d):
    p = runtime(plugins)
    p.write_text(d if isinstance(d, str) else json.dumps(d))
    return p


def read(plugins, key=TARGET):
    return read_meshlens(plugins, key, now=NOW)


def test_happy_path(plugins):
    put(plugins, doc())
    st, ctx = read(plugins)
    assert st["state"] == "used" and st["detail"] == "updated 12 s ago"
    assert st["updated_at"] == NOW - 12
    assert ctx["target"]["name"] == "Target" and ctx["target"]["advert_count"] == 40
    assert ctx["collisions"] == {"1": [], "2": [], "3": []}
    assert TARGET[:12] in ctx["nodes"]


def test_not_installed(plugins):
    st, ctx = read(plugins)
    assert st["state"] == "not_installed" and ctx is None


def test_plugins_dir_is_a_file(plugins, tmp_path):
    f = tmp_path / "afile"
    f.write_text("x")
    st, ctx = read_meshlens(f, TARGET, now=NOW)
    assert st["state"] == "not_installed" and ctx is None


def test_bad_target_key(plugins):
    put(plugins, doc())
    st, ctx = read(plugins, "nothex")
    assert st["state"] == "invalid" and ctx is None


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no FIFOs here")
def test_fifo_does_not_hang(plugins):
    p = runtime(plugins)
    os.mkfifo(p)
    t0 = time.monotonic()
    st, ctx = read(plugins)
    assert time.monotonic() - t0 < 2
    assert st["state"] == "invalid" and ctx is None


def test_symlink_refused(plugins, tmp_path):
    real = tmp_path / "real.json"
    real.write_text(json.dumps(doc()))
    p = runtime(plugins)
    p.symlink_to(real)
    st, ctx = read(plugins)
    assert st["state"] == "invalid" and ctx is None


def test_directory_refused(plugins):
    runtime(plugins).mkdir()
    st, ctx = read(plugins)
    assert st["state"] == "invalid" and ctx is None


def test_five_mib_refused(plugins):
    p = runtime(plugins)
    p.write_bytes(b" " * (5 << 20))
    st, ctx = read(plugins)
    assert st["state"] == "invalid" and "large" in st["detail"] and ctx is None


def test_exactly_cap_plus_one_refused(plugins):
    runtime(plugins).write_bytes(b" " * (MESHLENS_MAX_BYTES + 1))
    assert read(plugins)[0]["state"] == "invalid"


def test_truncated_json(plugins):
    s = json.dumps(doc())
    put(plugins, s[: len(s) // 2])
    st, ctx = read(plugins)
    assert st["state"] == "invalid" and st["detail"] == "file is not valid JSON" and ctx is None


@pytest.mark.parametrize("text", ["NaN", '{"updated_at": Infinity}', "[" * 100000, "", "[]"])
def test_garbage_json(plugins, text):
    put(plugins, text)
    st, ctx = read(plugins)
    assert st["state"] == "invalid" and ctx is None


@pytest.mark.parametrize("version", ["2.0.0", "0.9", "", None, 1, "x1.0"])
def test_wrong_version(plugins, version):
    put(plugins, doc(version=version))
    st, ctx = read(plugins)
    assert st["state"] == "invalid" and ctx is None


def test_minor_version_ok(plugins):
    put(plugins, doc(version="1.7.2"))
    assert read(plugins)[0]["state"] == "used"


def test_stale(plugins):
    put(plugins, doc(updated_at=NOW - 601))
    st, ctx = read(plugins)
    assert st["state"] == "stale" and ctx is None and st["updated_at"] == NOW - 601


def test_fresh_boundary(plugins):
    put(plugins, doc(updated_at=NOW - 600))
    assert read(plugins)[0]["state"] == "used"


def test_future(plugins):
    put(plugins, doc(updated_at=NOW + 61))
    st, ctx = read(plugins)
    assert st["state"] == "stale" and ctx is None


def test_slightly_future_ok(plugins):
    put(plugins, doc(updated_at=NOW + 59))
    st, ctx = read(plugins)
    assert st["state"] == "used" and st["detail"] == "updated 0 s ago"


@pytest.mark.parametrize("missing", ["version", "updated_at", "collisions", "map"])
def test_missing_keys(plugins, missing):
    d = doc()
    del d[missing]
    put(plugins, d)
    st, ctx = read(plugins)
    assert st["state"] == "invalid" and ctx is None


@pytest.mark.parametrize("bad", [
    {"collisions": []}, {"map": []}, {"map": {}}, {"map": {"nodes": {}}},
    {"updated_at": "now"}, {"updated_at": True}])
def test_wrong_types(plugins, bad):
    put(plugins, doc(**bad))
    assert read(plugins)[0]["state"] == "invalid"


def test_details_never_carry_exception_text(plugins):
    put(plugins, "{not json " + "A" * 50)
    st, _ = read(plugins)
    assert "AAAA" not in st["detail"] and "line" not in st["detail"]


def test_hostile_names(plugins):
    hostile = "‮evil⁦" + "x" * 500 + "\x00\x1b[31m"
    d = doc()
    d["map"]["nodes"][0]["name"] = hostile
    d["map"]["nodes"].append({"pubkey": pk("aa", 1), "name": hostile, "type": "Repeater",
                              "lat": 1.0, "lon": 2.0})
    d["collisions"]["1"] = [{"prefix": TARGET[:2], "nodes": [
        {"pubkey": pk(TARGET[:2], 2), "name": hostile, "active": True}]}]
    put(plugins, d)
    _, ctx = read(plugins)
    names = [ctx["target"]["name"], ctx["nodes"][pk("aa", 1)[:12]]["name"],
             ctx["collisions"]["1"][0]["name"]]
    for n in names:
        assert len(n) <= 32 and "‮" not in n and "⁦" not in n
        assert "\x00" not in n and "\x1b" not in n


def test_non_string_name(plugins):
    d = doc()
    d["map"]["nodes"][0]["name"] = {"a": 1}
    put(plugins, d)
    assert read(plugins)[1]["target"]["name"] == ""


def test_zero_zero_and_bad_positions_dropped(plugins):
    d = doc()
    base = {"type": "Repeater", "name": "n"}
    d["map"]["nodes"] += [
        {**base, "pubkey": pk("01"), "lat": 0, "lon": 0},
        {**base, "pubkey": pk("02"), "lat": 0.0, "lon": 0.0},
        {**base, "pubkey": pk("03"), "lat": 91, "lon": 0},
        {**base, "pubkey": pk("04"), "lat": 0, "lon": 181},
        {**base, "pubkey": pk("05"), "lat": None, "lon": 3},
        {**base, "pubkey": pk("06"), "lat": "3", "lon": 3},
        {**base, "pubkey": pk("07"), "lat": True, "lon": 3},
        {**base, "pubkey": pk("08"), "lat": 0, "lon": 5},       # valid: only (0,0) is dropped
    ]
    put(plugins, d)
    _, ctx = read(plugins)
    assert set(ctx["nodes"]) == {TARGET[:12], pk("08")[:12]}


def test_nan_position_rejected_by_parser(plugins):
    d = json.dumps(doc()).replace("30.5", "NaN")
    put(plugins, d)
    assert read(plugins)[0]["state"] == "invalid"


def test_target_with_bad_position_is_none(plugins):
    d = doc()
    d["map"]["nodes"][0]["lat"] = 0
    d["map"]["nodes"][0]["lon"] = 0
    put(plugins, d)
    st, ctx = read(plugins)
    assert st["state"] == "used" and ctx["target"] is None


def test_target_absent(plugins):
    put(plugins, doc())
    st, ctx = read(plugins, pk("99"))
    assert st["state"] == "used" and ctx["target"] is None
    assert ctx["collisions"] == {"1": [], "2": [], "3": []}


def test_target_key_case_insensitive(plugins):
    put(plugins, doc())
    assert read(plugins, TARGET.upper())[1]["target"]["name"] == "Target"


def test_only_repeaters_in_nodes(plugins):
    d = doc()
    for i, t in enumerate(["Chat Node", "Room Server", "Sensor", "Bogus"]):
        d["map"]["nodes"].append({"pubkey": pk("c0", i), "name": t, "type": t,
                                  "lat": 1.0, "lon": 1.0})
    put(plugins, d)
    _, ctx = read(plugins)
    assert set(ctx["nodes"]) == {TARGET[:12]}


def test_target_may_be_non_repeater(plugins):
    d = doc()
    d["map"]["nodes"][0]["type"] = "Room Server"
    put(plugins, d)
    _, ctx = read(plugins)
    assert ctx["target"]["type"] == "Room Server" and ctx["nodes"] == {}


def test_junk_rows_skipped(plugins):
    d = doc()
    d["map"]["nodes"] += [None, 5, "x", {"pubkey": 5}, {"pubkey": "zz"},
                          {"pubkey": "ab" * 31}, {"name": "no key"}]
    put(plugins, d)
    st, ctx = read(plugins)
    assert st["state"] == "used" and list(ctx["nodes"]) == [TARGET[:12]]


def group(prefix, members):
    return {"prefix": prefix, "nodes": [
        {"pubkey": k, "name": n, "last_seen": NOW, "active": a} for k, n, a in members]}


@pytest.mark.parametrize("n", [1, 2, 3])
def test_collisions_at_each_size(plugins, n):
    pre = TARGET[: 2 * n]
    other = pk(pre, 7)
    d = doc()
    d["collisions"][str(n)] = [
        group("ff" * n, [(pk("ff" * n, 1), "elsewhere", True)]),
        group(pre, [(TARGET, "Target", True), (other, "Roxy", True),
                    (pk(pre, 8), "Old", False)]),
    ]
    put(plugins, d)
    _, ctx = read(plugins)
    got = ctx["collisions"][str(n)]
    assert got == [{"pubkey": other, "name": "Roxy", "active": True},
                   {"pubkey": pk(pre, 8), "name": "Old", "active": False}]
    for m in (1, 2, 3):
        if m != n:
            assert ctx["collisions"][str(m)] == []


def test_collision_junk_and_active_strictness(plugins):
    pre = TARGET[:2]
    d = doc()
    d["collisions"]["1"] = [
        "junk", {"prefix": pre, "nodes": "nope"},
        {"prefix": pre, "nodes": [
            None, {"pubkey": "short", "name": "x"},
            {"pubkey": pk(pre, 1), "name": "A", "active": "yes"},
            {"pubkey": pk(pre, 2), "name": "B", "active": True}]}]
    d["collisions"]["2"] = "bad"
    put(plugins, d)
    _, ctx = read(plugins)
    assert [(c["name"], c["active"]) for c in ctx["collisions"]["1"]] == [
        ("A", False), ("B", True)]
    assert ctx["collisions"]["2"] == []


def test_collision_group_cap(plugins):
    pre = TARGET[:2]
    d = doc()
    d["collisions"]["1"] = [group(pre, [(pk(pre, i), f"n{i}", True) for i in range(1, 500)])]
    put(plugins, d)
    assert len(read(plugins)[1]["collisions"]["1"]) == 200


def test_nodes_cap_2000(plugins):
    d = doc()
    d["map"]["nodes"] += [{"pubkey": pk("aa", i), "name": f"r{i}", "type": "Repeater",
                           "lat": 10.0, "lon": 10.0} for i in range(1, 2600)]
    put(plugins, d)
    _, ctx = read(plugins)
    assert len(ctx["nodes"]) == MESHLENS_NODES_MAX
    assert TARGET[:12] in ctx["nodes"]          # the target row came first


def test_target_found_even_past_node_cap(plugins):
    d = doc()
    rows = [{"pubkey": pk("aa", i), "name": "r", "type": "Repeater", "lat": 10.0, "lon": 10.0}
            for i in range(1, 2100)]
    d["map"]["nodes"] = rows + d["map"]["nodes"]
    put(plugins, d)
    _, ctx = read(plugins)
    assert len(ctx["nodes"]) == MESHLENS_NODES_MAX and ctx["target"]["name"] == "Target"


def test_node_fields_validated(plugins):
    d = doc()
    d["map"]["nodes"].append({
        "pubkey": pk("ab"), "name": "x", "type": "Repeater", "lat": 1, "lon": 2,
        "first_seen": "yesterday", "last_seen": 5.5,
        "advert_count": -3})
    put(plugins, d)
    n = read(plugins)[1]["nodes"][pk("ab")[:12]]
    assert n["first_seen"] is None and n["last_seen"] == 5.5 and n["advert_count"] is None
    assert n["lat"] == 1.0 and isinstance(n["lat"], float)


def test_file_not_modified(plugins):
    p = put(plugins, doc())
    before = (p.read_bytes(), p.stat().st_mtime_ns)
    read(plugins)
    assert (p.read_bytes(), p.stat().st_mtime_ns) == before


def test_numbers_too_big_for_a_float_are_dropped(plugins):
    """A JSON integer like 10**400 parses fine but float() overflows: it reads as missing."""
    d = doc()
    d["map"]["nodes"][0].update(first_seen=10**400, last_seen=-(10**400))
    d["map"]["nodes"].append({"pubkey": pk("09"), "type": "Repeater", "name": "n",
                              "lat": 10**400, "lon": 3})
    put(plugins, d)
    st, ctx = read(plugins)
    assert st["state"] == "used"
    assert set(ctx["nodes"]) == {TARGET[:12]}
    assert ctx["target"]["first_seen"] is None and ctx["target"]["last_seen"] is None
    put(plugins, doc(updated_at=10**400))
    st, ctx = read(plugins)
    assert st["state"] in ("invalid", "stale") and ctx is None
