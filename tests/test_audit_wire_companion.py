"""Audit additions (1.0.0 readiness): wrong-but-plausible repeater output through the parsers
(A9), and the companion client's protocol-level failure paths (A4, A7, A11 neighbours)."""

import asyncio
import socket
import struct

import pytest

from advisor import contracts
from advisor import wire
from advisor.companion import (AdvisorCompanion, BudgetExceeded, CompanionError, Hijacked,
                               NotAllowed)
from advisor.wire import ParseError

import fake_companion as fc
from fake_companion import OTHER, TARGET, FakeCompanion

T = TARGET.hex()
REPLY_S = 0.3


# --------------------------------------------------------------------------------------
# CLI reply parsing: values that look plausible but are not what the firmware sends
# --------------------------------------------------------------------------------------

@pytest.mark.parametrize("kind, text, want", [
    ("float", "> 0.5", 0.5), ("float", "0.5", 0.5), ("float", "> -0.5", -0.5),
    ("float", "> 1e3", None), ("float", "> nan", None), ("float", "> inf", None),
    ("float", "> +1", None), ("float", "> .5", None), ("float", "> 5.", None),
    ("float", "> 0x10", None), ("float", "> 1_0", None), ("float", ">0.5", None),
    ("float", "> 1.2.3", None), ("float", "> 0.5 ms", None), ("float", "> 1 2", None),
    ("float", "> ١٢", None), ("float", "> １２", None),   # non-ASCII digits
    ("float", "> 100000", 100000.0), ("float", "> 100001", None), ("float", "> -1000", -1000.0),
    ("float", "> -1001", None), ("float", "> 1234567890", None),
    ("int", "> 14", 14), ("int", "> 14.0", None), ("int", "> -0", 0), ("int", "> 014", 14),
    ("int", "> ", None), ("int", "", None), ("int", "   ", None), ("int", ">", None),
    ("onoff", "> on", True), ("onoff", "> off", False), ("onoff", "> ON", None),
    ("onoff", "> 1", None), ("onoff", "> true", None), ("onoff", "> on off", None),
    ("loop", "> minimal", "minimal"), ("loop", "> Minimal", None), ("loop", "> loud", None),
    ("loop", "> off\n", "off"),
])
def test_cli_value_shapes(kind, text, want):
    assert wire.parse_cli_value(kind, text) == want


@pytest.mark.parametrize("text", ["??: af", "Error", "ERROR: bad", "ERR", "Err: x",
                                  "  Error: spaced", "> Error"[:0] + "Error: nope"])
def test_refusals_and_unknown_keys_are_not_values(text):
    for kind in ("int", "float", "onoff", "loop", "text", "radio"):
        assert wire.parse_cli_value(kind, text) is None


def test_a_text_value_that_starts_with_error_after_the_prompt_is_kept_as_text():
    # documented: the refusal check runs before "> " is stripped
    assert wire.parse_cli_value("text", "> Error Hill") == "Error Hill"


@pytest.mark.parametrize("text, want", [
    ("> 869.618,62.5,8,8", {"freq_mhz": 869.618, "bw_khz": 62.5, "sf": 8, "cr": 8}),
    ("> 869.618, 62.5 , 8 , 8", {"freq_mhz": 869.618, "bw_khz": 62.5, "sf": 8, "cr": 8}),
    ("> 62.5,869.618,8,8", None),                  # bandwidth and frequency swapped
    ("> 869.618,62.5,8", None), ("> 869.618,62.5,8,8,1", None), ("> 869.618,62.5,8,", None),
    ("> 869.618,62.5,8.0,8", None), ("> 869.618,62.5,13,8", None), ("> 869.618,62.5,4,8", None),
    ("> 869.618,62.5,8,4", None), ("> 869.618,62.5,8,9", None),
    ("> 149.999,62.5,8,8", None), ("> 2500.001,62.5,8,8", None),
    ("> 150,7,5,5", {"freq_mhz": 150.0, "bw_khz": 7.0, "sf": 5, "cr": 5}),
    ("> 2500,500,12,8", {"freq_mhz": 2500.0, "bw_khz": 500.0, "sf": 12, "cr": 8}),
    ("> 869.618,6.99,8,8", None), ("> 869.618,500.1,8,8", None),
    ("> nan,62.5,8,8", None), ("> 869.618,inf,8,8", None), ("> 8.6e2,62.5,8,8", None),
])
def test_radio_shapes(text, want):
    assert wire.parse_cli_value("radio", text) == want


def test_reply_length_limit_counts_bytes_not_characters():
    assert wire.parse_cli_value("text", "a" * 160) == "a" * 120
    with pytest.raises(ParseError):
        wire.parse_cli_value("text", "a" * 161)
    assert wire.parse_cli_value("text", "é" * 80) is not None          # 160 bytes
    with pytest.raises(ParseError):
        wire.parse_cli_value("text", "é" * 81)                         # 162 bytes
    with pytest.raises(ParseError):
        wire.parse_cli_value("text", "€" * 54)                         # 162 bytes
    # lone surrogate: no crash
    wire.parse_cli_value("text", "ok \ud800")


def test_text_values_are_cleaned_and_empty_after_cleaning_is_none():
    assert wire.parse_cli_value("text", "> \x00\x07‮ ") is None
    assert wire.parse_cli_value("text", "> v1.19\x1b[31m.0") == "v1.19 [31m.0"
    assert wire.parse_cli_value("text", "> a‮b​c\x85d") == "abc d"


def test_unknown_parse_kind_is_a_programming_error():
    with pytest.raises(ValueError):
        wire.parse_cli_value("bogus", "> 1")


@pytest.mark.parametrize("text, want", [
    ("v1.19.0-abcdef", (1, 19, 0)), ("1.19", (1, 19, 0)), ("MeshCore v1.9.1 (build)", (1, 9, 1)),
    ("build 2025.01.05 v1.9.1", (1, 9, 1)),         # a date is skipped, the real version found
    ("2025.01.05", None), ("v12345.1.1", None), ("version one", None), ("", None),
    ("x1.19.0", (1, 19, 0)), ("1.1000.0", None), ("v0.0.0", (0, 0, 0)),
    ("a" * 300 + " v1.2.3", None),                 # past the scan window
])
def test_version_shapes(text, want):
    assert wire.parse_version(text) == want


# --------------------------------------------------------------------------------------
# Status, neighbours, LPP, owner info
# --------------------------------------------------------------------------------------

@pytest.mark.parametrize("offset, fmt, name, since", contracts.STATUS_FIELDS)
def test_every_status_field_gate_is_exact_at_its_version(offset, fmt, name, since):
    raw = bytes([0xFF]) * 56
    if since == (0, 0, 0):
        assert wire.parse_status(raw, (0, 0, 0))[name] is not None
        return
    assert wire.parse_status(raw, since)[name] is not None
    below = (since[0], since[1], since[2] - 1) if since[2] else (since[0], since[1] - 1, 99)
    assert wire.parse_status(raw, below)[name] is None
    assert wire.parse_status(raw, None)[name] is None


def test_status_signed_fields_keep_their_sign():
    raw = bytearray(56)
    struct.pack_into("<h", raw, 4, -115)
    struct.pack_into("<h", raw, 6, -32768)
    struct.pack_into("<h", raw, 42, -8)
    st = wire.parse_status(bytes(raw), (1, 19, 0))
    assert (st["noise_floor"], st["last_rssi"], st["last_snr_x4"]) == (-115, -32768, -8)


@pytest.mark.parametrize("n", [0, 1, 47, 57, 100, 1000])
def test_status_lengths_outside_48_to_56_are_parse_errors(n):
    with pytest.raises(ParseError):
        wire.parse_status(bytes(n), (1, 19, 0))


def test_neighbour_rows_at_the_limits():
    page = contracts.NEIGHBOURS_PER_PAGE
    row = bytes(range(6)) + struct.pack("<Ib", 0xFFFFFFFF, -1)
    data = struct.pack("<HH", page, page) + row * page
    total, rows = wire.parse_neighbours(data)
    assert total == page and len(rows) == page
    assert rows[0] == {"prefix": "000102030405", "heard_secs_ago": 0xFFFFFFFF, "snr_db": -0.25}
    with pytest.raises(ParseError):
        wire.parse_neighbours(struct.pack("<HH", page + 1, page + 1) + row * (page + 1))
    with pytest.raises(ParseError):
        wire.parse_neighbours(data[:-1])                                   # one byte short
    assert wire.parse_neighbours(struct.pack("<HH", 0, 0)) == (0, [])
    assert wire.parse_neighbours(struct.pack("<HH", 65535, 0)) == (65535, [])


@pytest.mark.parametrize("prefix_len", [0, 33, -1, True, 1.0, "6"])
def test_neighbour_prefix_length_must_be_1_to_32(prefix_len):
    with pytest.raises(ValueError):
        wire.parse_neighbours(bytes(4), prefix_len)


@pytest.mark.parametrize("prefix_len", [1, 6, 32])
def test_neighbour_prefix_length_edges_parse(prefix_len):
    row = bytes([0xAB]) * prefix_len + struct.pack("<Ib", 5, 4)
    _, rows = wire.parse_neighbours(struct.pack("<HH", 1, 1) + row, prefix_len)
    assert rows == [{"prefix": "ab" * prefix_len, "heard_secs_ago": 5, "snr_db": 1.0}]


@pytest.mark.parametrize("offset", [-1, 0x10000, True, 1.0, "0", None])
def test_neighbour_request_offset_must_be_a_u16(offset):
    with pytest.raises(ValueError):
        wire.build_neighbours_request(offset, b"abcd")


def test_neighbour_request_accepts_the_u16_edges_and_exactly_four_nonce_bytes():
    assert wire.build_neighbours_request(0xFFFF, b"abcd")[3:5] == b"\xff\xff"
    for nonce in (b"abc", b"abcde", "abcd", None):
        with pytest.raises(ValueError):
            wire.build_neighbours_request(0, nonce)


def test_lpp_first_occurrence_wins_and_other_channels_are_ignored():
    ch = contracts.TELEM_CHANNEL_SELF
    data = (bytes([ch + 1, 116]) + struct.pack(">H", 999)                  # another channel
            + bytes([ch, 116]) + struct.pack(">H", 405)
            + bytes([ch, 116]) + struct.pack(">H", 100)                    # second voltage: ignored
            + bytes([ch, 103]) + struct.pack(">h", -55))
    assert wire.parse_lpp(data) == {"voltage": 4.05, "mcu_temp_c": -5.5}


def test_lpp_stops_at_polyline_and_never_returns_location():
    ch = contracts.TELEM_CHANNEL_SELF
    data = (bytes([ch, 136]) + bytes(9) + bytes([ch, 240, 5]) + bytes([ch, 116]) +
            struct.pack(">H", 400))
    assert wire.parse_lpp(data) == {"voltage": None, "mcu_temp_c": None}
    out = wire.parse_lpp(bytes([ch, 136]) + bytes([0xFF]) * 9)
    assert set(out) == {"voltage", "mcu_temp_c"}


def test_owner_info_edges():
    assert wire.parse_owner_info(b"") == {"firmware": None, "name": None, "info": None}
    out = wire.parse_owner_info(b"fw\nname\nl1\nl2\nl3\nl4")
    assert out["firmware"] == "fw" and out["name"] == "name" and out["info"] == "l1 l2 l3 l4"
    out = wire.parse_owner_info(("a" * 500 + "\n" + "‮" * 70 + "\n" + "z" * 500).encode())
    assert len(out["firmware"]) == contracts.OWNER_LINE_CHARS and out["name"] is None
    assert len(out["info"]) == contracts.OWNER_LINE_CHARS


def test_clean_text_edges():
    assert wire.clean_text("", 5) == ""
    assert wire.clean_text("abc", 0) == ""
    assert wire.clean_text("a‍‪b", 9) == "ab"
    assert wire.clean_text("  a \t\n b  ", 9) == "a b"
    # cut, then right-trimmed
    assert wire.clean_text("ab  ", 3) == "ab"
    assert wire.clean_text("\U0001f600 ok", 9) == "\U0001f600 ok"
    with pytest.raises(ValueError):
        wire.clean_text("x", -1)


@pytest.mark.parametrize("mv, volts", [(None, None), (0, None), (-5, None), (1, 0.001),
                                       (65535, 65.535)])
def test_battery_conversion(mv, volts):
    assert wire.parse_battery_mv(mv) == volts


# --------------------------------------------------------------------------------------
# Wrong-but-plausible parser output through the rules
# --------------------------------------------------------------------------------------

def test_af_of_minus_one_does_not_break_the_airtime_rules():
    from advisor.rules import run_rules
    from snapshots import make_snapshot, with_settings
    af = wire.parse_cli_value("float", "> -1")
    snap = make_snapshot(settings=with_settings(af=af))
    assert not [f for f in run_rules(snap) if f["title"].startswith("Rule ")]


# --------------------------------------------------------------------------------------
# Companion client protocol failures
# --------------------------------------------------------------------------------------

def run(test, *, open_client=True, **kw):
    kw.setdefault("reply_timeout_s", REPLY_S)

    async def main():
        fake = await FakeCompanion().start()
        client = AdvisorCompanion("127.0.0.1", fake.port, **kw)
        try:
            if open_client:
                await client.open()
            return await test(fake, client)
        finally:
            await client.close()
            await fake.stop()
    return asyncio.run(main())


def test_connecting_to_a_closed_port_fails_fast_with_a_companion_error():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()

    async def main():
        client = AdvisorCompanion("127.0.0.1", port, reply_timeout_s=REPLY_S)
        with pytest.raises(CompanionError, match="could not connect"):
            await asyncio.wait_for(client.open(), 5)
        with pytest.raises(CompanionError):
            await client.login_blank(T)                                  # still unusable
        await client.close()
    asyncio.run(main())


def test_a_short_self_info_fails_open_and_closes_the_connection():
    async def t(fake, c):
        fake.script[fc.APP_START] = lambda p: [fc.self_info()[:57]]
        with pytest.raises(CompanionError, match="too short"):
            await c.open()
        await asyncio.wait_for(fake.closed.wait(), 2)
        assert c.own_pubkey_hex is None
        with pytest.raises(CompanionError):
            await c.status(T)
    run(t, open_client=False)


def test_a_refused_device_query_fails_open():
    async def t(fake, c):
        fake.script[fc.DEVICE_QUERY] = lambda p: [b"\x01\x01"]
        with pytest.raises(CompanionError, match="DEVICE_QUERY"):
            await c.open()
        await asyncio.wait_for(fake.closed.wait(), 2)
    run(t, open_client=False)


def test_a_companion_that_never_answers_app_start_times_out_open():
    async def t(fake, c):
        fake.script[fc.APP_START] = lambda p: []
        c.LOCAL_TIMEOUT_S = 0.3
        with pytest.raises(CompanionError, match="did not answer"):
            await c.open()
    run(t, open_client=False)


def test_a_malformed_frame_is_a_protocol_error_not_a_hijack():
    async def t(fake, c):
        fake.script[fc.GET_TIME] = lambda p: [fc.CLOSE]
        fake.writer.write(b"\x00\x02\x00ab")                           # bad prefix byte
        await asyncio.sleep(0.1)
        with pytest.raises(CompanionError, match="protocol error") as err:
            await c.status(T)
        assert not isinstance(err.value, Hijacked)
    run(t)


def test_a_refused_mesh_request_is_an_error_and_still_costs_budget():
    async def t(fake, c):
        fake.script[fc.LOGIN] = lambda p: [b"\x01\x04"]
        with pytest.raises(CompanionError, match="refused the request \\(error 4\\)"):
            await c.login_blank(T)
        assert c.mesh_requests == 1
        assert c.last_unanswered_at is not None
    run(t)


def test_a_short_sent_response_is_an_error():
    async def t(fake, c):
        fake.script[fc.STATUS] = lambda p: [bytes([6, 1, 0, 0])]
        with pytest.raises(CompanionError, match="short SENT"):
            await c.status(T)
    run(t)


def test_a_frame_over_max_frame_is_refused_before_it_is_sent():
    async def t(fake, c):
        n = len(fake.received)
        with pytest.raises(NotAllowed):
            await c._send_frame(bytes([9]) + bytes(contracts.MAX_FRAME))
        await asyncio.sleep(0.05)
        assert len(fake.received) == n
    run(t)


def test_budget_is_charged_per_attempt_and_the_last_request_still_goes():
    async def t(fake, c):
        c.request_budget = 2
        assert await c.login_blank(T) is not None
        assert await c.status(T) is None                                 # unanswered: still counted
        with pytest.raises(BudgetExceeded):
            await c.telemetry(T)
        assert c.mesh_requests == 2 and len(fake.mesh_frames()) == 2
        assert await c.contact_route(T) is None                         # local reads stay free
    run(t)


def test_calls_after_close_fail_cleanly():
    async def t(fake, c):
        await c.close()
        await c.close()                                                 # idempotent
        for call in (lambda: c.status(T), lambda: c.contact_route(T), lambda: c.login_blank(T),
                     lambda: c.ensure_contact(T, "x")):
            with pytest.raises(CompanionError):
                await call()
    run(t)


def test_a_long_multibyte_name_is_cut_on_a_character_boundary():
    async def t(fake, c):
        name = "é" * 40 + "\U0001f600"                           # 2-byte chars, then a 4-byte one
        await c.ensure_contact(T, name)
        add = fake.received[-1]
        raw = add[100:132]
        assert len(raw) == contracts.NAME_MAX and raw[-1] == 0          # NUL-terminated
        text = raw.rstrip(b"\x00").decode("utf-8")                      # valid UTF-8, no half char
        assert text == "é" * 15
        await c.ensure_contact(OTHER.hex(), "\x00bad\x00name")           # NULs in the name
        assert len(fake.received[-1]) == 148                            # the frame keeps its size
    run(t)


def test_contact_lookup_errors_other_than_not_found_are_errors():
    async def t(fake, c):
        fake.script[fc.GET_CONTACT] = lambda p: [b"\x01\x05"]
        with pytest.raises(CompanionError, match="lookup failed"):
            await c.contact_route(T)
        with pytest.raises(CompanionError, match="lookup failed"):
            await c.ensure_contact(T, "x")
        fake.script[fc.GET_CONTACT] = lambda p: [bytes([3]) + TARGET + bytes([2, 0])]
        with pytest.raises(CompanionError, match="too short"):
            await c.contact_route(T)
    run(t)


@pytest.mark.parametrize("value, zero_hop", [(0x00, True), (0x01, False), (0x40, True),
                                             (0x80, True), (0xC0, False), (0xFF, False)])
def test_zero_hop_is_decided_by_the_hop_count_whatever_the_hash_size(value, zero_hop):
    async def t(fake, c):
        fake.set_route(TARGET, value)
        route = await c.contact_route(T)
        assert contracts.route_is_zero_hop(route) is zero_hop
    run(t)
