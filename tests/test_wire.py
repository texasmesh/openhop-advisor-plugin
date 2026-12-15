import random
import struct
import time

import pytest

from advisor import contracts as c
from advisor import wire
from advisor.wire import ParseError

# ---------------------------------------------------------------------------------- status

STATUS_VALUES = {
    "batt_mv": 4123, "tx_queue": 2, "noise_floor": -112, "last_rssi": -97,
    "recv": 123456, "sent": 6543, "tx_air_s": 777, "uptime_s": 86400,
    "sent_flood": 5000, "sent_direct": 1543, "recv_flood": 100000, "recv_direct": 23456,
    "err_flags": 0x0102, "last_snr_x4": -38, "direct_dups": 65535, "flood_dups": 321,
    "rx_air_s": 4242, "recv_errors": 99,
}


def _status_bytes() -> bytes:
    raw = struct.pack(
        "<HHhhIIIIIIIIHhHHII",
        *(STATUS_VALUES[name] for _, _, name, _ in c.STATUS_FIELDS),
    )
    assert len(raw) == 56
    return raw


def test_status_every_field():
    fields = wire.parse_status(_status_bytes(), (1, 19, 0))
    assert fields == STATUS_VALUES
    assert set(fields) == {name for _, _, name, _ in c.STATUS_FIELDS}


def test_status_unknown_version_hides_gated_fields():
    fields = wire.parse_status(_status_bytes(), None)
    gated = {name for _, _, name, since in c.STATUS_FIELDS if since > (0, 0, 0)}
    assert gated == {"noise_floor", "rx_air_s", "recv_errors"}
    for name, value in fields.items():
        assert value == (None if name in gated else STATUS_VALUES[name]), name


def test_status_old_firmware_hides_noise_floor():
    fields = wire.parse_status(_status_bytes(), (1, 6, 0))
    assert fields["noise_floor"] is None
    assert fields["rx_air_s"] is None and fields["recv_errors"] is None
    assert fields["last_rssi"] == -97


def test_status_pre_1_12_hides_recv_errors():
    fields = wire.parse_status(_status_bytes(), (1, 11, 0))
    assert fields["recv_errors"] is None
    assert fields["rx_air_s"] == 4242
    assert fields["noise_floor"] == -112


def test_status_52_bytes_has_no_recv_errors():
    fields = wire.parse_status(_status_bytes()[:52], (1, 19, 0))
    assert fields["recv_errors"] is None
    assert fields["rx_air_s"] == 4242


def test_status_48_bytes_minimum():
    fields = wire.parse_status(_status_bytes()[:48], (1, 19, 0))
    assert fields["flood_dups"] == 321
    assert fields["rx_air_s"] is None and fields["recv_errors"] is None


@pytest.mark.parametrize("n", [0, 47, 57])
def test_status_bad_length_raises(n):
    with pytest.raises(ParseError):
        wire.parse_status(bytes(n), None)


# ------------------------------------------------------------------------------ neighbours

def _row(prefix: bytes, heard: int, snr_x4: int) -> bytes:
    return prefix + struct.pack("<Ib", heard, snr_x4)


def test_neighbours_request_layout():
    req = wire.build_neighbours_request(0x0102, b"\xde\xad\xbe\xef")
    assert req == bytes([0x06, 0x00, 11, 0x02, 0x01, 2, 6, 0xDE, 0xAD, 0xBE, 0xEF])


@pytest.mark.parametrize("offset, nonce", [
    (-1, b"abcd"), (65536, b"abcd"), (True, b"abcd"), (0, b"abc"), (0, b"abcde"), (0, "abcd"),
])
def test_neighbours_request_rejects(offset, nonce):
    with pytest.raises(ValueError):
        wire.build_neighbours_request(offset, nonce)


def test_neighbours_two_rows():
    data = struct.pack("<HH", 7, 2)
    data += _row(bytes.fromhex("A1B2C3D4E5F6"), 12, 34)
    data += _row(bytes.fromhex("000000000001"), 0xFFFFFFFF, -50)
    total, rows = wire.parse_neighbours(data)
    assert total == 7
    assert rows == [
        {"prefix": "a1b2c3d4e5f6", "heard_secs_ago": 12, "snr_db": 8.5},
        {"prefix": "000000000001", "heard_secs_ago": 0xFFFFFFFF, "snr_db": -12.5},
    ]


def test_neighbours_empty_page():
    assert wire.parse_neighbours(struct.pack("<HH", 0, 0)) == (0, [])


def test_neighbours_count_over_page_size():
    data = struct.pack("<HH", 50, 12) + _row(b"\x01" * 6, 1, 1) * 12
    with pytest.raises(ParseError):
        wire.parse_neighbours(data)


def test_neighbours_count_over_payload():
    data = struct.pack("<HH", 50, 3) + _row(b"\x01" * 6, 1, 1) * 2
    with pytest.raises(ParseError):
        wire.parse_neighbours(data)


def test_neighbours_count_over_total():
    data = struct.pack("<HH", 1, 2) + _row(b"\x01" * 6, 1, 1) * 2
    with pytest.raises(ParseError):
        wire.parse_neighbours(data)


def test_neighbours_trailing_bytes_ignored():
    data = struct.pack("<HH", 1, 1) + _row(b"\xab" * 6, 5, -4) + b"\xff\xff\xff"
    assert wire.parse_neighbours(data) == (
        1, [{"prefix": "abababababab", "heard_secs_ago": 5, "snr_db": -1.0}])


def test_neighbours_short_header():
    with pytest.raises(ParseError):
        wire.parse_neighbours(b"\x01\x00\x00")


def test_neighbours_other_prefix_len():
    data = struct.pack("<HH", 1, 1) + _row(b"\x0f\xf0", 3, 0)
    assert wire.parse_neighbours(data, prefix_len=2)[1][0]["prefix"] == "0ff0"


# ------------------------------------------------------------------------------ owner info

def test_owner_info_plain():
    assert wire.parse_owner_info(b"v1.19.0\nHill Top\nops@example") == {
        "firmware": "v1.19.0", "name": "Hill Top", "info": "ops@example"}


def test_owner_info_hostile():
    data = ("v1.19.0\x1b[31m\nEvil‮KCAB⁦x⁩\x00\x85\nline one\nline two\t\t"
            "﻿‏end").encode()
    out = wire.parse_owner_info(data)
    assert out["firmware"] == "v1.19.0 [31m"
    assert out["name"] == "EvilKCABx"
    # A 4th line stays in the owner part; its newline becomes one space.
    assert out["info"] == "line one line two end"


def test_owner_info_missing_and_empty_parts():
    assert wire.parse_owner_info(b"") == {"firmware": None, "name": None, "info": None}
    assert wire.parse_owner_info(b"v1.2\n\x01\x02") == {
        "firmware": "v1.2", "name": None, "info": None}


def test_owner_info_caps_and_bad_utf8():
    out = wire.parse_owner_info(b"\xff\xfe" + b"x" * 200 + b"\nn\no")
    assert out["firmware"] == "��" + "x" * 62
    assert len(out["firmware"]) == c.OWNER_LINE_CHARS


def test_clean_text():
    assert wire.clean_text("  a\r\n\tb \x7f c\x9b ", 50) == "a b c"
    assert wire.clean_text("abc def", 4) == "abc"
    assert wire.clean_text("‎‏‪‫‬‭‮⁦⁧⁨"
                           "⁩﻿", 10) == ""


# ------------------------------------------------------------------------------------- LPP

def test_lpp_voltage_temp_gps():
    data = bytes([1, 116, 0x01, 0x9C])                          # 4.12 V
    data += bytes([1, 136]) + bytes(range(1, 10))               # GPS, 9 bytes
    data += bytes([2, 103, 0x00, 0xFA])                         # other channel
    data += bytes([1, 103, 0xFF, 0x9C])                         # -10.0 degC
    data += bytes([1, 116, 0x02, 0x00])                         # second voltage ignored
    out = wire.parse_lpp(data)
    assert out == {"voltage": 4.12, "mcu_temp_c": -10.0}
    assert set(out) == {"voltage", "mcu_temp_c"}


def test_lpp_unknown_type_stops():
    data = bytes([1, 116, 0x01, 0x9C, 1, 200, 0, 0, 1, 103, 0x01, 0x00])
    assert wire.parse_lpp(data) == {"voltage": 4.12, "mcu_temp_c": None}


def test_lpp_truncated_voltage():
    assert wire.parse_lpp(bytes([1, 103, 0x00, 0xEB, 1, 116, 0x01])) == {
        "voltage": None, "mcu_temp_c": 23.5}


def test_lpp_channel_zero_ends():
    assert wire.parse_lpp(bytes([0, 0, 1, 116, 0x01, 0x9C])) == {
        "voltage": None, "mcu_temp_c": None}


def test_lpp_sizes_skip_correctly():
    # humidity (1 byte in the CayenneLPP library) then voltage
    assert wire.parse_lpp(bytes([3, 104, 0x50, 1, 116, 0x01, 0x2C]))["voltage"] == 3.0


# ------------------------------------------------------------------------------------- CLI

@pytest.mark.parametrize("kind, text, expected", [
    ("radio", "> 869.618,62.5,8,8",
     {"freq_mhz": 869.618, "bw_khz": 62.5, "sf": 8, "cr": 8}),
    ("radio", "> 910.525,250.000,11,5",
     {"freq_mhz": 910.525, "bw_khz": 250.0, "sf": 11, "cr": 5}),
    ("radio", "> 869.618,62.5,13,8", None),
    ("radio", "> 869.618,62.5,8", None),
    ("radio", "> nan,62.5,8,8", None),
    ("radio", "??: radio.fem.rxgain", None),
    ("int", "> 22", 22),
    ("int", "> -9", -9),
    ("int", "> 100001", None),
    ("int", "> 1_000", None),
    ("int", "> ١٢", None),
    ("int", "Error: unsupported", None),
    ("float", "> 0.5", 0.5),
    ("float", "> 1.0\r\n", 1.0),
    ("float", "> inf", None),
    ("float", "> 1e3", None),
    ("float", "ERROR: af must be 0-9", None),
    ("onoff", "> on", True),
    ("onoff", "> off", False),
    ("onoff", "> On", None),
    ("onoff", "Error: unsupported", None),
    ("loop", "> minimal", "minimal"),
    ("loop", "> strict", "strict"),
    ("loop", "> paranoid", None),
    ("loop", "??: loop.detect", None),
    ("text", "v1.19.0 (Build: 15-Dec-2026)", "v1.19.0 (Build: 15-Dec-2026)"),
    ("text", "> a‮b\x00c", "ab c"),
    ("text", "ERR: bad pubkey", None),
    ("text", "Err - empty name", None),
    ("text", "", None),
    ("text", "> ", None),
])
def test_cli_values(kind, text, expected):
    assert wire.parse_cli_value(kind, text) == expected


def test_cli_reply_too_long():
    assert wire.parse_cli_value("text", "> " + "x" * 158) == "x" * 120
    with pytest.raises(ParseError):
        wire.parse_cli_value("text", "x" * 161)
    with pytest.raises(ParseError):
        wire.parse_cli_value("int", "é" * 81)          # 162 UTF-8 bytes


def test_parse_version():
    assert wire.parse_version("v1.19.0-abcdef") == (1, 19, 0)
    assert wire.parse_version("1.7 (Build: x)") == (1, 7, 0)
    assert wire.parse_version("repeater 2.0.13") == (2, 0, 13)
    assert wire.parse_version("build 2026.12.15 v1.8.2") == (1, 8, 2)
    assert wire.parse_version("no version") is None
    assert wire.parse_version("") is None


def test_parse_battery_mv():
    assert wire.parse_battery_mv(4123) == 4.123
    assert wire.parse_battery_mv(0) is None
    assert wire.parse_battery_mv(None) is None


# ------------------------------------------------------------------------------- fuzz (A9)

KINDS = ("radio", "int", "float", "onoff", "loop", "text")


def _fuzz_one(blob: bytes) -> None:
    text = blob.decode("utf-8", errors="replace")
    calls = [
        lambda: wire.parse_status(blob, None),
        lambda: wire.parse_status(blob, (1, 10, 0)),
        lambda: wire.parse_neighbours(blob),
        lambda: wire.parse_owner_info(blob),
        lambda: wire.parse_lpp(blob),
        lambda: wire.parse_version(text),
    ] + [lambda k=k: wire.parse_cli_value(k, text) for k in KINDS]
    for call in calls:
        try:
            call()
        except ParseError:
            pass


def test_fuzz_only_parse_error():
    rng = random.Random(1234)
    start = time.monotonic()
    for i in range(10_000):
        n = rng.randint(0, 200)
        if i % 4 == 0:
            # Plausible headers make the parsers go deeper than pure noise does.
            head = rng.choice([b"> ", b"\x01\x74", struct.pack("<HH", rng.randint(0, 60),
                                                               rng.randint(0, 12))])
            blob = (head + rng.randbytes(n))[:200]
        else:
            blob = rng.randbytes(n)
        _fuzz_one(blob)
    assert time.monotonic() - start < 10
