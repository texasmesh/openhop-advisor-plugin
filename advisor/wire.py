"""Defensive parsers for the bytes a remote MeshCore repeater sends back. See docs/DESIGN.md
("Wire facts the parsers rely on", Revision 1 A9 and A13).

Everything here is pure: bytes or text in, plain values out. Hostile input only ever raises
`ParseError`; where a value can't be trusted the parser returns None rather than a guess.
Layouts are checked against MeshCore repeater-v1.19.0 (file:line noted beside each).
"""

from __future__ import annotations

import math
import re
import struct

from advisor.contracts import (
    CLI_REPLY_MAX,
    LPP_GPS,
    LPP_TEMPERATURE,
    LPP_VOLTAGE,
    NEIGHBOUR_PREFIX_LEN,
    NEIGHBOURS_ORDER_STRONGEST,
    NEIGHBOURS_PER_PAGE,
    OWNER_LINE_CHARS,
    OWNER_LINES_MAX,
    REQ_NEIGHBOURS,
    STATUS_FIELDS,
    TELEM_CHANNEL_SELF,
    Neighbour,
    ParseKind,
    Radio,
    Version,
)


class ParseError(ValueError):
    """The bytes or text don't have the shape the firmware sends."""


# --------------------------------------------------------------------------------------
# Text
# --------------------------------------------------------------------------------------
# C0, DEL and C1 become a space (so "a\nb" reads "a b", not "ab"); bidi controls, the Arabic
# letter mark and the BOM are zero-width and are dropped outright.
_CONTROL_RE = re.compile("[\x00-\x1f\x7f-\x9f]")
_INVISIBLE_RE = re.compile("[\u061c\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]")
_SPACE_RE = re.compile(r"\s+")


def clean_text(s: str, max_chars: int) -> str:
    """Remote text made safe to show: no control/bidi characters, single spaces, capped."""
    if max_chars < 0:
        raise ValueError("max_chars must be >= 0")
    s = _INVISIBLE_RE.sub("", _CONTROL_RE.sub(" ", s))
    s = _SPACE_RE.sub(" ", s).strip()
    return s[:max_chars].rstrip()


_VERSION_RE = re.compile(r"(?<![0-9.])v?([0-9]+)\.([0-9]+)(?:\.([0-9]+))?")
_VERSION_SCAN_CHARS = 256


def parse_version(text: str) -> Version | None:
    """First "v1.19" / "1.19.0" in the text as (major, minor, patch); None if there is none.

    A candidate with a part longer than 3 digits (a date, a long number) is not a version and
    is skipped rather than truncated into a plausible one.
    """
    for m in _VERSION_RE.finditer(text[:_VERSION_SCAN_CHARS]):
        parts = [p for p in m.groups() if p is not None]
        if any(len(p) > 3 for p in parts):
            continue
        maj, mnr = int(parts[0]), int(parts[1])
        patch = int(parts[2]) if len(parts) == 3 else 0
        return (maj, mnr, patch)
    return None


# --------------------------------------------------------------------------------------
# Status (RepeaterStats, examples/simple_repeater/MyMesh.h:45-61, filled MyMesh.cpp:297-319)
# --------------------------------------------------------------------------------------
STATUS_MIN_LEN = 48     # every field up to flood_dups; all firmware sends at least this
STATUS_MAX_LEN = 56     # sizeof(RepeaterStats) in 1.12.0+


def parse_status(raw: bytes, fw: Version | None) -> dict[str, int | None]:
    """Raw little-endian struct -> {field name: int or None}. No scaling (snr stays x4).

    A field is None when the bytes don't reach it, or when it is newer than the firmware.
    When the version is unknown, every field with a version gate is None: openHop zero-pads to
    56 bytes, so a trailing zero (rx_air_s, recv_errors) and offset 4 (free-queue length before
    1.7.0, not noise floor) can't be told apart from real values. Unknown beats wrong.
    """
    if not STATUS_MIN_LEN <= len(raw) <= STATUS_MAX_LEN:
        raise ParseError(f"status struct is {len(raw)} bytes, expected "
                         f"{STATUS_MIN_LEN}-{STATUS_MAX_LEN}")
    out: dict[str, int | None] = {}
    for offset, fmt, name, since in STATUS_FIELDS:
        end = offset + struct.calcsize(fmt)
        if end > len(raw) or (fw is None and since > (0, 0, 0)) or (
                fw is not None and fw < since):
            out[name] = None
        else:
            out[name] = struct.unpack_from(fmt, raw, offset)[0]
    return out


# --------------------------------------------------------------------------------------
# Neighbours (MyMesh.cpp:357-451)
# --------------------------------------------------------------------------------------
_NEIGHBOUR_REQ_VERSION = 0
_PUB_KEY_SIZE = 32      # firmware clamps the prefix length to this (MyMesh.cpp:374)


def build_neighbours_request(offset: int, nonce: bytes) -> bytes:
    """REQ_TYPE_GET_NEIGHBOURS v0: [6][0][count][offset u16 LE][order][prefix_len][nonce 4]."""
    if isinstance(offset, bool) or not isinstance(offset, int) or not 0 <= offset <= 0xFFFF:
        raise ValueError("offset must be an int 0-65535")
    if not isinstance(nonce, (bytes, bytearray)) or len(nonce) != 4:
        raise ValueError("nonce must be exactly 4 bytes")
    return struct.pack("<BBBHBB", REQ_NEIGHBOURS, _NEIGHBOUR_REQ_VERSION, NEIGHBOURS_PER_PAGE,
                       offset, NEIGHBOURS_ORDER_STRONGEST, NEIGHBOUR_PREFIX_LEN) + bytes(nonce)


def parse_neighbours(data: bytes,
                     prefix_len: int = NEIGHBOUR_PREFIX_LEN) -> tuple[int, list[Neighbour]]:
    """[total u16 LE][count u16 LE] then count x (prefix, heard_secs_ago u32 LE, snr_x4 i8).

    Returns (total, rows). A page claiming more rows than we ask for, more rows than the
    repeater says it has, or more rows than the bytes hold is rejected; trailing bytes after
    the last row are ignored.
    """
    if isinstance(prefix_len, bool) or not isinstance(prefix_len, int) \
            or not 1 <= prefix_len <= _PUB_KEY_SIZE:
        raise ValueError("prefix_len must be an int 1-32")
    if len(data) < 4:
        raise ParseError(f"neighbours reply is {len(data)} bytes, header needs 4")
    total, count = struct.unpack_from("<HH", data, 0)
    entry = prefix_len + 5
    if count > NEIGHBOURS_PER_PAGE:
        raise ParseError(f"neighbours page claims {count} rows, max {NEIGHBOURS_PER_PAGE}")
    if count > total:
        raise ParseError(f"neighbours page claims {count} rows of {total} total")
    if 4 + count * entry > len(data):
        raise ParseError(f"neighbours page claims {count} rows, bytes hold "
                         f"{(len(data) - 4) // entry}")
    rows: list[Neighbour] = []
    pos = 4
    for _ in range(count):
        prefix = data[pos:pos + prefix_len].hex()
        heard, snr_x4 = struct.unpack_from("<Ib", data, pos + prefix_len)
        rows.append({"prefix": prefix, "heard_secs_ago": heard, "snr_db": snr_x4 / 4})
        pos += entry
    return total, rows


# --------------------------------------------------------------------------------------
# Owner info (MyMesh.cpp:454: "%s\n%s\n%s" firmware, node name, owner info)
# --------------------------------------------------------------------------------------
def parse_owner_info(data: bytes) -> dict:
    """-> {"firmware", "name", "info"}, each cleaned text or None.

    Owner info is stored with "\\n" for each "|" the owner typed (CommonCLI.cpp:578), so the
    third part can hold newlines; they stay in it and clean_text turns them into spaces.
    """
    text = bytes(data).decode("utf-8", errors="replace")
    parts = text.split("\n", OWNER_LINES_MAX - 1)
    parts += [""] * (OWNER_LINES_MAX - len(parts))
    cleaned = [clean_text(p, OWNER_LINE_CHARS) or None for p in parts]
    return {"firmware": cleaned[0], "name": cleaned[1], "info": cleaned[2]}


# --------------------------------------------------------------------------------------
# Telemetry: Cayenne LPP, big-endian values. The repeater encodes with the CayenneLPP 1.6.1
# library (platformio.ini:26, MyMesh.h:107); sizes are that library's LPP_*_SIZE, which match
# LPPDataHelpers.h:5-31 comments. (LPPData::getDataSize, LPPDataHelpers.h:91, says 2 bytes for
# relative humidity; the library writes 1, so 1 is used here.)
# --------------------------------------------------------------------------------------
LPP_SIZES: dict[int, int] = {
    0: 1,       # digital input
    1: 1,       # digital output
    2: 2,       # analog input
    3: 2,       # analog output
    100: 4,     # generic sensor
    101: 2,     # luminosity
    102: 1,     # presence
    LPP_TEMPERATURE: 2,     # 103, i16 / 10 degC
    104: 1,     # relative humidity
    113: 6,     # accelerometer
    115: 2,     # barometric pressure
    LPP_VOLTAGE: 2,         # 116, u16 / 100 V
    117: 2,     # current
    118: 4,     # frequency
    120: 1,     # percentage
    121: 2,     # altitude
    125: 2,     # concentration
    128: 2,     # power
    130: 4,     # distance
    131: 4,     # energy
    132: 2,     # direction
    133: 4,     # unixtime
    134: 6,     # gyrometer
    135: 3,     # colour
    LPP_GPS: 9,             # 136, skipped by size, never returned (A13)
    142: 1,     # switch
}
# 240 (polyline) is variable-length, so it is treated like an unknown type: the walk stops.


def parse_lpp(data: bytes) -> dict:
    """-> {"voltage": V, "mcu_temp_c": degC} from channel TELEM_CHANNEL_SELF, first occurrence.

    Walks [channel][type][value] entries; stops quietly at channel 0 (end of data, as the
    firmware's own LPPReader does), an unknown type, or a truncated entry. Location is never
    decoded.
    """
    out: dict = {"voltage": None, "mcu_temp_c": None}
    data = bytes(data)
    pos = 0
    while pos + 2 <= len(data):
        channel, typ = data[pos], data[pos + 1]
        size = LPP_SIZES.get(typ)
        if channel == 0 or size is None or pos + 2 + size > len(data):
            break
        value = data[pos + 2:pos + 2 + size]
        if channel == TELEM_CHANNEL_SELF:
            if typ == LPP_VOLTAGE and out["voltage"] is None:
                out["voltage"] = int.from_bytes(value, "big", signed=False) / 100
            elif typ == LPP_TEMPERATURE and out["mcu_temp_c"] is None:
                out["mcu_temp_c"] = int.from_bytes(value, "big", signed=True) / 10
        pos += 2 + size
    return out


# --------------------------------------------------------------------------------------
# CLI replies (CommonCLI.cpp handleGetCmd, CommonRadioPrefs.cpp handleCommand)
# --------------------------------------------------------------------------------------
# "??: key" = unknown key (CommonCLI.cpp:846); "Error..."/"ERROR..."/"ERR..."/"Err..." = refused
# or unsupported (e.g. CommonRadioPrefs.cpp:148). Checked before "> " is stripped, so a real
# value that happens to start with these words is not mistaken for a refusal.
_UNSUPPORTED_PREFIXES = ("??", "Error", "ERROR", "ERR", "Err")
_INT_RE = re.compile(r"-?[0-9]{1,9}")
_FLOAT_RE = re.compile(r"-?[0-9]{1,9}(?:\.[0-9]{1,9})?")
_NUM_MIN, _NUM_MAX = -1000, 100000
_LOOP_MODES = ("off", "minimal", "moderate", "strict")
_TEXT_CHARS = 120
# Bounds the firmware itself enforces on "set radio" (CommonRadioPrefs.cpp:64).
_FREQ_MHZ = (150.0, 2500.0)
_BW_KHZ = (7.0, 500.0)
_SF = (5, 12)
_CR = (5, 8)


def _to_float(s: str) -> float | None:
    if not _FLOAT_RE.fullmatch(s):
        return None
    f = float(s)
    return f if math.isfinite(f) else None


def _to_int(s: str) -> int | None:
    return int(s) if _INT_RE.fullmatch(s) else None


def _parse_radio(value: str) -> Radio | None:
    parts = [p.strip() for p in value.split(",")]
    if len(parts) != 4:
        return None
    freq, bw = _to_float(parts[0]), _to_float(parts[1])
    sf, cr = _to_int(parts[2]), _to_int(parts[3])
    if freq is None or bw is None or sf is None or cr is None:
        return None
    if not (_FREQ_MHZ[0] <= freq <= _FREQ_MHZ[1] and _BW_KHZ[0] <= bw <= _BW_KHZ[1]
            and _SF[0] <= sf <= _SF[1] and _CR[0] <= cr <= _CR[1]):
        return None
    return {"freq_mhz": freq, "bw_khz": bw, "sf": sf, "cr": cr}


def parse_cli_value(kind: ParseKind, text: str) -> object | None:
    """A `get`/`ver` reply as the value for `kind`; None when unsupported or not that shape.

    Raises ParseError only for a reply longer than the firmware's 160-byte reply buffer.
    """
    if len(text.encode("utf-8", errors="surrogatepass")) > CLI_REPLY_MAX:
        raise ParseError(f"CLI reply longer than {CLI_REPLY_MAX} bytes")
    stripped = text.strip()
    if not stripped or stripped.startswith(_UNSUPPORTED_PREFIXES):
        return None
    if text.startswith("> "):
        text = text[2:]
    value = text.strip()
    if not value:
        return None
    if kind == "radio":
        return _parse_radio(value)
    if kind == "int":
        n = _to_int(value)
        return n if n is not None and _NUM_MIN <= n <= _NUM_MAX else None
    if kind == "float":
        f = _to_float(value)
        return f if f is not None and _NUM_MIN <= f <= _NUM_MAX else None
    if kind == "onoff":
        return {"on": True, "off": False}.get(value)
    if kind == "loop":
        return value if value in _LOOP_MODES else None
    if kind == "text":
        return clean_text(value, _TEXT_CHARS) or None
    raise ValueError(f"unknown parse kind {kind!r}")


def parse_battery_mv(mv: int | None) -> float | None:
    """Status batt_mv -> volts; None when absent or 0 (no battery reading)."""
    if mv is None or mv <= 0:
        return None
    return mv / 1000
