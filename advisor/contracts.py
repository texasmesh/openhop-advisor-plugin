"""Shared contracts between Advisor's modules. See docs/DESIGN.md (Revision 1 wins).

Everything here is data: protocol constants, the CLI allowlist with version gates, the
snapshot and finding shapes, and the command templates findings may emit. Modules import
from here; nothing here imports from them.
"""

from __future__ import annotations

import re
from typing import Literal, Optional, TypedDict

# --------------------------------------------------------------------------------------
# Companion frame protocol (openhop_core companion/constants.py; MeshCore companion)
# Frames: client->server 0x3C + u16 LE length + payload; server->client 0x3E + u16 + payload.
# --------------------------------------------------------------------------------------
FRAME_IN, FRAME_OUT, MAX_FRAME = 0x3C, 0x3E, 176

CMD_APP_START = 1
CMD_SEND_TXT_MSG = 2
CMD_GET_DEVICE_TIME = 5
CMD_ADD_UPDATE_CONTACT = 9
CMD_SYNC_NEXT_MESSAGE = 10
CMD_DEVICE_QUERY = 22
CMD_SEND_LOGIN = 26
CMD_SEND_STATUS_REQ = 27
CMD_GET_CONTACT_BY_KEY = 30
CMD_SEND_TELEMETRY_REQ = 39
CMD_SEND_BINARY_REQ = 50

# A7: the only command codes Advisor may ever send. Anything else raises NotAllowed.
ALLOWED_COMMANDS = frozenset({
    CMD_APP_START, CMD_SEND_TXT_MSG, CMD_GET_DEVICE_TIME, CMD_ADD_UPDATE_CONTACT,
    CMD_SYNC_NEXT_MESSAGE, CMD_DEVICE_QUERY, CMD_SEND_LOGIN, CMD_SEND_STATUS_REQ,
    CMD_GET_CONTACT_BY_KEY, CMD_SEND_TELEMETRY_REQ, CMD_SEND_BINARY_REQ,
})

RESP_OK, RESP_ERR, RESP_CONTACT, RESP_SELF_INFO, RESP_SENT = 0, 1, 3, 5, 6
RESP_CURR_TIME, RESP_NO_MORE_MESSAGES, RESP_DEVICE_INFO = 9, 10, 13
RESP_CONTACT_MSG_RECV, RESP_CONTACT_MSG_RECV_V3 = 7, 16

PUSH_MSG_WAITING = 0x83
PUSH_LOGIN_SUCCESS, PUSH_LOGIN_FAIL = 0x85, 0x86
PUSH_STATUS_RESPONSE = 0x87
PUSH_TELEMETRY_RESPONSE = 0x8B
PUSH_BINARY_RESPONSE = 0x8C

ERR_NOT_FOUND, ERR_TABLE_FULL = 2, 3

TXT_TYPE_CLI_DATA = 1
APP_TARGET_VER = 3            # sent in DEVICE_QUERY [22][3] to get V3 message frames

REQ_NEIGHBOURS, REQ_OWNER_INFO = 0x06, 0x07
ALLOWED_BINARY_REQS = frozenset({REQ_NEIGHBOURS, REQ_OWNER_INFO})
NEIGHBOURS_PER_PAGE, NEIGHBOURS_MAX_PAGES, NEIGHBOUR_PREFIX_LEN = 11, 5, 6
NEIGHBOURS_ORDER_STRONGEST = 2

CLI_REPLY_MAX = 160
OWNER_LINES_MAX, OWNER_LINE_CHARS = 3, 64
NAME_MAX = 32

# LPP (Cayenne) types Advisor keeps. GPS (136) and everything unknown are dropped (A13).
LPP_VOLTAGE, LPP_TEMPERATURE, LPP_GPS = 116, 103, 136
TELEM_CHANNEL_SELF = 1

# --------------------------------------------------------------------------------------
# Remote CLI: the exact read commands Advisor may send (A8), with the firmware version that
# introduced each and how its reply is parsed. Replies to `get` are "> value".
# --------------------------------------------------------------------------------------
Version = tuple[int, int, int]
ParseKind = Literal["radio", "int", "float", "onoff", "loop", "text"]


class CliRead(TypedDict):
    command: str
    key: str            # key in Snapshot["settings"]
    parse: ParseKind
    since: Version


CLI_READS: tuple[CliRead, ...] = (
    {"command": "ver", "key": "ver", "parse": "text", "since": (0, 0, 0)},
    {"command": "get radio", "key": "radio", "parse": "radio", "since": (0, 0, 0)},
    {"command": "get tx", "key": "tx", "parse": "int", "since": (0, 0, 0)},
    {"command": "get repeat", "key": "repeat", "parse": "onoff", "since": (0, 0, 0)},
    {"command": "get txdelay", "key": "txdelay", "parse": "float", "since": (0, 0, 0)},
    {"command": "get direct.txdelay", "key": "direct.txdelay", "parse": "float",
     "since": (0, 0, 0)},
    {"command": "get rxdelay", "key": "rxdelay", "parse": "float", "since": (0, 0, 0)},
    {"command": "get af", "key": "af", "parse": "float", "since": (0, 0, 0)},
    {"command": "get advert.interval", "key": "advert.interval", "parse": "int",
     "since": (0, 0, 0)},
    {"command": "get flood.max", "key": "flood.max", "parse": "int", "since": (1, 3, 0)},
    {"command": "get flood.advert.interval", "key": "flood.advert.interval", "parse": "int",
     "since": (1, 4, 1)},
    {"command": "get int.thresh", "key": "int.thresh", "parse": "int", "since": (1, 7, 0)},
    {"command": "get agc.reset.interval", "key": "agc.reset.interval", "parse": "int",
     "since": (1, 7, 1)},
    {"command": "get multi.acks", "key": "multi.acks", "parse": "int", "since": (1, 7, 4)},
    {"command": "get loop.detect", "key": "loop.detect", "parse": "loop", "since": (1, 14, 0)},
    {"command": "get path.hash.mode", "key": "path.hash.mode", "parse": "int",
     "since": (1, 14, 0)},
    {"command": "get radio.rxgain", "key": "radio.rxgain", "parse": "onoff",
     "since": (1, 14, 1)},
    {"command": "get flood.max.unscoped", "key": "flood.max.unscoped", "parse": "int",
     "since": (1, 16, 0)},
    {"command": "get flood.max.advert", "key": "flood.max.advert", "parse": "int",
     "since": (1, 16, 0)},
    {"command": "get cad", "key": "cad", "parse": "onoff", "since": (1, 17, 0)},
)
CLI_READ_COMMANDS = frozenset(r["command"] for r in CLI_READS)


def revoke_command(own_pubkey_hex: str) -> str:
    """The one write Advisor ever sends (A1): remove its own ACL entry."""
    if not re.fullmatch(r"[0-9a-f]{64}", own_pubkey_hex):
        raise ValueError("own pubkey must be 64 lowercase hex")
    return f"setperm {own_pubkey_hex} 0"


# --------------------------------------------------------------------------------------
# Status struct fields (RepeaterStats, after the 4-byte tag), with the firmware version that
# made each field meaningful. A field is reported as None if the version doesn't provide it.
# (offset, struct format, name, since)
# --------------------------------------------------------------------------------------
STATUS_FIELDS: tuple[tuple[int, str, str, Version], ...] = (
    (0, "<H", "batt_mv", (0, 0, 0)),
    (2, "<H", "tx_queue", (0, 0, 0)),
    (4, "<h", "noise_floor", (1, 7, 0)),       # before 1.7.0: free queue length
    (6, "<h", "last_rssi", (0, 0, 0)),
    (8, "<I", "recv", (0, 0, 0)),
    (12, "<I", "sent", (0, 0, 0)),
    (16, "<I", "tx_air_s", (0, 0, 0)),
    (20, "<I", "uptime_s", (0, 0, 0)),
    (24, "<I", "sent_flood", (0, 0, 0)),
    (28, "<I", "sent_direct", (0, 0, 0)),
    (32, "<I", "recv_flood", (0, 0, 0)),
    (36, "<I", "recv_direct", (0, 0, 0)),
    (40, "<H", "err_flags", (0, 0, 0)),
    (42, "<h", "last_snr_x4", (0, 0, 0)),
    (44, "<H", "direct_dups", (0, 0, 0)),
    (46, "<H", "flood_dups", (0, 0, 0)),
    (48, "<I", "rx_air_s", (1, 8, 0)),
    (52, "<I", "recv_errors", (1, 12, 0)),
)
DUPS_SATURATE_SINCE: Version = (1, 19, 0)   # earlier firmware wraps at 65536

ERR_POOL_FULL, ERR_CAD_TIMEOUT, ERR_STARTRX_TIMEOUT, ERR_DIAG1 = 1, 2, 4, 256

# --------------------------------------------------------------------------------------
# Snapshot: what collect produces and rules consume.
# --------------------------------------------------------------------------------------
Role = Literal["guest", "read_only", "read_write", "admin"]
ROLES: tuple[Role, ...] = ("guest", "read_only", "read_write", "admin")
WINDOWS_S = (60, 300, 1800)


class Radio(TypedDict):
    freq_mhz: float
    bw_khz: float
    sf: int
    cr: int


class Firmware(TypedDict):
    text: Optional[str]                 # e.g. "v1.19.0-abcdef"
    version: Optional[Version]
    level: Optional[int]                # login firmware_ver_level


class Neighbour(TypedDict):
    prefix: str                         # lowercase hex, NEIGHBOUR_PREFIX_LEN bytes
    heard_secs_ago: int
    snr_db: float


class Neighbours(TypedDict):
    total: int
    rows: list[Neighbour]


class StatusSample(TypedDict):
    t: float                            # our monotonic-ish wall time of the sample
    fields: dict[str, Optional[int]]    # STATUS_FIELDS names; None = not provided


class Snapshot(TypedDict):
    schema: int                         # 1
    taken_at: float
    window_s: int
    role: Role
    target: dict                        # {"pubkey": str, "name": str}
    advisor_key: Optional[str]
    ours: Optional[Radio]               # our companion's radio = the mesh's radio
    firmware: Firmware
    owner: dict                         # {"name": str|None, "info": str|None}
    telemetry: dict                     # {"voltage": float|None, "mcu_temp_c": float|None}
    server_time_skew_s: Optional[float]  # repeater clock minus ours, from the login push
    neighbours: Optional[Neighbours]
    status: list[StatusSample]
    settings: dict                      # CliRead key -> parsed value | None (unsupported)
    missing: list[str]                  # steps that failed, e.g. "owner", "neighbours"


# --------------------------------------------------------------------------------------
# Findings: what rules produce and the page renders.
# --------------------------------------------------------------------------------------
Severity = Literal["problem", "check", "unknown", "fine"]
SEVERITY_ORDER: dict[str, int] = {"problem": 0, "check": 1, "unknown": 2, "fine": 3}


class Finding(TypedDict):
    id: str                 # rule id, see RULE_ORDER
    severity: Severity
    title: str              # <= 80 chars, no remote text
    meaning: str            # plain-language explanation
    evidence: list[str]     # numbers behind it; remote text only via names already sanitised
    commands: list[str]     # each must match a COMMAND_TEMPLATES regex (A10)
    heuristic: bool         # True when the threshold is judgement, not firmware fact
    basis: str              # firmware file:line, or "rule of thumb: ..."


RULE_ORDER: tuple[str, ...] = (
    "data", "permissions", "repeat", "radio-saved", "noise-floor", "decode-errors",
    "channel-load", "tx-load", "err-flags", "busy-wait", "tx-queue", "neighbours",
    "link-margin", "colocated", "prefix-collision", "txdelay", "direct-txdelay", "rxdelay",
    "flood-max", "flood-advert", "duty-cycle", "loop-detect", "agc", "battery", "clock",
    "firmware",
)

# A10: every command a finding may show. Numbers are formatted by the rules, never copied.
_NUM = r"-?[0-9]{1,4}(\.[0-9]{1,3})?"
COMMAND_TEMPLATES: dict[str, re.Pattern] = {
    "set_txdelay": re.compile(rf"set txdelay {_NUM}"),
    "set_direct_txdelay": re.compile(rf"set direct\.txdelay {_NUM}"),
    "set_rxdelay": re.compile(rf"set rxdelay {_NUM}"),
    "set_af": re.compile(rf"set af {_NUM}"),
    "set_flood_max": re.compile(r"set flood\.max [0-9]{1,2}"),
    "set_flood_max_advert": re.compile(r"set flood\.max\.advert [0-9]{1,2}"),
    "set_flood_max_unscoped": re.compile(r"set flood\.max\.unscoped [0-9]{1,2}"),
    "set_flood_advert_interval": re.compile(r"set flood\.advert\.interval [0-9]{1,3}"),
    "set_agc": re.compile(r"set agc\.reset\.interval [0-9]{1,4}"),
    "set_loop_detect": re.compile(r"set loop\.detect (off|minimal|moderate|strict)"),
    "set_repeat_on": re.compile(r"set repeat on"),
    "set_radio": re.compile(rf"set radio {_NUM},{_NUM},[0-9]{{1,2}},[0-9]"),
    "set_int_thresh": re.compile(r"set int\.thresh [0-9]{1,3}"),
    "set_cad_off": re.compile(r"set cad off"),
    "clear_stats": re.compile(r"clear stats"),
    "clock_sync": re.compile(r"clock sync"),
    "discover": re.compile(r"discover\.neighbors"),
}


def command_is_allowed(cmd: str) -> bool:
    return any(p.fullmatch(cmd) for p in COMMAND_TEMPLATES.values())


class Report(TypedDict):
    review_id: str
    pubkey: str
    name: str
    finished_at: float
    findings: list[Finding]
    start_here: dict        # {"severity": Severity, "title": str, "finding_id": str|None}
    summary: dict           # small numbers for the header (noise, rx share, neighbours, fw)


REVIEW_ID_RE = re.compile(r"^r-[0-9]{13}-[a-z0-9]{6}$")
PUBKEY_RE = re.compile(r"^[0-9a-f]{64}$")

# A12 airtime limits
MAX_MESH_REQUESTS_PER_REVIEW = 45
MAX_REVIEWS_PER_HOUR = 6
MIN_SECONDS_BETWEEN_SAME_TARGET = 600
MAX_CONSECUTIVE_TIMEOUTS = 3
KEEPALIVE_S = 60
PREPARE_VALID_S = 600
