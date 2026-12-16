"""A scriptable fake of openHop's companion frame server, on 127.0.0.1:0.

It speaks the frame formats ``advisor.companion`` relies on (openhop_core
companion/frame_server/commands_*.py), records every payload the client sends, and answers
from ``script[code]`` when present, else from built-in defaults. A script is a callable
``payload -> list of items``; an item is a payload (framed and written now), ``Later(delay,
payload)`` (written after ``delay`` seconds), ``Call(delay, fn)`` (after ``delay`` seconds,
write whatever payloads ``fn()`` returns then), or ``CLOSE`` (drop the connection). An empty
list withholds the reply.

Mesh requests (login, status, telemetry, binary, text) get a SENT with a fresh tag by
default and nothing else; tests add the remote's answer with a script, ``push`` or
``deliver``.
"""

from __future__ import annotations

import asyncio
import struct
import time
from dataclasses import dataclass

APP_START, SEND_TXT, GET_TIME, ADD_CONTACT, SYNC = 1, 2, 5, 9, 10
DEVICE_QUERY, LOGIN, STATUS, GET_CONTACT, TELEMETRY, BINARY = 22, 26, 27, 30, 39, 50
MESH = {SEND_TXT, LOGIN, STATUS, TELEMETRY, BINARY}

OK, NO_MORE, MSG_WAITING = b"\x00", b"\x0a", b"\x83"
ERR_NOT_FOUND, ERR_TABLE_FULL = b"\x01\x02", b"\x01\x03"

OWN_KEY = bytes(range(0x10, 0x30))                  # the companion's own public key
TARGET = bytes(range(0xA0, 0xC0))                   # the repeater under review
OTHER = bytes(range(0x40, 0x60))

CLOSE = object()


@dataclass
class Later:
    delay: float
    payload: bytes


@dataclass
class Call:
    delay: float
    fn: object


def wire(payload: bytes) -> bytes:
    return b"\x3e" + struct.pack("<H", len(payload)) + payload


def self_info(*, key=OWN_KEY, name=b"advisor", freq_khz=910525, bw_hz=62500, sf=7, cr=5):
    return (bytes([5, 1, 22, 22]) + key + struct.pack("<ii", 0, 0) + bytes([0, 0, 0, 0])
            + struct.pack("<II", freq_khz, bw_hz) + bytes([sf, cr]) + name)


def sent(tag=0, timeout_ms=1000, flood=1):
    return bytes([6, flood]) + struct.pack("<II", tag, timeout_ms)


def contact(key=TARGET, out_path_len=0xFF):
    return bytes([3]) + key + bytes([2, 0, out_path_len]) + bytes(147 - 35)


def msg_v3(text, *, pk=TARGET, txt_type=1, ts=0):
    data = text.encode("utf-8") if isinstance(text, str) else text
    return (bytes([16, 40, 0, 0]) + pk[:6] + bytes([0xFF, txt_type]) + struct.pack("<I", ts)
            + data)


def login_ok(*, pk=TARGET, admin_code=1, server_time=1_797_000_000, acl=3, fw_level=1):
    return (bytes([0x85, admin_code]) + pk[:6] + struct.pack("<I", server_time)
            + bytes([acl, fw_level]))


def login_fail(*, pk=TARGET):
    return bytes([0x86, 0]) + pk[:6]


def status_push(raw, *, pk=TARGET):
    return bytes([0x87, 0]) + pk[:6] + raw


def telemetry_push(lpp, *, pk=TARGET):
    return bytes([0x8B, 0]) + pk[:6] + lpp


def binary_push(tag, data):
    return bytes([0x8C, 0]) + struct.pack("<I", tag) + data


class FakeCompanion:
    def __init__(self):
        self.script = {}
        self.inbox = []                     # queued message frames for SYNC_NEXT_MESSAGE
        self.contacts = set()
        self.route_len = {}                 # key -> stored out_path_len (default 0xFF, unknown)
        self.received = []                  # every payload the client sent, in order
        self.received_at = []               # time.monotonic() of each
        self.next_tag = 0x1000
        self.timeout_ms = 1000
        self.writer = None
        self.closed = asyncio.Event()
        self._tasks = set()

    async def start(self):
        self.server = await asyncio.start_server(self._serve, "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]
        return self

    async def stop(self):
        for t in list(self._tasks):
            t.cancel()
        if self.writer is not None:
            self.writer.close()
        self.server.close()
        await self.server.wait_closed()

    def codes(self, *, local=True):
        """Command codes received; without SYNC/GET_TIME polling unless ``local``."""
        return [p[0] for p in self.received if local or p[0] not in (SYNC, GET_TIME)]

    def mesh_frames(self):
        return [p for p in self.received if p[0] in MESH]

    def set_route(self, key, out_path_len):
        """Store a route for a contact (adds it), as openHop does when it learns a path."""
        self.contacts.add(key)
        self.route_len[key] = out_path_len

    def take_tag(self):
        self.next_tag += 1
        return self.next_tag

    def default(self, payload):
        code = payload[0]
        if code == APP_START:
            return [self_info()]
        if code == DEVICE_QUERY:
            return [bytes([13, 10, 50, 8]) + bytes(78)]
        if code == GET_TIME:
            return [bytes([9]) + struct.pack("<I", int(time.time()))]
        if code == GET_CONTACT:
            key = payload[1:33]
            if key not in self.contacts:
                return [ERR_NOT_FOUND]
            return [contact(key, self.route_len.get(key, 0xFF))]
        if code == ADD_CONTACT:
            self.contacts.add(payload[1:33])
            self.route_len[payload[1:33]] = payload[35] if len(payload) > 35 else 0xFF
            return [OK]
        if code == SYNC:
            return [self.inbox.pop(0) if self.inbox else NO_MORE]
        if code in MESH:
            return [sent(self.take_tag(), self.timeout_ms)]
        return [b"\x01\x01"]

    def answer(self, payload):
        fn = self.script.get(payload[0])
        return fn(payload) if fn is not None else self.default(payload)

    def emit(self, items):
        for item in items:
            if item is CLOSE:
                self.drop()
                return
            if isinstance(item, (Later, Call)):
                self._later(item)
            else:
                self.writer.write(wire(item))

    def _later(self, item):
        async def go():
            await asyncio.sleep(item.delay)
            self.emit(item.fn() if isinstance(item, Call) else [item.payload])
        t = asyncio.ensure_future(go())
        self._tasks.add(t)
        t.add_done_callback(self._tasks.discard)

    def push(self, payload):
        """Write an unsolicited frame now."""
        self.writer.write(wire(payload))

    def deliver(self, frame):
        """Queue a message for SYNC_NEXT_MESSAGE and ring the doorbell."""
        self.inbox.append(frame)
        self.push(MSG_WAITING)

    def drop(self):
        """Close the connection, as openHop does when another client connects."""
        if self.writer is not None:
            self.writer.close()

    async def _serve(self, reader, writer):
        self.writer = writer
        try:
            while True:
                head = await reader.readexactly(3)
                assert head[0] == 0x3C, "client sent a bad prefix"
                payload = await reader.readexactly(struct.unpack("<H", head[1:])[0])
                self.received.append(payload)
                self.received_at.append(time.monotonic())
                self.emit(self.answer(payload))
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            self.closed.set()
            writer.close()


# --------------------------------------------------------------------------------------
# A scripted remote repeater behind the fake companion (for collect and service tests)
# --------------------------------------------------------------------------------------

def status_raw(**fields):
    """A 56-byte RepeaterStats struct from field values (STATUS_FIELDS names)."""
    from advisor.contracts import STATUS_FIELDS
    raw = bytearray(56)
    for offset, fmt, name, _ in STATUS_FIELDS:
        struct.pack_into(fmt, raw, offset, fields.get(name, 0))
    return bytes(raw)


SETTINGS_REPLIES = {
    "ver": "v1.19.0-abc (Build: 1-Dec-2026)", "get radio": "> 910.525,62.5,7,5",
    "get tx": "> 22", "get repeat": "> on", "get txdelay": "> 0.5",
    "get direct.txdelay": "> 0.3", "get rxdelay": "> 0", "get af": "> 1.0",
    "get advert.interval": "> 0", "get flood.max": "> 64", "get flood.advert.interval": "> 47",
    "get int.thresh": "> 0", "get agc.reset.interval": "> 0", "get multi.acks": "> 0",
    "get loop.detect": "> minimal", "get path.hash.mode": "> 0", "get radio.rxgain": "> on",
    "get flood.max.unscoped": "> 64", "get flood.max.advert": "> 8", "get cad": "> off",
}


class Repeater:
    """Answers the fake's mesh requests the way a MeshCore repeater would.

    ``admin``: Advisor's key is in the ACL as admin (a blank login comes back admin);
    ``setperm`` (when ``setperm_works``) removes it. A blank login from a key not in the ACL
    succeeds as guest when ``guest_ok`` (no guest password); otherwise the firmware sends
    NOTHING (MyMesh.cpp handleLoginReq returns 0, and a 0-length reply is never sent).
    ``spurious_login_fail``: in that silent case, emit a LOGIN_FAIL anyway, as openHop does
    when it misreads some other late reply (a test knob; it must never be believed).
    ``late_status_s``: status replies come this late (after the client's timeout); one that
    lands while a login to this repeater is pending is turned into a non-admin
    LOGIN_SUCCESS and the login's real answer is lost, exactly as openHop's login handler
    misparses it. ``login_delay_s`` is how long a login's real answer takes.
    ``hold_status``: the same misread without timing: status replies are held back (never
    answered in time) and the next login to this repeater gets one of them as its answer
    before its real one, every time.
    ``route_after_login``: the out_path_len the companion stores for this repeater once its
    login is answered (openHop learning the path); None leaves the route unknown.
    ``silent`` holds command codes (or "cli:<text>") left unanswered; ``close_after`` drops
    the connection on that mesh request (1-based, like a hijack). ``drop`` holds
    ``(code, n)``: the n-th request (1-based) with that command code is left unanswered.
    ``lose``: called with the command code of every request but the login; True leaves it
    unanswered (a test decides, e.g. from its event log, which attempts are lost).
    """

    def __init__(self, fake, *, key=TARGET, admin=False, guest_ok=True, setperm_works=True,
                 firmware="v1.19.0-abc", neighbours=5, settings=None, close_after=None,
                 spurious_login_fail=False, late_status_s=None, login_delay_s=0.01,
                 reply_ts=0, hold_status=False, route_after_login=None, lose=None):
        self.fake = fake
        self.key = key
        self.admin = admin
        self.guest_ok = guest_ok
        self.setperm_works = setperm_works
        self.firmware = firmware
        self.neighbours = [(bytes([0x11 * (i % 15 + 1)]) + bytes([i]) * 5, 60 * (i + 1),
                            max(-128, (8 - i) * 4)) for i in range(neighbours)]
        self.settings = dict(SETTINGS_REPLIES if settings is None else settings)
        self.silent = set()
        self.close_after = close_after
        self.spurious_login_fail = spurious_login_fail
        self.late_status_s = late_status_s
        self.login_delay_s = login_delay_s
        self.reply_ts = reply_ts            # timestamp stamped on scripted CLI replies
        self.mesh_seen = 0
        self.status_calls = 0
        self.cli_seen = []
        self.login_pending = None           # the real answer of the login in flight, if any
        self.misparsed = 0                  # late status replies read as a login answer
        self.drop_owner = 0                 # leave this many owner info requests unanswered
        self.hold_status = hold_status
        self.route_after_login = route_after_login   # out_path_len stored when a login is answered
        self.held = []                      # status replies held for the next login
        self.drop = set()                   # (code, n): leave the n-th request of code silent
        self.seen_code = {}                 # code -> requests seen with it
        self.lose = lose
        for code in MESH:
            fake.script[code] = self._answer

    def _later(self, push):
        return Later(0.01, push)

    def _answer(self, p):
        code = p[0]
        self.mesh_seen += 1
        if self.close_after is not None and self.mesh_seen >= self.close_after:
            return [CLOSE]
        tag = self.fake.take_tag()
        out = [sent(tag, self.fake.timeout_ms)]
        self.seen_code[code] = self.seen_code.get(code, 0) + 1
        lost = (code, self.seen_code[code]) in self.drop
        if self.lose is not None and code != LOGIN:
            lost = lost or bool(self.lose(code))
        if code == SEND_TXT:
            text = p[13:].decode("ascii")
            self.cli_seen.append(text)
            if lost or code in self.silent or ("cli:" + text) in self.silent:
                return out
            if text.startswith("setperm "):
                if self.setperm_works:
                    self.admin = False
                reply = "OK"
            else:
                reply = self.settings.get(text)
            if reply is not None:
                self.fake.inbox.append(msg_v3(reply, pk=self.key, ts=self.reply_ts))
                out.append(MSG_WAITING)
            return out
        if lost or code in self.silent:
            return out
        if code == LOGIN:
            if self.admin:
                push = login_ok(pk=self.key, admin_code=1, acl=3)
            elif self.guest_ok:
                push = login_ok(pk=self.key, admin_code=0, acl=0)
            elif self.spurious_login_fail:
                out.append(self._later(login_fail(pk=self.key)))
                return out
            else:
                return out                  # refused: the firmware sends nothing at all
            token = object()
            self.login_pending = token
            if self.held:
                self.held.pop(0)

                def misread():
                    if self.login_pending is not token:
                        return []
                    self.login_pending = None
                    self.misparsed += 1
                    return [login_ok(pk=self.key, admin_code=0, acl=0)]
                out.append(Call(0.0, misread))

            def real():
                if self.login_pending is not token:
                    return []               # openHop already gave a misread answer
                self.login_pending = None
                if self.route_after_login is not None:
                    self.fake.set_route(self.key, self.route_after_login)
                return [push]
            out.append(Call(self.login_delay_s, real))
            return out
        elif code == STATUS:
            self.status_calls += 1
            n = self.status_calls
            push = status_push(status_raw(
                batt_mv=4000, noise_floor=-110, recv=1000 + 100 * n, sent=500 + 20 * n,
                tx_air_s=100 + n, uptime_s=86_400 + 60 * n, rx_air_s=500 + 5 * n,
                recv_flood=800 + 80 * n, flood_dups=200 + 20 * n, recv_errors=10 + n),
                pk=self.key)
            if self.hold_status:
                self.held.append(push)
                return out
            if self.late_status_s is not None:
                def late(push=push):
                    if self.login_pending is not None:
                        self.login_pending = None
                        self.misparsed += 1
                        return [login_ok(pk=self.key, admin_code=0, acl=0)]
                    return [push]
                out.append(Call(self.late_status_s, late))
                return out
        elif code == TELEMETRY:
            push = telemetry_push(bytes([1, 116]) + (400).to_bytes(2, "big")
                                  + bytes([1, 103]) + (215).to_bytes(2, "big", signed=True),
                                  pk=self.key)
        elif code == BINARY:
            req = p[33:]
            if req[0] == 7 and self.drop_owner > 0:
                self.drop_owner -= 1
                return out
            if req[0] == 7:
                data = ("%s\nHilltop\nops@example" % self.firmware).encode()
            else:
                count, offset = req[2], struct.unpack_from("<H", req, 3)[0]
                rows = self.neighbours[offset:offset + count]
                data = struct.pack("<HH", len(self.neighbours), len(rows)) + b"".join(
                    prefix + struct.pack("<Ib", ago, snr) for prefix, ago, snr in rows)
            push = binary_push(tag, data)
        else:
            return out
        out.append(self._later(push))
        return out
