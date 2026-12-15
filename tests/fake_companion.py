"""A scriptable fake of openHop's companion frame server, on 127.0.0.1:0.

It speaks the frame formats ``advisor.companion`` relies on (openhop_core
companion/frame_server/commands_*.py), records every payload the client sends, and answers
from ``script[code]`` when present, else from built-in defaults. A script is a callable
``payload -> list of items``; an item is a payload (framed and written now), ``Later(delay,
payload)`` (written after ``delay`` seconds), or ``CLOSE`` (drop the connection). An empty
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


def wire(payload: bytes) -> bytes:
    return b"\x3e" + struct.pack("<H", len(payload)) + payload


def self_info(*, key=OWN_KEY, name=b"advisor", freq_khz=910525, bw_hz=62500, sf=7, cr=5):
    return (bytes([5, 1, 22, 22]) + key + struct.pack("<ii", 0, 0) + bytes([0, 0, 0, 0])
            + struct.pack("<II", freq_khz, bw_hz) + bytes([sf, cr]) + name)


def sent(tag=0, timeout_ms=1000, flood=1):
    return bytes([6, flood]) + struct.pack("<II", tag, timeout_ms)


def contact(key=TARGET):
    return bytes([3]) + key + bytes(147 - 32)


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
            return [contact(payload[1:33])] if payload[1:33] in self.contacts else [ERR_NOT_FOUND]
        if code == ADD_CONTACT:
            self.contacts.add(payload[1:33])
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
            if isinstance(item, Later):
                self._later(item)
            else:
                self.writer.write(wire(item))

    def _later(self, item):
        async def go():
            await asyncio.sleep(item.delay)
            self.emit([item.payload])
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
