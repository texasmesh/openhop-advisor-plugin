"""Advisor's companion client: the one place that talks to the mesh (DESIGN Revision 1).

Advisor reaches the repeater it reviews through its own openHop-hosted companion, over the
MeshCore companion frame protocol on 127.0.0.1 (A4):

    client -> server   0x3C | u16 LE length | payload      (payload[0] = command code)
    server -> client   0x3E | u16 LE length | payload      (payload[0] = response code;
                                                             >= 0x80 is an unsolicited push)

This module is the plugin's security chokepoint. Every byte written to the socket goes
through ``_send_frame``, which refuses any command code outside ``ALLOWED_COMMANDS``, binary
requests other than neighbours / owner info, logins with a password, and CLI text other than
the read commands and Advisor's own self-revoke (A7, A8). It also counts mesh requests
against the review budget (A12), so nothing can spend airtime around it.

Reply correlation (A11). The protocol has no request ids for login, status, telemetry or CLI
replies: a reply is known only by the sender's 6-byte key prefix. A reply that arrives after
we gave up waiting is indistinguishable from the reply to the next request of the same kind.
So after a timeout of kind K for a target, the target is "stale" for K for ``reply_timeout_s``
more, and the next K request to that target first waits that window out (dropping whatever
arrives in it) before it is sent. Anything accepted afterwards arrived after the new request
was sent and after every earlier request of that kind had had 2 x ``reply_timeout_s`` to be
answered. The alternative, flushing the queue just before sending, is not enough: a late
reply landing after the send would still be taken for the new one. Binary requests carry a
tag and are matched by it, so they need no window.

Retries (0.0.4). The window exists so a late reply can't answer a *different* request. A
retry of the *identical* request may take the late reply to the earlier attempt: it answers
the same question. So the window records what timed out (the kind, or the CLI text), and a
request skips the wait only when the caller flags it ``retry=True`` *and* it repeats exactly
what timed out; any other request, including an unflagged identical one, waits as above.
Logins never skip. A retry that skipped the window and got an answer may have been answered
by the earlier attempt's late reply, so the repeater's reply to the retry itself may still be
on its way: the retry is recorded as unanswered (see below) and the window is re-armed for
what it asked, to whichever is later of ``reply_timeout_s`` after the answer and
2 x ``reply_timeout_s`` after the retry was sent. A different next request then waits that out
(and drops or drains the duplicate); a further identical retry could still skip. A request
that ends in an exception after it may have been sent (cancelled, connection lost) arms a
window too, with nothing recorded as skippable.

Unanswered requests (Revision 2). openHop matches a login reply by sender only: while a blank
login is pending, any late RESPONSE from the target (a status, telemetry or binary reply to an
earlier request) is parsed as the login's answer and comes out as LOGIN_FAIL or as a
non-admin LOGIN_SUCCESS. So a blank login proves "not admin" only when no earlier request to
that target can still be answered. Every mesh request that ends without its answer (timeout,
a LOGIN_FAIL, cancellation, a lost connection) is recorded in ``unanswered_at[target]`` and
``last_unanswered_at`` (monotonic time it was given up on); the service waits those out
before a confirming login. A LOGIN_FAIL is never taken as an answer: a repeater sends nothing
at all for a refused blank login, so a LOGIN_FAIL can only be such a misread.

Logging never includes frame payloads, keys, names or CLI text (A18): codes and lengths only.
"""

from __future__ import annotations

import asyncio
import collections
import contextlib
import logging
import struct
import time
from typing import Callable, Optional

from advisor import contracts
from advisor.contracts import (
    ALLOWED_BINARY_REQS,
    ALLOWED_COMMANDS,
    APP_TARGET_VER,
    CLI_READ_COMMANDS,
    CLI_REPLY_MAX,
    CMD_ADD_UPDATE_CONTACT,
    CMD_APP_START,
    CMD_DEVICE_QUERY,
    CMD_GET_CONTACT_BY_KEY,
    CMD_GET_DEVICE_TIME,
    CMD_SEND_BINARY_REQ,
    CMD_SEND_LOGIN,
    CMD_SEND_STATUS_REQ,
    CMD_SEND_TELEMETRY_REQ,
    CMD_SEND_TXT_MSG,
    CMD_SYNC_NEXT_MESSAGE,
    ERR_NOT_FOUND,
    ERR_TABLE_FULL,
    FRAME_IN,
    FRAME_OUT,
    MAX_FRAME,
    NAME_MAX,
    PUBKEY_RE,
    PUSH_BINARY_RESPONSE,
    PUSH_LOGIN_FAIL,
    PUSH_LOGIN_SUCCESS,
    PUSH_MSG_WAITING,
    PUSH_STATUS_RESPONSE,
    PUSH_TELEMETRY_RESPONSE,
    RESP_CONTACT,
    RESP_CONTACT_MSG_RECV,
    RESP_CONTACT_MSG_RECV_V3,
    RESP_CURR_TIME,
    RESP_DEVICE_INFO,
    RESP_ERR,
    RESP_NO_MORE_MESSAGES,
    RESP_OK,
    RESP_SELF_INFO,
    RESP_SENT,
    TXT_TYPE_CLI_DATA,
    Route,
)

logger = logging.getLogger("advisor.companion")

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})

# Commands that put a packet on the air. Each one costs a unit of the review budget (A12).
MESH_COMMANDS = frozenset({
    CMD_SEND_TXT_MSG, CMD_SEND_LOGIN, CMD_SEND_STATUS_REQ, CMD_SEND_TELEMETRY_REQ,
    CMD_SEND_BINARY_REQ,
})

_PUSH_FLOOR = 0x80
_PK_SIZE, _PK6 = 32, 6

# Message codes SYNC_NEXT_MESSAGE may return besides V3 contact messages: legacy contact (7),
# channel (8), channel V3 (17), channel data (27). Consumed and ignored.
_MESSAGE_CODES = frozenset({RESP_CONTACT_MSG_RECV, 8, RESP_CONTACT_MSG_RECV_V3, 17, 27})
_DRAIN_MAX = 64             # messages per drain; a flood of channel chatter can't pin us

_APP_START = bytes([CMD_APP_START, 3, 0, 0, 0, 0, 0, 0])
_OUT_PATH_UNKNOWN = 0xFF
_CONTACT_OUT_PATH_LEN = 1 + 34       # frame offset of out_path_len (code byte + body @34)
_ADV_TYPE_REPEATER = 2
_PATH_SIZE = 64


class CompanionError(Exception):
    """Something went wrong talking to the companion."""


class NotAllowed(CompanionError):
    """A frame or CLI command outside Advisor's allowlist (A7, A8). Nothing was sent."""


class BudgetExceeded(CompanionError):
    """The review's mesh request budget is spent (A12). Nothing was sent."""


class Hijacked(CompanionError):
    """The connection closed under us, most likely because another client took the
    companion (openHop allows one TCP client per companion) (A4)."""


class NotLoopback(CompanionError):
    """The companion host is not a loopback address (A4)."""


def _pubkey(pubkey_hex: str) -> bytes:
    if not isinstance(pubkey_hex, str) or not PUBKEY_RE.fullmatch(pubkey_hex):
        raise ValueError("pubkey must be 64 lowercase hex")
    return bytes.fromhex(pubkey_hex)


class AdvisorCompanion:
    """One connection to Advisor's own companion, for one review or ledger retry."""

    LOCAL_TIMEOUT_S = 5.0       # a local command's response; the companion is on loopback
    LOGIN_GRACE_S = 5.0         # added to the SENT timeout hint for a login
    LOGIN_WAIT_CAP_S = 30.0
    MSG_POLL_S = 1.0            # drain even without a MSG_WAITING doorbell, in case one is lost

    def __init__(
        self,
        host: str,
        port: int,
        *,
        request_budget: int = contracts.MAX_MESH_REQUESTS_PER_REVIEW,
        reply_timeout_s: float = 15.0,
    ) -> None:
        if host not in LOOPBACK_HOSTS:
            raise NotLoopback("companion host must be loopback")
        self.host = host
        self.port = int(port)
        self.request_budget = request_budget
        self.reply_timeout_s = reply_timeout_s

        self.mesh_requests = 0
        self.consecutive_timeouts = 0
        self.own_pubkey_hex: Optional[str] = None
        # Monotonic time of the latest mesh request that ended without its answer: to any
        # target, and per target (64-hex key). See "Unanswered requests" above.
        self.last_unanswered_at: Optional[float] = None
        self.unanswered_at: dict[str, float] = {}
        # pubkey hex -> the server_time of the latest successful blank login (this session).
        self.last_login_server_time: dict[str, int] = {}

        self._reader: Optional[asyncio.StreamReader] = None
        self._writer: Optional[asyncio.StreamWriter] = None
        self._reader_task: Optional[asyncio.Task] = None
        self._keepalive_task: Optional[asyncio.Task] = None
        self._opened = False
        self._closing = False
        self._dead: Optional[CompanionError] = None

        # Created in open(), inside the running loop.
        self._responses: Optional[asyncio.Queue] = None
        self._cmd_lock: Optional[asyncio.Lock] = None
        self._cli_lock: Optional[asyncio.Lock] = None
        self._push_cond: Optional[asyncio.Condition] = None
        self._msg_waiting: Optional[asyncio.Event] = None
        self._dead_event: Optional[asyncio.Event] = None

        # Pushes awaiting a claimant, with a sequence number so a request only ever claims
        # pushes that arrived after it was sent.
        self._pushes: collections.deque = collections.deque(maxlen=64)
        self._push_seq = 0
        # (kind, pk6) -> monotonic time until which replies of that kind are presumed stale.
        self._stale_until: dict[tuple[str, bytes], float] = {}
        # (kind, pk6) -> what timed out (a CLI command's text, or the kind): a retry flagged
        # by the caller that repeats it exactly may take the late reply, so it skips the window.
        self._stale_what: dict[tuple[str, bytes], str] = {}

    # ----------------------------------------------------------------------------------
    # Lifecycle
    # ----------------------------------------------------------------------------------

    async def open(self) -> dict:
        """Connect, start the app session (V3 message frames) and return our self info."""
        if self._opened:
            raise CompanionError("already open")
        self._responses = asyncio.Queue()
        self._cmd_lock = asyncio.Lock()
        self._cli_lock = asyncio.Lock()
        self._push_cond = asyncio.Condition()
        self._msg_waiting = asyncio.Event()
        self._dead_event = asyncio.Event()
        try:
            self._reader, self._writer = await asyncio.wait_for(
                asyncio.open_connection(self.host, self.port), self.LOCAL_TIMEOUT_S)
        except (OSError, asyncio.TimeoutError) as exc:
            raise CompanionError("could not connect to the companion") from exc
        self._opened = True
        self._reader_task = asyncio.ensure_future(self._reader_loop())
        try:
            frame = await self._local(_APP_START, {RESP_SELF_INFO})
            info = self._parse_self_info(frame)
            frame = await self._local(bytes([CMD_DEVICE_QUERY, APP_TARGET_VER]),
                                      {RESP_DEVICE_INFO, RESP_ERR})
            if frame[0] != RESP_DEVICE_INFO:
                raise CompanionError("companion refused DEVICE_QUERY")
        except BaseException:
            await self.close()
            raise
        self.own_pubkey_hex = info["pubkey"]
        self._keepalive_task = asyncio.ensure_future(self._keepalive_loop())
        logger.info("companion session open")
        return info

    async def close(self) -> None:
        """Stop the keepalive and reader and close the socket. Safe to call repeatedly."""
        self._closing = True
        if self._dead is None:
            self._dead = CompanionError("companion connection closed")
        if self._dead_event is not None:
            self._dead_event.set()
        current = asyncio.current_task()
        for task in (self._keepalive_task, self._reader_task):
            if task is not None and task is not current and not task.done():
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await task
        self._keepalive_task = self._reader_task = None
        writer, self._writer = self._writer, None
        if writer is not None:
            with contextlib.suppress(Exception):
                writer.close()
                await writer.wait_closed()
        await self._wake_all()

    @staticmethod
    def _parse_self_info(frame: bytes) -> dict:
        # [5][adv_type][tx][max_tx][pubkey32 @4][lat @36][lon @40][multi_acks @44]
        # [advert_loc @45][telem @46][manual_add @47][freq kHz u32 @48][bw Hz u32 @52]
        # [sf @56][cr @57][name @58...]
        if len(frame) < 58:
            raise CompanionError("SELF_INFO too short")
        freq_khz, bw_hz = struct.unpack_from("<II", frame, 48)
        name = frame[58:].split(b"\x00", 1)[0].decode("utf-8", errors="replace")[:NAME_MAX]
        return {
            "pubkey": frame[4:36].hex(),
            "name": name,
            "radio": {
                "freq_mhz": freq_khz / 1000.0,
                "bw_khz": bw_hz / 1000.0,
                "sf": frame[56],
                "cr": frame[57],
            },
        }

    def _check_open(self) -> None:
        if self._dead is not None:
            raise self._dead
        if not self._opened:
            raise CompanionError("companion not open")

    def _fail(self, exc: CompanionError) -> None:
        """Mark the connection dead; every waiter wakes and raises ``exc``."""
        if self._dead is None:
            self._dead = exc
        if self._dead_event is not None:
            self._dead_event.set()
        if self._responses is not None:
            self._responses.put_nowait(None)
        if self._msg_waiting is not None:
            self._msg_waiting.set()

    async def _wake_all(self) -> None:
        if self._responses is not None:
            self._responses.put_nowait(None)
        if self._msg_waiting is not None:
            self._msg_waiting.set()
        if self._push_cond is not None:
            async with self._push_cond:
                self._push_cond.notify_all()

    # ----------------------------------------------------------------------------------
    # The chokepoint (A7, A8, A12)
    # ----------------------------------------------------------------------------------

    def _cli_allowed(self, text: str) -> bool:
        if not isinstance(text, str) or not text.isascii():
            return False
        if any(c in text for c in "|\n\r\x00"):
            return False
        if text in CLI_READ_COMMANDS:
            return True
        if self.own_pubkey_hex is None:
            return False
        try:
            return text == contracts.revoke_command(self.own_pubkey_hex)
        except ValueError:
            return False

    def _frame_allowed(self, payload: bytes) -> bool:
        if not payload or payload[0] not in ALLOWED_COMMANDS:
            return False
        code = payload[0]
        if code == CMD_SEND_BINARY_REQ:
            return len(payload) > 33 and payload[33] in ALLOWED_BINARY_REQS
        if code == CMD_SEND_LOGIN:
            return len(payload) == 1 + _PK_SIZE                 # empty password only
        if code == CMD_SEND_TXT_MSG:
            # [2][txt_type][attempt][ts u32][pk6][text]
            if len(payload) < 13 or payload[1] != TXT_TYPE_CLI_DATA:
                return False
            try:
                text = bytes(payload[13:]).decode("ascii")
            except UnicodeDecodeError:
                return False
            return self._cli_allowed(text)
        return True

    async def _send_frame(self, payload: bytes) -> None:
        """Write one frame. The only code path that writes to the socket."""
        payload = bytes(payload)
        if not self._frame_allowed(payload):
            logger.warning("refused frame code=%d len=%d", payload[0] if payload else -1,
                           len(payload))
            raise NotAllowed("frame not allowed")
        if len(payload) > MAX_FRAME:
            raise NotAllowed("frame too long")
        self._check_open()
        code = payload[0]
        if code in MESH_COMMANDS:
            if self.mesh_requests >= self.request_budget:
                raise BudgetExceeded("mesh request budget for this review is spent")
            self.mesh_requests += 1
        writer = self._writer
        if writer is None:
            raise CompanionError("companion not open")
        logger.debug("send code=%d len=%d", code, len(payload))
        try:
            writer.write(bytes([FRAME_IN]) + struct.pack("<H", len(payload)) + payload)
            await writer.drain()
        except (ConnectionError, OSError) as exc:
            self._fail(Hijacked("another client took the companion"))
            raise self._dead from exc

    # ----------------------------------------------------------------------------------
    # Reader, pushes, keepalive
    # ----------------------------------------------------------------------------------

    async def _reader_loop(self) -> None:
        reader = self._reader
        assert reader is not None
        try:
            while True:
                head = await reader.readexactly(3)
                if head[0] != FRAME_OUT:
                    raise ValueError("bad frame prefix")
                (length,) = struct.unpack_from("<H", head, 1)
                payload = await reader.readexactly(length) if length else b""
                if not payload:
                    continue
                code = payload[0]
                logger.debug("recv code=%#x len=%d", code, len(payload))
                if code >= _PUSH_FLOOR:
                    await self._on_push(code, payload)
                else:
                    self._responses.put_nowait(payload)
        except asyncio.CancelledError:
            raise
        except (asyncio.IncompleteReadError, ConnectionError, OSError):
            if not self._closing:
                logger.warning("companion connection lost (another client took it?)")
                self._fail(Hijacked("another client took the companion"))
        except ValueError:
            if not self._closing:
                logger.warning("companion sent a malformed frame; closing")
                self._fail(CompanionError("companion protocol error"))
        await self._wake_all()

    async def _on_push(self, code: int, payload: bytes) -> None:
        if code == PUSH_MSG_WAITING:
            self._msg_waiting.set()
            return
        if code not in (PUSH_LOGIN_SUCCESS, PUSH_LOGIN_FAIL, PUSH_STATUS_RESPONSE,
                        PUSH_TELEMETRY_RESPONSE, PUSH_BINARY_RESPONSE):
            return                      # adverts, rx log and the like: not ours to read
        async with self._push_cond:
            self._push_seq += 1
            self._pushes.append((self._push_seq, payload))
            self._push_cond.notify_all()

    async def _keepalive_loop(self) -> None:
        """GET_DEVICE_TIME every KEEPALIVE_S: local only, keeps openHop from dropping us."""
        while True:
            await asyncio.sleep(contracts.KEEPALIVE_S)
            try:
                await self._local(bytes([CMD_GET_DEVICE_TIME]), {RESP_CURR_TIME, RESP_ERR})
            except Hijacked:
                return
            except CompanionError as exc:
                if self._dead is not None:
                    return
                logger.warning("keepalive failed: %s", type(exc).__name__)

    # ----------------------------------------------------------------------------------
    # Request / response plumbing
    # ----------------------------------------------------------------------------------

    async def _command(self, payload: bytes, expected: set) -> bytes:
        """Send one command and return its response. Caller holds ``_cmd_lock``.

        With the lock held nothing else is in flight, so anything already queued is a
        leftover from a command that timed out and is dropped before sending.
        """
        while not self._responses.empty():
            if self._responses.get_nowait() is None:
                self._check_open()
        await self._send_frame(payload)
        deadline = time.monotonic() + self.LOCAL_TIMEOUT_S
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise CompanionError("companion did not answer")
            try:
                frame = await asyncio.wait_for(self._responses.get(), remaining)
            except asyncio.TimeoutError:
                raise CompanionError("companion did not answer") from None
            if frame is None:
                self._check_open()
                continue
            if frame[0] in expected:
                return frame
            logger.debug("discarding unexpected response code=%d", frame[0])

    async def _local(self, payload: bytes, expected: set) -> bytes:
        self._check_open()
        async with self._cmd_lock:
            return await self._command(payload, expected)

    async def _mesh_send(self, payload: bytes) -> tuple[int, int, int]:
        """Send a mesh request; return (tag, timeout_ms, push seq before sending)."""
        self._check_open()
        async with self._cmd_lock:
            seq0 = self._push_seq
            frame = await self._command(payload, {RESP_SENT, RESP_ERR})
        if frame[0] == RESP_ERR:
            err = frame[1] if len(frame) > 1 else -1
            logger.info("companion refused request code=%d error=%d", payload[0], err)
            raise CompanionError("companion refused the request (error %d)" % err)
        if len(frame) < 10:
            raise CompanionError("short SENT response")
        tag, timeout_ms = struct.unpack_from("<II", frame, 2)
        return tag, timeout_ms, seq0

    async def _wait_push(self, match: Callable[[bytes], bool], seq0: int,
                         timeout: float) -> Optional[bytes]:
        """Claim the first push after ``seq0`` that ``match``es, or None on timeout."""
        found: list[bytes] = []

        def ready() -> bool:
            if self._dead is not None:
                return True
            for item in self._pushes:
                seq, payload = item
                if seq > seq0 and match(payload):
                    self._pushes.remove(item)
                    found.append(payload)
                    return True
            return False

        try:
            async with self._push_cond:
                await asyncio.wait_for(self._push_cond.wait_for(ready), timeout)
        except asyncio.TimeoutError:
            pass
        self._check_open()
        return found[0] if found else None

    async def _wait_stale(self, key: tuple[str, bytes], what: Optional[str] = None,
                          retry: bool = False) -> bool:
        """Wait out the window after a timed-out request of the same kind (A11). Only a retry
        (``retry``) of exactly what timed out (``what``) skips it, as the late reply answers it
        too; then the window is left in place and True is returned, and the caller must
        ``_skipped_answered`` if the retry gets an answer."""
        until = self._stale_until.get(key)
        if until is None:
            return False
        remaining = until - time.monotonic()
        if retry and what is not None and self._stale_what.get(key) == what and remaining > 0:
            return True
        if remaining > 0:
            logger.debug("waiting %.1fs for a late reply window to pass", remaining)
            with contextlib.suppress(asyncio.TimeoutError):
                await asyncio.wait_for(self._dead_event.wait(), remaining)
            self._check_open()
        self._stale_until.pop(key, None)
        self._stale_what.pop(key, None)
        return False

    def _skipped_answered(self, key: tuple[str, bytes], pk: bytes, what: str,
                          sent_at: float) -> None:
        """A retry that skipped the window got an answer, possibly the earlier attempt's late
        reply: its own reply may still come. Record it unanswered and re-arm the window for
        it (see "Retries (0.0.4)")."""
        now = time.monotonic()
        self._unanswered(pk)
        self._stale_until[key] = max(now + self.reply_timeout_s,
                                     sent_at + 2 * self.reply_timeout_s)
        self._stale_what[key] = what

    def _unanswered(self, pk: bytes) -> None:
        now = time.monotonic()
        self.last_unanswered_at = now
        self.unanswered_at[pk.hex()] = now

    @contextlib.contextmanager
    def _tracked(self, pk: bytes, key: Optional[tuple[str, bytes]] = None):
        """Around a mesh request and its wait: if it ends in an exception (cancelled, the
        connection lost, ...) its reply may still come, so it counts as unanswered and (with
        ``key``) arms the window, with nothing skippable. Refusals raised before anything was
        sent don't."""
        try:
            yield
        except (NotAllowed, BudgetExceeded):
            raise
        except BaseException:
            self._unanswered(pk)
            if key is not None:
                self._stale_until[key] = max(self._stale_until.get(key, 0.0),
                                             time.monotonic() + self.reply_timeout_s)
                self._stale_what.pop(key, None)
            raise

    def _timed_out(self, key: tuple[str, bytes], pk: bytes, what: Optional[str] = None) -> None:
        self.consecutive_timeouts += 1
        self._stale_until[key] = time.monotonic() + self.reply_timeout_s
        if what is None:
            self._stale_what.pop(key, None)
        else:
            self._stale_what[key] = what
        self._unanswered(pk)

    def _answered(self) -> None:
        self.consecutive_timeouts = 0

    # ----------------------------------------------------------------------------------
    # Public API
    # ----------------------------------------------------------------------------------

    async def ensure_contact(self, pubkey_hex: str, name: str) -> None:
        """Make sure the target is in the companion's contact table. Local only."""
        pk = _pubkey(pubkey_hex)
        frame = await self._local(bytes([CMD_GET_CONTACT_BY_KEY]) + pk, {RESP_CONTACT, RESP_ERR})
        if frame[0] == RESP_CONTACT:
            return
        if len(frame) < 2 or frame[1] != ERR_NOT_FOUND:
            raise CompanionError("contact lookup failed")
        raw = str(name).encode("utf-8", errors="replace")[:NAME_MAX - 1]
        while raw:                      # don't leave half a codepoint at the cut
            try:
                raw.decode("utf-8")
                break
            except UnicodeDecodeError:
                raw = raw[:-1]
        payload = (
            bytes([CMD_ADD_UPDATE_CONTACT]) + pk
            + bytes([_ADV_TYPE_REPEATER, 0, _OUT_PATH_UNKNOWN]) + bytes(_PATH_SIZE)
            + raw.ljust(NAME_MAX, b"\x00")
            + struct.pack("<IiiI", 0, 0, 0, int(time.time()))
        )
        frame = await self._local(payload, {RESP_OK, RESP_ERR})
        if frame[0] == RESP_OK:
            return
        if len(frame) > 1 and frame[1] == ERR_TABLE_FULL:
            raise CompanionError("contact table full")
        raise CompanionError("could not add the contact")

    async def contact_route(self, pubkey_hex: str) -> Route | None:
        """The companion's stored route to a contact, read locally (no airtime, no budget).

        ``None`` when the contact isn't in the table. ``known`` is False for an unknown path
        (out_path_len 0xFF) or an invalid hash size (firmware has no 4-byte hashes)."""
        pk = _pubkey(pubkey_hex)
        frame = await self._local(bytes([CMD_GET_CONTACT_BY_KEY]) + pk, {RESP_CONTACT, RESP_ERR})
        if frame[0] == RESP_ERR:
            if len(frame) < 2 or frame[1] != ERR_NOT_FOUND:
                raise CompanionError("contact lookup failed")
            return None
        if len(frame) <= _CONTACT_OUT_PATH_LEN:
            raise CompanionError("contact reply too short")
        value = frame[_CONTACT_OUT_PATH_LEN]
        if value == _OUT_PATH_UNKNOWN or (value >> 6) == 3:
            return {"known": False, "hops": None, "hash_size": None}
        return {"known": True, "hops": value & 63, "hash_size": (value >> 6) + 1}

    async def login_blank(self, pubkey_hex: str) -> dict:
        """Log in with an empty password (A7).

        ``{"outcome", "is_admin", "acl_role", "fw_level", "server_time"}``; ``outcome`` is
        ``"admin"`` (admin code 1 or ACL role 3), ``"not_admin"`` (any other success) or
        ``"no_reply"`` (a timeout or a LOGIN_FAIL, which proves nothing: the firmware sends
        no reply to a refused login, so a LOGIN_FAIL is openHop misreading some other reply).
        A ``"not_admin"`` is only trustworthy when no earlier request to the target is still
        unanswered (see ``unanswered_at``); that is the caller's to check."""
        pk = _pubkey(pubkey_hex)
        pk6 = pk[:_PK6]
        key = ("login", pk6)
        with self._tracked(pk, key):
            await self._wait_stale(key)
            _, timeout_ms, seq0 = await self._mesh_send(bytes([CMD_SEND_LOGIN]) + pk)
            wait = min(timeout_ms / 1000.0 + self.LOGIN_GRACE_S, self.LOGIN_WAIT_CAP_S)

            def match(p: bytes) -> bool:
                if p[0] == PUSH_LOGIN_SUCCESS:
                    return len(p) >= 14 and p[2:8] == pk6
                return p[0] == PUSH_LOGIN_FAIL and len(p) >= 8 and p[2:8] == pk6

            push = await self._wait_push(match, seq0, wait)
        if push is None or push[0] == PUSH_LOGIN_FAIL:
            # The login's real answer (if any) may still arrive: unanswered either way.
            self._timed_out(key, pk)
            return {"outcome": "no_reply", "is_admin": False, "acl_role": None,
                    "fw_level": None, "server_time": None}
        self._answered()
        # [0x85][admin_code][pk6][server_time u32 @8][acl @12][fw_level @13]
        (server_time,) = struct.unpack_from("<I", push, 8)
        self.last_login_server_time[pubkey_hex] = server_time
        acl_role = push[12] & 3
        admin = push[1] == 1 or acl_role == 3
        return {
            "outcome": "admin" if admin else "not_admin",
            "is_admin": admin,
            "acl_role": acl_role,
            "fw_level": push[13],
            "server_time": server_time,
        }

    async def _pk6_request(self, kind: str, payload: bytes, pk: bytes,
                           push_code: int, retry: bool = False) -> Optional[bytes]:
        pk6 = pk[:_PK6]
        key = (kind, pk6)
        with self._tracked(pk, key):
            skipped = await self._wait_stale(key, kind, retry)
            _, _, seq0 = await self._mesh_send(payload)
            sent_at = time.monotonic()
            push = await self._wait_push(
                lambda p: p[0] == push_code and len(p) >= 8 and p[2:8] == pk6,
                seq0, self.reply_timeout_s)
        if push is None:
            self._timed_out(key, pk, kind)
            return None
        self._answered()
        if skipped:
            self._skipped_answered(key, pk, kind, sent_at)
        return push[8:]

    async def status(self, pubkey_hex: str, *, retry: bool = False) -> Optional[bytes]:
        """Raw RepeaterStats struct from the target, or None on no answer. ``retry``: this
        repeats a status request that just got no answer (see "Retries (0.0.4)")."""
        pk = _pubkey(pubkey_hex)
        return await self._pk6_request("status", bytes([CMD_SEND_STATUS_REQ]) + pk, pk,
                                       PUSH_STATUS_RESPONSE, retry)

    async def telemetry(self, pubkey_hex: str, *, retry: bool = False) -> Optional[bytes]:
        """LPP telemetry from the target (remote form), or None on no answer. ``retry`` as
        for ``status``."""
        pk = _pubkey(pubkey_hex)
        return await self._pk6_request("telemetry",
                                       bytes([CMD_SEND_TELEMETRY_REQ, 0, 0, 0]) + pk, pk,
                                       PUSH_TELEMETRY_RESPONSE, retry)

    async def binary(self, pubkey_hex: str, request: bytes) -> Optional[bytes]:
        """A binary request (neighbours / owner info only); response matched by tag."""
        pk = _pubkey(pubkey_hex)
        request = bytes(request)
        if not request or request[0] not in ALLOWED_BINARY_REQS:
            raise NotAllowed("binary request type not allowed")
        with self._tracked(pk):
            tag, _, seq0 = await self._mesh_send(bytes([CMD_SEND_BINARY_REQ]) + pk + request)
            tag_bytes = struct.pack("<I", tag)
            push = await self._wait_push(
                lambda p: p[0] == PUSH_BINARY_RESPONSE and len(p) >= 6 and p[2:6] == tag_bytes,
                seq0, self.reply_timeout_s)
        if push is None:
            self.consecutive_timeouts += 1
            self._unanswered(pk)
            return None
        self._answered()
        return push[6:]

    async def _drain(self) -> list[bytes]:
        """Pop every queued message from the companion (SYNC_NEXT_MESSAGE until none)."""
        out = []
        for _ in range(_DRAIN_MAX):
            frame = await self._local(bytes([CMD_SYNC_NEXT_MESSAGE]),
                                      _MESSAGE_CODES | {RESP_NO_MORE_MESSAGES, RESP_ERR})
            if frame[0] in (RESP_NO_MORE_MESSAGES, RESP_ERR):
                break
            out.append(frame)
        return out

    async def cli(self, pubkey_hex: str, command: str, *,
                  retry: bool = False) -> Optional[str]:
        """``cli_reply`` without the timestamp: the reply text, or None on no answer."""
        reply = await self.cli_reply(pubkey_hex, command, retry=retry)
        return None if reply is None else reply[0]

    async def cli_reply(self, pubkey_hex: str, command: str, *,
                        retry: bool = False) -> Optional[tuple[str, int]]:
        """Send one allowlisted CLI command (A8); return ``(text, ts)`` of the reply (A11).

        ``ts`` is the u32 timestamp the target stamped on its reply.

        One CLI request is outstanding at a time. Messages already queued before the send
        are discarded; after it, only a V3 contact message of type CLI_DATA from the
        target's key prefix is accepted. On timeout, returns None and marks the target
        stale so its late reply can't be read as the answer to the next command.
        ``retry``: this repeats the same command that just got no answer (see "Retries
        (0.0.4)").
        """
        pk = _pubkey(pubkey_hex)
        if not self._cli_allowed(command):
            raise NotAllowed("CLI command not allowed")
        pk6 = pk[:_PK6]
        key = ("cli", pk6)
        async with self._cli_lock:
            self._check_open()
            with self._tracked(pk, key):
                skipped = await self._wait_stale(key, command, retry)
                self._msg_waiting.clear()
                dropped = len(await self._drain())
                if dropped:
                    logger.debug("discarded %d queued message(s) before a CLI request", dropped)
                payload = (bytes([CMD_SEND_TXT_MSG, TXT_TYPE_CLI_DATA, 0])
                           + struct.pack("<I", int(time.time())) + pk6 + command.encode("ascii"))
                await self._mesh_send(payload)
                sent_at = time.monotonic()
                deadline = sent_at + self.reply_timeout_s
                while True:
                    self._msg_waiting.clear()
                    for frame in await self._drain():
                        # [16][snr][0][0][pk6 @4][path_len @10][txt_type @11][ts @12][text @16]
                        if (frame[0] == RESP_CONTACT_MSG_RECV_V3 and len(frame) >= 16
                                and frame[4:10] == pk6 and frame[11] == TXT_TYPE_CLI_DATA):
                            self._answered()
                            if skipped:
                                self._skipped_answered(key, pk, command, sent_at)
                            text = frame[16:16 + CLI_REPLY_MAX]
                            (ts,) = struct.unpack_from("<I", frame, 12)
                            return text.decode("utf-8", errors="replace").rstrip("\x00"), ts
                        logger.debug("discarded message code=%d len=%d", frame[0], len(frame))
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    with contextlib.suppress(asyncio.TimeoutError):
                        await asyncio.wait_for(self._msg_waiting.wait(),
                                               min(remaining, self.MSG_POLL_S))
                    self._check_open()
            self._timed_out(key, pk, command)
            return None
