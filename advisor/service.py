"""The service: reads config.json, answers its `_cmd` mailbox, runs reviews, writes runtime.json.

The config poll, the heartbeat and the plugin manager check share one asyncio event loop with
the work: reviews, ledger retries and mailbox commands run as tasks, and the database and the
ledger file are touched from threads, so nothing ever delays the heartbeat. One companion
connection at a time (``_companion_lock``): prepare, a review and a ledger retry never overlap.

Security (docs/DESIGN.md Revisions 1 and 2): every repeater is on the revocation ledger before
the page may log in to it (``prepare`` always adds it). After every review that had or may
have had admin, the last mesh frames are ``setperm <own key> 0`` and a blank login that
confirms it (A1), in a ``finally`` that covers done, cancel and failure. An entry is cleared
only by a blank login from the same Advisor key that comes back "not admin" while no request
to that repeater is still possibly in flight (``_check``); a LOGIN_FAIL or silence never
clears it (A2). Logs carry review ids, never keys, names or CLI text (A18). See
docs/CONTRACT.md for every file shape.
"""

from __future__ import annotations

import asyncio
import functools
import inspect
import json
import logging
import os
import re
import secrets
import tempfile
import time
from pathlib import Path
from typing import Any, Callable, Optional

from . import __version__
from . import constants as C
from . import contracts
from .collect import collect
from .companion import (
    LOOPBACK_HOSTS,
    AdvisorCompanion,
    BudgetExceeded,
    CompanionError,
    Hijacked,
)
from .contracts import NAME_MAX, PUBKEY_RE, REVIEW_ID_RE, ROLES, WINDOWS_S
from .ledger import KeyConflict, Ledger, LedgerError, LedgerFull
from .manager import ManagerError, PluginManager, manager_socket
from .rules import run_rules, start_here, summary
from .store import Store
from .wire import clean_text

logger = logging.getLogger(__name__)

_CMD_KEYS = {"id", "action", "args"}

# Each action's exact argument keys (A15): an unknown or a missing key is an error.
_ACTION_ARGS: dict[str, frozenset] = {
    "ping": frozenset(),
    "prepare": frozenset({"pubkey", "name", "admin"}),
    "review": frozenset({"pubkey", "window_s", "role", "fw_level"}),
    "cancel": frozenset(),
    "history": frozenset({"pubkey"}),
    "report": frozenset({"review_id"}),
    "forget": frozenset({"pubkey"}),
    "forget_all": frozenset(),
    "revoke_retry": frozenset(),
    "ledger_dismiss": frozenset({"pubkey"}),
}

HIJACKED = "another client took the companion"
_ACTIVE = ("preparing", "running")
_ID_CHARS = "abcdefghijklmnopqrstuvwxyz0123456789"

# Results that carry review data: kept in runtime.json for C.RESULT_TTL_S, never in mailbox.json.
_EPHEMERAL_ACTIONS = frozenset({"report", "history"})
TOO_LARGE = "That result is too large to show."

# Ledger statuses and the last_error shown with them (docs/CONTRACT.md).
NO_REPLY_ERROR = ("No answer to the check. If this repeater has a guest password, Advisor"
                  " can't confirm; remove it yourself.")
KEY_CHANGED_ERROR = "Advisor's key changed since this review; remove the old key by hand"
STILL_ADMIN_ERROR = "Still admin after setperm."
DEFERRED_ERROR = ("Not checked yet: Advisor waits until no earlier request to this repeater"
                  " can still be answered. It will try again.")
UNREACHABLE_ERROR = "Couldn't use Advisor's companion for the check."
LEDGER_FAULT = ("the revocation ledger (revoke.json) can't be used, so Advisor won't start"
                " reviews until it is fixed; check the repeaters it lists before removing it")


def _find(pending: list[dict], pubkey: str) -> Optional[dict]:
    return next((e for e in pending if e["pubkey"] == pubkey), None)


class Refused(Exception):
    """A command the service says no to; the message is shown on the page."""


def _idle_review() -> dict[str, Any]:
    return {"state": "idle", "review_id": None, "pubkey": None, "name": None, "step": None,
            "progress": 0.0, "started_at": None, "eta_s": None, "error": None, "report": None}


def _counts(report: dict) -> dict[str, int]:
    counts = {"problem": 0, "check": 0, "unknown": 0, "fine": 0}
    for f in report.get("findings") or []:
        sev = f.get("severity") if isinstance(f, dict) else None
        if sev in counts:
            counts[sev] += 1
    return counts


def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _pubkey_arg(v: Any) -> str:
    if not isinstance(v, str) or not PUBKEY_RE.fullmatch(v):
        raise Refused("pubkey must be 64 lowercase hex characters")
    return v


def _companion_message(exc: BaseException) -> str:
    if isinstance(exc, Hijacked):
        return HIJACKED
    if isinstance(exc, BudgetExceeded):
        return "the review used up its mesh request budget"
    if isinstance(exc, CompanionError):
        return (str(exc) or "companion error")[:C.REVIEW_ERROR_MAX]
    return "unexpected error"


class Service:
    def __init__(self, data_dir: Path | str, *, manager: PluginManager | None = None,
                 clock: Callable[[], float] = time.time):
        self.data_dir = Path(data_dir)
        self.manager = manager or PluginManager(manager_socket(self.data_dir))
        self._clock = clock
        # openHop gives the plugin its own id; PLUGIN_ID is the fallback for local runs.
        self._plugin_id = os.environ.get("OPENHOP_PLUGIN_ID") or C.PLUGIN_ID
        self._stop = asyncio.Event()
        self._raw_config: str | None = None
        self.companion_cfg: dict[str, Any] = {"name": "", "host": "127.0.0.1", "port": 0,
                                              "loopback": True}
        self.problems: list[str] = []           # from config.json
        self._faults: dict[str, str] = {}       # from the service itself (store, ledger)
        self.pings = 0
        self.manager_info: dict[str, Any] = {
            "reachable": False, "error": None, "state": None, "checked_at": None}
        self.processed, self.results = self._load_mailbox()
        self._ephemeral: dict[str, Optional[str]] = {}   # result id -> the pubkey it is about

        self._tasks: set[asyncio.Task] = set()
        self._companion_lock = asyncio.Lock()
        self._comp_state, self._comp_error = "idle", None
        self._cancel = asyncio.Event()
        self._review_task: Optional[asyncio.Task] = None
        self._retry_task: Optional[asyncio.Task] = None
        self._last_retry_at: Optional[float] = None
        self._last_progress_write = 0.0
        self._window_s = 300
        self.review: dict[str, Any] = _idle_review()
        self._prepared: dict[str, tuple[float, str]] = {}   # pubkey -> (when, name)
        # Unanswered mesh requests per target (monotonic), from every closed session. A
        # previous run may have left requests in flight, so start counts as one for all.
        self._unanswered: dict[str, float] = {}
        self._started_mono = time.monotonic()

        state = self._load_state()
        self.advisor_key: Optional[str] = state["advisor_key"]
        self._review_starts: list[float] = state["review_starts"]
        self._last_start: dict[str, float] = state["last_start"]
        self._retry_mesh: list[float] = state["retry_mesh"]   # ledger-retry mesh requests

        self.ledger = Ledger(str(self.data_dir / C.LEDGER_FILE))
        self._pending: list[dict] = []
        try:
            self._pending = self.ledger.pending()
        except (LedgerError, OSError) as exc:
            self._ledger_fault(exc)
        self.store: Optional[Store] = None
        self._pins: dict[str, str] = {}
        try:
            self.store = Store(str(self.data_dir / C.DB_FILE))
            self._pins = self.store.pins()
        except Exception as exc:
            logger.error("could not open the review history (%s)", type(exc).__name__)
            self._faults["store"] = "review history is unavailable (could not open advisor.db)"

    # ---------------------------------------------------------------- run / stop

    async def run(self) -> None:
        """Run until stop(). Writes runtime.json once more on the way out."""
        self.reload_config()
        loops = [asyncio.create_task(coro) for coro in
                 (self._config_loop(), self._heartbeat_loop(), self._manager_loop(),
                  self._ledger_loop())]
        await self._stop.wait()
        for task in loops:
            task.cancel()
        # Reviews and retries get a moment to unwind (a review's finally tries to revoke, but
        # doesn't wait for anything once stop() is set); whatever doesn't finish is abandoned:
        # the ledger keeps the entry, and the retry at next start takes it up.
        work = list(self._tasks)
        for task in work:
            task.cancel()
        if work:
            await asyncio.wait(work, timeout=C.SHUTDOWN_GRACE_S)
        # A manager call still blocked in its thread is abandoned, not awaited: the process
        # exits right after (see main.py).
        await asyncio.gather(*loops, return_exceptions=True)
        self.write_runtime()

    def stop(self) -> None:
        """Ask run() to finish. Call it from the event loop (a signal handler does)."""
        self._stop.set()

    async def _sleep(self, seconds: float) -> None:
        """Sleep, but wake at once on stop()."""
        try:
            await asyncio.wait_for(self._stop.wait(), seconds)
        except asyncio.TimeoutError:
            pass

    def _spawn(self, coro) -> asyncio.Task:
        task = asyncio.get_running_loop().create_task(coro)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)
        return task

    async def drain(self) -> None:
        """Wait until every command, review and retry task has finished (tests)."""
        while self._tasks:
            await asyncio.gather(*list(self._tasks), return_exceptions=True)
            # gather() over tasks that are all already done returns without yielding, and
            # a finished task leaves _tasks only in its done-callback, which runs on the
            # next loop iteration. Yield, or this loop spins forever at 100% CPU.
            await asyncio.sleep(0)

    async def _config_loop(self) -> None:
        while not self._stop.is_set():
            await self._sleep(C.CONFIG_POLL_S)
            self.reload_config()

    async def _heartbeat_loop(self) -> None:
        """runtime.json is rewritten every few seconds: the UI reads its age as "alive"."""
        while not self._stop.is_set():
            self.write_runtime()
            await self._sleep(C.RUNTIME_HEARTBEAT_S)

    async def _manager_loop(self) -> None:
        """Ask openHop's plugin manager for our own status, every MANAGER_EVERY_S."""
        while not self._stop.is_set():
            await self._check_manager()
            await self._sleep(C.MANAGER_EVERY_S)

    async def _check_manager(self) -> None:
        info: dict[str, Any] = {"reachable": False, "error": None, "state": None}
        try:
            # The thread may block for up to the socket timeout; the heartbeat carries on.
            status = await asyncio.to_thread(self.manager.status, self._plugin_id)
            info.update(reachable=True, state=str(status.get("state", "")).lower() or None)
        except ManagerError as exc:
            info["error"] = str(exc)
        except Exception:
            logger.exception("manager check failed")
            info["error"] = "unexpected error talking to the plugin manager"
        info["checked_at"] = self._clock()
        self.manager_info = info
        self.write_runtime()

    # ---------------------------------------------------------------- config

    def reload_config(self) -> None:
        """Re-read config.json when it changed; apply it and run its `_cmd`, if any."""
        try:
            raw = (self.data_dir / "config.json").read_text(encoding="utf-8")
        except FileNotFoundError:
            raw = ""
        except OSError:
            logger.warning("could not read config.json")
            return
        if raw == self._raw_config:
            return
        self._raw_config = raw
        config, problems = self._parse_config(raw)
        self.companion_cfg = config["companion"]
        cmd = config.get("_cmd")
        if cmd is not None:
            if self._cmd_id(cmd) is None:
                problems.append("_cmd ignored: it needs an id like c-<13 digits>-<suffix>")
            else:
                self.handle_command(cmd)
        if problems != self.problems:
            for problem in problems:
                logger.warning("config: %s", problem)
        self.problems = problems
        self.write_runtime()

    @staticmethod
    def _parse_config(raw: str) -> tuple[dict[str, Any], list[str]]:
        """Validate, never raise: a bad value falls back to its default and is reported.
        The page owns config.json; the service only reads ``companion``."""
        config: dict[str, Any] = {}
        problems: list[str] = []
        if raw.strip():
            try:
                loaded = json.loads(raw)
            except ValueError:
                loaded = None
                problems.append("config.json is not valid JSON; using the defaults")
            if isinstance(loaded, dict):
                config = loaded  # unknown keys (setup, ...) are kept and ignored
            elif loaded is not None:
                problems.append("config.json must be a JSON object; using the defaults")
        comp = config.get("companion", {})
        if not isinstance(comp, dict):
            problems.append("companion must be an object")
            comp = {}
        name = comp.get("name", "")
        if not isinstance(name, str):
            problems.append("companion.name must be text")
            name = ""
        host = comp.get("host", "127.0.0.1")
        if not isinstance(host, str) or not host:
            problems.append("companion.host must be text")
            host = "127.0.0.1"
        loopback = host in LOOPBACK_HOSTS
        if not loopback:
            problems.append("companion.host must be 127.0.0.1: Advisor only connects to a"
                            " companion on this machine")
        port = comp.get("port", 0)
        if not (_is_int(port) and 0 <= port <= 65535):
            problems.append("companion.port must be a whole number from 0 to 65535")
            port = 0
        companion = {"name": clean_text(name, NAME_MAX), "host": host, "port": port,
                     "loopback": loopback}
        return {**config, "companion": companion}, problems

    def _companion_target(self) -> tuple[str, int]:
        """(host, port) of the companion, or Refused when it isn't usable (A4)."""
        cfg = self.companion_cfg
        if not cfg["loopback"]:
            raise Refused("Advisor's companion must be on this repeater (127.0.0.1)."
                          " Check the Companion tab.")
        if not cfg["port"]:
            raise Refused("Set up Advisor's companion first (Companion tab).")
        return cfg["host"], cfg["port"]

    def _companion(self, host: str, port: int, budget: int) -> AdvisorCompanion:
        return AdvisorCompanion(host, port, request_budget=budget,
                                reply_timeout_s=C.REPLY_TIMEOUT_S)

    # ---------------------------------------------------------------- mailbox

    @staticmethod
    def _cmd_id(cmd: Any) -> re.Match[str] | None:
        cid = cmd.get("id") if isinstance(cmd, dict) else None
        return C.CMD_ID_RE.match(cid) if isinstance(cid, str) else None

    def handle_command(self, cmd: Any) -> dict[str, Any] | None:
        """Run one `_cmd` once. Returns its recorded result; None when the id is unusable or
        was already processed (the config file keeps its `_cmd` until someone replaces it, so
        every poll and every restart sees the same one again), or when the action runs as a
        task, whose result is recorded when it finishes."""
        match = self._cmd_id(cmd)
        if match is None or cmd["id"] in self.processed:
            return None
        sent_at = int(match.group(1)) / 1000
        now = self._clock()
        if now - sent_at > C.CMD_MAX_AGE_S or sent_at - now > C.CMD_MAX_FUTURE_S:
            outcome: Any = {"ok": False, "error": "expired"}
        else:
            outcome = self._run_action(cmd)
        action = cmd.get("action")
        args = cmd.get("args")
        about = args.get("pubkey") if isinstance(args, dict) else None
        about = about if isinstance(about, str) else None
        if inspect.iscoroutine(outcome):
            try:
                self._spawn(self._finish(cmd["id"], action, outcome, about))
            except RuntimeError:  # no running loop: only possible outside the service
                outcome.close()
                outcome = {"ok": False, "error": "the service is not running"}
        # Remember the id before anything else can go wrong: at most once, never twice.
        self.processed = (self.processed + [cmd["id"]])[-C.MAILBOX_PROCESSED_KEPT:]
        if isinstance(outcome, dict):
            return self._record(cmd["id"], outcome, action=action, about=about)
        self._save_mailbox()
        return None

    def _record(self, cid: str, result: dict[str, Any], *, action: Any = None,
                about: Optional[str] = None) -> dict[str, Any]:
        """Keep one result. Over C.REPORT_MAX_BYTES it becomes an error. `report` and
        `history` results (review data) expire after C.RESULT_TTL_S and never reach
        mailbox.json."""
        try:
            size = len(json.dumps(result).encode("utf-8"))
        except (TypeError, ValueError):
            size = C.REPORT_MAX_BYTES + 1
        if size > C.REPORT_MAX_BYTES:
            result = {"ok": False, "error": TOO_LARGE}
        if action in _EPHEMERAL_ACTIONS:
            result = {**result, "expires_at": self._clock() + C.RESULT_TTL_S}
            self._ephemeral[cid] = about
        self.results.pop(cid, None)
        self.results[cid] = result
        while len(self.results) > C.MAILBOX_RESULTS_KEPT:
            self._ephemeral.pop(next(iter(self.results)), None)
            del self.results[next(iter(self.results))]
        self._save_mailbox()
        return result

    def _expire_results(self) -> None:
        now = self._clock()
        for cid in [c for c in self._ephemeral
                    if not now < self.results.get(c, {}).get("expires_at", now)]:
            self.results.pop(cid, None)
            self._ephemeral.pop(cid, None)

    def _purge_results(self, pubkey: Optional[str]) -> None:
        """forget: drop results about that repeater; forget_all: every report/history one."""
        for cid in list(self.results):
            if pubkey is None:
                drop = cid in self._ephemeral
            else:
                drop = (self._ephemeral.get(cid) == pubkey
                        or pubkey in json.dumps(self.results[cid]))
            if drop:
                self.results.pop(cid, None)
                self._ephemeral.pop(cid, None)
        self._save_mailbox()

    async def _finish(self, cid: str, action: str, coro, about: Optional[str] = None) -> None:
        try:
            result: dict[str, Any] = {"ok": True, "result": await coro}
        except Refused as exc:
            result = {"ok": False, "error": str(exc)}
        except asyncio.CancelledError:
            self._record(cid, {"ok": False, "error": "the service stopped"})
            raise
        except Exception:
            logger.exception("command %s failed", action)
            result = {"ok": False, "error": "internal error"}
        self._record(cid, result, action=action, about=about)
        self.write_runtime()

    def _run_action(self, cmd: dict[str, Any]) -> Any:
        """The strict schema: only id, action and args; only known actions and their exact
        args. Returns a result dict, or a coroutine whose value is the result."""
        extra = sorted(str(k)[:40] for k in set(cmd) - _CMD_KEYS)
        if extra:
            return {"ok": False, "error": "unknown keys: " + ", ".join(extra)}
        args = cmd.get("args", {})
        if not isinstance(args, dict):
            return {"ok": False, "error": "args must be an object"}
        action = cmd.get("action")
        allowed = _ACTION_ARGS.get(action) if isinstance(action, str) else None
        if allowed is None:
            return {"ok": False, "error": "unknown action"}
        unknown = sorted(str(k)[:40] for k in set(args) - allowed)
        if unknown:
            return {"ok": False, "error": "unknown args: " + ", ".join(unknown)}
        missing = sorted(allowed - set(args))
        if missing:
            return {"ok": False, "error": "missing args: " + ", ".join(missing)}
        try:
            out = getattr(self, "_act_" + action)(args)
        except Refused as exc:
            return {"ok": False, "error": str(exc)}
        return out if inspect.iscoroutine(out) else {"ok": True, "result": out}

    def _load_mailbox(self) -> tuple[list[str], dict[str, Any]]:
        """mailbox.json survives restarts, so a command is not run again after one."""
        try:
            data = json.loads((self.data_dir / "mailbox.json").read_text(encoding="utf-8"))
            processed, results = data["processed"], data["results"]
            if isinstance(processed, list) and isinstance(results, dict):
                # Review data never belongs here; an older version may have left some.
                results = {k: v for k, v in results.items()
                           if not (isinstance(v, dict) and isinstance(v.get("result"), dict)
                                   and {"report", "reviews"} & set(v["result"]))}
                return [str(i) for i in processed][-C.MAILBOX_PROCESSED_KEPT:], results
        except FileNotFoundError:
            pass
        except (OSError, ValueError, KeyError, TypeError):
            logger.warning("mailbox.json is unreadable; starting with an empty mailbox")
        return [], {}

    def _save_mailbox(self) -> None:
        self._write_json("mailbox.json", self._mailbox_payload(persist=True))

    def _mailbox_payload(self, *, persist: bool = False) -> dict[str, Any]:
        results = {k: v for k, v in self.results.items()
                   if not (persist and k in self._ephemeral)}
        return {"processed": self.processed, "results": results}

    # ---------------------------------------------------------------- actions

    def _act_ping(self, args: dict) -> dict[str, Any]:
        self.pings += 1
        return {"pong": True, "pings": self.pings}

    def _act_prepare(self, args: dict):
        pubkey = _pubkey_arg(args["pubkey"])
        name = args["name"]
        if not isinstance(name, str) or len(name) > NAME_MAX:
            raise Refused("name must be text of at most %d characters" % NAME_MAX)
        if not isinstance(args["admin"], bool):
            raise Refused("admin must be true or false")
        return self._prepare(pubkey, clean_text(name, NAME_MAX), args["admin"])

    def _act_review(self, args: dict):
        pubkey = _pubkey_arg(args["pubkey"])
        window_s, role, fw_level = args["window_s"], args["role"], args["fw_level"]
        if not _is_int(window_s) or window_s not in WINDOWS_S:
            raise Refused("window_s must be one of 60, 300, 1800")
        if role not in ROLES:
            raise Refused("role must be one of " + ", ".join(ROLES))
        if fw_level is not None and not (_is_int(fw_level) and 0 <= fw_level <= 9999):
            raise Refused("fw_level must be a whole number or null")
        return self._start_review(pubkey, window_s, role, fw_level)

    def _act_cancel(self, args: dict):
        return self._cancel_review()

    def _act_history(self, args: dict):
        return self._history(_pubkey_arg(args["pubkey"]))

    def _act_report(self, args: dict):
        rid = args["review_id"]
        if not isinstance(rid, str) or not REVIEW_ID_RE.fullmatch(rid):
            raise Refused("review_id must look like r-<13 digits>-<6 letters or digits>")
        return self._report(rid)

    def _act_forget(self, args: dict):
        return self._forget(_pubkey_arg(args["pubkey"]))

    def _act_forget_all(self, args: dict):
        return self._forget(None)

    def _act_revoke_retry(self, args: dict):
        return self._revoke_retry()

    def _act_ledger_dismiss(self, args: dict):
        return self._ledger_dismiss(_pubkey_arg(args["pubkey"]))

    async def _ledger_dismiss(self, pubkey: str) -> dict[str, Any]:
        """The operator confirms they removed Advisor's access by hand (setperm <key> 0).
        Local only. Not while the page may be logging in to it right now."""
        if pubkey == self._active_target():
            raise Refused("A review of this repeater is running. Wait for it to finish.")
        if pubkey in self._recently_prepared():
            raise Refused("Advisor was just made ready to review this repeater, so it may be"
                          " logging in now. Try again in 10 minutes.")
        if await self._ledger_call(self.ledger.clear, pubkey) is None:
            raise Refused("Advisor couldn't update its list (revoke.json).")
        return {"pending": await self._refresh_pending()}

    async def _prepare(self, pubkey: str, name: str, admin: bool) -> dict[str, Any]:
        host, port = self._companion_target()
        if self._review_active():
            raise Refused("A review is running. Wait for it to finish, or cancel it.")
        self._check_limits(pubkey)
        try:
            await asyncio.wait_for(self._companion_lock.acquire(), C.PREPARE_LOCK_WAIT_S)
        except asyncio.TimeoutError:
            raise Refused("Advisor is busy removing its access from another repeater."
                          " Try again in a minute.") from None
        try:
            if self._review_active():
                raise Refused("A review is running. Wait for it to finish, or cancel it.")
            comp = self._companion(host, port, 0)      # prepare sends nothing over the mesh
            try:
                await self._open(comp)
                await comp.ensure_contact(pubkey, name)
            except CompanionError as exc:
                raise Refused("Couldn't use Advisor's companion: "
                              + _companion_message(exc)) from None
            finally:
                await self._close(comp)
            key = comp.own_pubkey_hex
            assert key is not None              # open() succeeded, so SELF_INFO gave it
            # A2 (Revision 2): every login is tracked before the page may send it, whatever
            # the page says it will use: a "guest" password may be the admin one.
            try:
                await asyncio.to_thread(self.ledger.add, pubkey, name, key)
            except LedgerFull:
                raise Refused("Advisor is already tracking %d repeaters where it may still be"
                              " an admin. Resolve those first (see the banner)."
                              % C.LEDGER_MAX) from None
            except KeyConflict:
                raise Refused("An older Advisor key may still be an admin on this repeater."
                              " Remove it by hand first (see the banner).") from None
            except (LedgerError, OSError, ValueError) as exc:
                self._ledger_fault(exc)
                raise Refused("Advisor couldn't write its list of repeaters to remove its"
                              " access from (revoke.json), so logging in isn't safe.") from None
            self._faults.pop("ledger", None)
            self._prepared[pubkey] = (self._clock(), name)
            await self._refresh_pending()
        finally:
            self._companion_lock.release()
        return {"ready": True, "pubkey": pubkey, "name": name, "advisor_key": key}

    async def _start_review(self, pubkey: str, window_s: int, role: str,
                            fw_level: Optional[int]) -> dict[str, Any]:
        # No await until the review is recorded as running: the checks and the start are one
        # step, so two commands can't both pass them.
        now = self._clock()
        prepared = self._prepared.get(pubkey)
        if prepared is None or not 0 <= now - prepared[0] <= contracts.PREPARE_VALID_S:
            raise Refused("Advisor wasn't made ready for this repeater in the last 10 minutes."
                          " Start again.")
        if self._review_active():
            raise Refused("A review is running. Wait for it to finish, or cancel it.")
        if "ledger" in self._faults:
            raise Refused("Advisor's list of repeaters to remove its access from (revoke.json)"
                          " can't be used. Fix it first.")
        self._check_limits(pubkey)
        host, port = self._companion_target()
        del self._prepared[pubkey]
        name = prepared[1]
        rid = "r-%013d-%s" % (int(now * 1000),
                              "".join(secrets.choice(_ID_CHARS) for _ in range(6)))
        self._review_starts.append(now)
        self._last_start[pubkey] = now
        self._save_state()
        self._cancel = asyncio.Event()
        self.review = {**_idle_review(), "state": "preparing", "review_id": rid,
                       "pubkey": pubkey, "name": name, "step": "queued", "started_at": now,
                       "eta_s": self._eta("queued", 0.0, window_s)}
        self._review_task = self._spawn(self._review_run(
            rid, pubkey, name, window_s, role, fw_level, host, port, now))
        logger.info("review %s started (window %d s, role %s)", rid, window_s, role)
        self.write_runtime()
        return {"started": True, "review_id": rid}

    async def _cancel_review(self) -> dict[str, Any]:
        if not self._review_active() or self._cancel.is_set():
            return {"cancelled": False}
        self._cancel.set()
        logger.info("review %s: cancel requested", self.review.get("review_id"))
        return {"cancelled": True}

    async def _history(self, pubkey: str) -> dict[str, Any]:
        store = self._need_store()
        rows = await asyncio.to_thread(store.history, pubkey)
        return {"reviews": rows[:C.HISTORY_MAX]}

    async def _report(self, rid: str) -> dict[str, Any]:
        store = self._need_store()
        report = await asyncio.to_thread(store.report, rid)
        if report is None:
            raise Refused("No saved report with that id.")
        if len(json.dumps(report).encode("utf-8")) > C.REPORT_MAX_BYTES:
            raise Refused("That report is too large to show.")
        return {"report": report}

    async def _forget(self, pubkey: Optional[str]) -> dict[str, Any]:
        store = self._need_store()
        if self._review_active() and (pubkey is None or self.review["pubkey"] == pubkey):
            raise Refused("A review of this repeater is running. Wait for it to finish,"
                          " or cancel it.")
        if pubkey is None:
            n = await asyncio.to_thread(store.forget_all)
        else:
            n = await asyncio.to_thread(store.forget, pubkey)
        if not self._review_active() and (pubkey is None or self.review["pubkey"] == pubkey):
            self.review = _idle_review()       # A14: runtime.json holds only the current one
        self._purge_results(pubkey)
        await self._refresh_pins()
        return {"forgotten": n}

    async def _revoke_retry(self) -> dict[str, Any]:
        pending = await self._refresh_pending()
        now = self._clock()
        idle = self._retry_task is None or self._retry_task.done()
        if idle and (self._last_retry_at is None
                     or not 0 <= now - self._last_retry_at < C.REVOKE_RETRY_MIN_S):
            self._last_retry_at = now
            self._retry_task = self._spawn(self.retry_ledger(set(), force=True))
        return {"pending": pending}

    def _need_store(self) -> Store:
        if self.store is None:
            raise Refused("Review history is unavailable.")
        return self.store

    # ---------------------------------------------------------------- limits (A12)

    def _prune_limits(self, now: float) -> None:
        hour = 3600.0
        self._review_starts = [t for t in self._review_starts if -hour < now - t < hour]
        gap = contracts.MIN_SECONDS_BETWEEN_SAME_TARGET
        self._last_start = {pk: t for pk, t in self._last_start.items() if -gap < now - t < gap}

    def _check_limits(self, pubkey: str) -> None:
        now = self._clock()
        self._prune_limits(now)
        if len(self._review_starts) >= contracts.MAX_REVIEWS_PER_HOUR:
            raise Refused("Advisor has run %d reviews in the last hour, its limit, to keep the"
                          " mesh quiet. Try again later." % contracts.MAX_REVIEWS_PER_HOUR)
        if pubkey in self._last_start:
            wait = contracts.MIN_SECONDS_BETWEEN_SAME_TARGET - (now - self._last_start[pubkey])
            raise Refused("This repeater was reviewed less than 10 minutes ago. To keep the"
                          " mesh quiet, try again in %d min." % max(1, round(wait / 60)))

    def limits_payload(self) -> dict[str, Any]:
        now = self._clock()
        self._prune_limits(now)
        gap = contracts.MIN_SECONDS_BETWEEN_SAME_TARGET
        return {"reviews_last_hour": len(self._review_starts),
                "max_per_hour": contracts.MAX_REVIEWS_PER_HOUR,
                "next_allowed": {pk: t + gap for pk, t in self._last_start.items()}}

    # ---------------------------------------------------------------- the review

    def _review_active(self) -> bool:
        return self.review["state"] in _ACTIVE

    def _active_target(self) -> Optional[str]:
        return self.review["pubkey"] if self._review_active() else None

    def _recently_prepared(self) -> set[str]:
        now = self._clock()
        return {pk for pk, (t, _) in self._prepared.items()
                if 0 <= now - t <= contracts.PREPARE_VALID_S}

    @staticmethod
    def _eta(step: str, fraction: float, window_s: int) -> float:
        if step == "samples":
            return max(0.0, window_s * (1.0 - fraction) / 0.5) + 5.0
        return float(window_s) + 30.0

    def _on_progress(self, step: str, fraction: float) -> None:
        if step == "connect":
            self._comp_state, self._comp_error = "connecting", None
        elif step == "contact":
            self._comp_state = "connected"
        changed = step != self.review.get("step")
        self.review.update(step=step, progress=round(min(1.0, max(0.0, fraction)), 3),
                           eta_s=round(self._eta(step, fraction, self._window_s), 1))
        now = time.monotonic()
        if changed or now - self._last_progress_write >= 1.0:
            self._last_progress_write = now
            self.write_runtime()

    async def _review_run(self, rid: str, pubkey: str, name: str, window_s: int, role: str,
                          fw_level: Optional[int], host: str, port: int,
                          started_at: float) -> None:
        cancel = self._cancel
        self._window_s = window_s
        snapshot: Optional[dict] = None
        facts: Optional[dict] = None
        error: Optional[str] = None
        outcome = "done"
        try:
            # prepare put it on the ledger; this only re-adds it if it went missing since.
            entry = await self._ensure_tracked(pubkey, name, self.advisor_key)
            start_since = entry["since"] if entry else None
            # Other repeaters still waiting for their revocation go first (A2), bounded. Its
            # own try: nothing it raises may skip this review's revoke below.
            try:
                if any(e["pubkey"] != pubkey for e in self._pending):
                    self._on_progress("revoke", 0.0)
                await asyncio.wait_for(self.retry_ledger({pubkey}, cancel=cancel),
                                       C.PRE_REVIEW_RETRY_MAX_S)
            except asyncio.TimeoutError:
                logger.info("review %s: ledger retry took too long; reviewing anyway", rid)
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("review %s: ledger retry failed; reviewing anyway", rid)
            async with self._companion_lock:
                comp: Optional[AdvisorCompanion] = None
                try:
                    if cancel.is_set():
                        outcome = "cancelled"
                    else:
                        comp = self._companion(host, port, contracts.MAX_MESH_REQUESTS_PER_REVIEW
                                               - C.REVOKE_RESERVE)
                        session = comp
                        # The start login is the session's first request: its "not admin" is
                        # trustworthy if nothing to this repeater went unanswered before it.
                        quiet = self._quiet_at(None, pubkey) <= time.monotonic()

                        async def on_admin() -> None:
                            await self._ensure_tracked(pubkey, name, session.own_pubkey_hex)

                        async def on_not_admin() -> None:
                            if (role != "admin" and quiet and start_since is not None
                                    and pubkey not in session.unanswered_at
                                    and session.own_pubkey_hex == entry["advisor_key"]):
                                await self._record_check(pubkey, "not_admin", entry)

                        self.review["state"] = "running"
                        snapshot, facts = await collect(
                            comp, pubkey=pubkey, name=name, window_s=window_s, page_role=role,
                            progress=self._on_progress, cancel=cancel,
                            on_admin=on_admin, on_not_admin=on_not_admin)
                except Hijacked:
                    outcome, error = "failed", HIJACKED
                except CompanionError as exc:
                    outcome, error = "failed", _companion_message(exc)
                    if self._comp_state == "connecting":
                        self._comp_state, self._comp_error = "error", error
                except asyncio.CancelledError:
                    outcome, error = "failed", "the service stopped"
                    raise
                except Exception:
                    logger.exception("review %s failed", rid)
                    outcome, error = "failed", "unexpected error"
                finally:
                    # A1: on every path, the last thing on the mesh is the self-revoke.
                    try:
                        setperm_first = await self._end_action(pubkey, role, facts)
                        if setperm_first is not None:
                            self._on_progress("setperm", 0.98)
                            await self._revoke_target(comp, pubkey, name, host, port,
                                                      setperm_first=setperm_first)
                    finally:
                        if comp is not None:
                            if comp.own_pubkey_hex:
                                self._set_advisor_key(comp.own_pubkey_hex)
                            await self._close(comp)
            if facts is not None and facts.get("stopped") == "cancelled":
                outcome = "cancelled"
            elif facts is not None and facts.get("stopped") == "hijacked":
                outcome, error = "failed", HIJACKED
            report = None
            if snapshot is not None:
                if snapshot["firmware"].get("level") is None:
                    snapshot["firmware"]["level"] = fw_level
                try:
                    report = await self._analyse(rid, pubkey, name, snapshot, started_at,
                                                 window_s)
                except Exception:
                    logger.exception("review %s: analysis failed", rid)
                    if outcome == "done":
                        outcome, error = "failed", "could not work out the findings"
            self.review.update(state=outcome, error=error, report=report, step=None,
                               eta_s=None, progress=1.0 if outcome == "done" else
                               self.review.get("progress", 0.0))
            logger.info("review %s %s", rid, outcome)
        except asyncio.CancelledError:
            self.review.update(state="failed", error="the service stopped", eta_s=None)
            raise
        except Exception:
            logger.exception("review %s failed", rid)
            self.review.update(state="failed", error="unexpected error", eta_s=None)
        finally:
            self.write_runtime()

    async def _analyse(self, rid: str, pubkey: str, name: str, snapshot: dict,
                       started_at: float, window_s: int) -> dict[str, Any]:
        self._on_progress("analyse", 0.99)
        findings = run_rules(snapshot)  # type: ignore[arg-type]
        finished = self._clock()
        report: dict[str, Any] = {
            "review_id": rid, "pubkey": pubkey, "name": name, "finished_at": finished,
            "findings": findings, "start_here": start_here(findings),
            "summary": summary(snapshot),  # type: ignore[arg-type]
            "previous": None,
        }
        if self.store is not None:
            prev = await asyncio.to_thread(self.store.previous_report, pubkey, finished)
            if isinstance(prev, dict) and prev.get("review_id"):
                report["previous"] = {"review_id": prev["review_id"],
                                      "finished_at": prev.get("finished_at"),
                                      "counts": _counts(prev)}
            await asyncio.to_thread(self.store.save_review, report, snapshot,
                                    started_at=started_at, window_s=window_s,
                                    role=snapshot["role"])
            await self._refresh_pins()
        return report

    # ---------------------------------------------------------------- revocation (A1, A2)
    #
    # Revision 2. An entry leaves the ledger only through _record_check(..., "not_admin"),
    # i.e. a blank login from the entry's own Advisor key that came back "not admin" from
    # _check, which sends it only once no request to that repeater can still be answered
    # (CONFIRM_QUIET_S), and at least CONFIRM_DELAY_S after a setperm; or by the operator
    # (ledger_dismiss). Silence and LOGIN_FAIL never clear it.

    async def _ensure_tracked(self, pubkey: str, name: str,
                              key: Optional[str]) -> Optional[dict]:
        """The ledger entry for ``pubkey``, added for ``key`` if it is missing (an existing
        one is left as it is, not re-armed). None when the ledger can't be used."""
        pending = await self._ledger_call(self.ledger.pending)
        if pending is None:
            return None
        entry = _find(pending, pubkey)
        if entry is None and key:
            try:
                await asyncio.to_thread(self.ledger.add, pubkey, name, key)
            except (LedgerFull, KeyConflict) as exc:
                logger.warning("could not track a repeater (%s)", type(exc).__name__)
            except (LedgerError, OSError, ValueError) as exc:
                self._ledger_fault(exc)
                return None
            entry = _find(await self._refresh_pending(), pubkey)
        return entry

    async def _end_action(self, pubkey: str, role: str, facts: Optional[dict]) -> Optional[bool]:
        """How a review ends: True = setperm, then confirm; False = check first, setperm
        only if still admin; None = nothing to do (its entry was cleared at the start)."""
        if role == "admin" or (facts is not None and facts.get("admin")):
            return True
        pending = await self._ledger_call(self.ledger.pending)
        if pending is None:
            return True             # ledger unreadable: assume the worst
        return False if _find(pending, pubkey) is not None else None

    def _quiet_at(self, comp: Optional[AdvisorCompanion], pubkey: str) -> float:
        """Monotonic time from which a blank login to ``pubkey`` can be trusted: no request
        to it unanswered (in this session or an earlier one) for CONFIRM_QUIET_S before."""
        t = max(self._started_mono, self._unanswered.get(pubkey, 0.0))
        if comp is not None:
            t = max(t, comp.unanswered_at.get(pubkey, 0.0))
        return t + C.CONFIRM_QUIET_S

    async def _wait_until(self, when: float, cancel: Optional[asyncio.Event]) -> bool:
        """Sleep until monotonic ``when``. False (at once) on stop() or ``cancel``."""
        while True:
            if self._stop.is_set() or (cancel is not None and cancel.is_set()):
                return False
            remaining = when - time.monotonic()
            if remaining <= 0:
                return True
            await self._sleep(min(remaining, 0.25))

    async def _check(self, comp: AdvisorCompanion, pubkey: str,
                     cancel: Optional[asyncio.Event]) -> str:
        """A blank login whose answer can be trusted: "admin", "not_admin" or "no_reply";
        "deferred" (nothing sent) when the quiet wait was cut short by stop() or cancel."""
        if not await self._wait_until(self._quiet_at(comp, pubkey), cancel):
            return "deferred"
        return (await comp.login_blank(pubkey))["outcome"]

    async def _revoke_procedure(self, comp: AdvisorCompanion, pubkey: str, *,
                                setperm_first: bool,
                                cancel: Optional[asyncio.Event] = None) -> str:
        """[check; if admin:] setperm <own key> 0, wait CONFIRM_DELAY_S, check. Returns the
        last check's outcome ("deferred" if a wait was cut short)."""
        if not setperm_first:
            outcome = await self._check(comp, pubkey, cancel)
            if outcome != "admin":
                return outcome
        assert comp.own_pubkey_hex is not None
        await comp.cli(pubkey, contracts.revoke_command(comp.own_pubkey_hex))  # reply ignored
        if not await self._wait_until(time.monotonic() + C.CONFIRM_DELAY_S, cancel):
            return "deferred"
        return await self._check(comp, pubkey, cancel)

    async def _revoke_target(self, comp: Optional[AdvisorCompanion], pubkey: str, name: str,
                             host: str, port: int, *, setperm_first: bool) -> None:
        """The end of a review: on the review's own session if it is still usable (it kept
        REVOKE_RESERVE requests back), else on a fresh one."""
        key = (comp.own_pubkey_hex if comp is not None else None) or self.advisor_key
        entry = await self._ensure_tracked(pubkey, name, key)
        if comp is not None:
            self._absorb(comp)      # its unanswered requests count for a fresh session too
        outcome: Optional[str] = None
        sessions: list[Optional[AdvisorCompanion]] = []
        if comp is not None and comp.own_pubkey_hex:
            sessions.append(comp)
        sessions.append(None)
        for session in sessions:
            fresh = None
            try:
                if session is None:
                    fresh = session = self._companion(host, port, C.REVOKE_BUDGET)
                    await self._open(session)
                    await session.ensure_contact(pubkey, name)
                else:
                    session.request_budget = contracts.MAX_MESH_REQUESTS_PER_REVIEW
                if entry is not None and session.own_pubkey_hex != entry["advisor_key"]:
                    outcome = "key_changed"     # the check would say nothing about that key
                else:
                    outcome = await self._revoke_procedure(session, pubkey,
                                                           setperm_first=setperm_first)
                break
            except CompanionError as exc:
                logger.info("self-revoke attempt failed (%s)", type(exc).__name__)
            finally:
                if fresh is not None:
                    await self._close(fresh)
        if entry is not None:
            await self._record_check(pubkey, outcome, entry)
        else:
            logger.warning("self-revoke not recorded: the ledger can't be used")

    async def _record_check(self, pubkey: str, outcome: Optional[str], entry: dict) -> None:
        """Write a check's outcome. Only "not_admin" clears, and only if the entry wasn't
        re-armed (a newer ``since``) after ``entry`` was read. Anything else keeps it, with
        a status, an error and the next retry time (backoff)."""
        if outcome == "not_admin":
            cleared = await self._ledger_call(
                functools.partial(self.ledger.clear, pubkey, if_since_le=entry["since"]))
            if cleared:
                logger.info("admin access removed and confirmed")
            else:
                logger.info("access check passed but the entry changed meanwhile; kept")
            await self._refresh_pending()
            return
        now = self._clock()
        status, error = {
            "admin": ("still_admin", STILL_ADMIN_ERROR),
            "no_reply": ("unconfirmed", NO_REPLY_ERROR),
            "key_changed": ("key_changed", KEY_CHANGED_ERROR),
            "deferred": (entry["status"], DEFERRED_ERROR),
        }.get(outcome or "", (entry["status"], UNREACHABLE_ERROR))
        fields: dict[str, Any] = {"status": status, "last_error": error, "last_try": now}
        if outcome == "key_changed":
            fields["next_try"] = None           # nothing to retry with this key
        else:
            tries = int(entry.get("tries") or 0) + 1
            delay = C.RETRY_BACKOFF_FIRST_S * C.RETRY_BACKOFF_FACTOR ** min(tries - 1, 32)
            fields.update(tries=tries, next_try=now + min(delay, C.RETRY_BACKOFF_MAX_S))
        await self._ledger_call(functools.partial(self.ledger.update, pubkey, **fields))
        logger.warning("admin access not confirmed removed (%s)", outcome or "unreachable")
        await self._refresh_pending()

    @staticmethod
    def _due(entry: dict, now: float) -> bool:
        return entry["status"] != "key_changed" and (entry["next_try"] is None
                                                     or entry["next_try"] <= now)

    def _skip(self, pubkey: str, exclude: set[str]) -> bool:
        """Never check a repeater whose owner may be logging in right now (prepared in the
        last 10 minutes, or under review): clearing it then would lose track."""
        return (pubkey in exclude or pubkey == self._active_target()
                or pubkey in self._recently_prepared())

    def _retry_budget_left(self) -> int:
        now = self._clock()
        self._retry_mesh = [t for t in self._retry_mesh if -3600.0 < now - t < 3600.0]
        return C.RETRY_MESH_PER_HOUR - len(self._retry_mesh)

    async def retry_ledger(self, exclude: set[str], *,
                           cancel: Optional[asyncio.Event] = None, force: bool = False) -> None:
        """Try to remove Advisor's access from every pending repeater that is due (all of
        them with ``force``), one companion session each: check; if admin, setperm and
        check again. Skips ``exclude`` and _skip(); stops when the hourly retry budget
        (RETRY_MESH_PER_HOUR mesh requests) can't cover one more entry."""
        try:
            host, port = self._companion_target()
        except Refused:
            return
        pending = await self._ledger_call(self.ledger.pending)
        if pending is None:
            return
        if self._retry_budget_left() >= C.REVOKE_BUDGET:
            self._faults.pop("retry_budget", None)
        for first in pending:
            pubkey = first["pubkey"]
            if self._skip(pubkey, exclude) or not (force or self._due(first, self._clock())):
                continue
            if self._stop.is_set() or (cancel is not None and cancel.is_set()):
                break
            async with self._companion_lock:
                # Again, now that nothing else can use the companion: a prepare may have run
                # while this waited for the lock (#4).
                if self._skip(pubkey, exclude):
                    continue
                current = _find(await self._ledger_call(self.ledger.pending) or [], pubkey)
                if current is None or current["since"] != first["since"]:
                    continue                    # cleared, or re-armed by a newer login
                if self._stop.is_set() or (cancel is not None and cancel.is_set()):
                    break
                if self._retry_budget_left() < C.REVOKE_BUDGET:
                    self._faults["retry_budget"] = (
                        "Advisor paused its access checks: it used its %d mesh requests for"
                        " them this hour. They resume later." % C.RETRY_MESH_PER_HOUR)
                    logger.warning("ledger retry stopped: hourly mesh budget used")
                    break
                await self._retry_one(host, port, first, cancel)
        await self._refresh_pending()

    async def _retry_one(self, host: str, port: int, entry: dict,
                         cancel: Optional[asyncio.Event]) -> None:
        """One entry, under the companion lock. A different Advisor key: no login at all."""
        pubkey = entry["pubkey"]
        if entry["advisor_key"] is None or (self.advisor_key is not None
                                            and entry["advisor_key"] != self.advisor_key):
            await self._record_check(pubkey, "key_changed", entry)
            return
        outcome: Optional[str] = None
        comp = self._companion(host, port, C.REVOKE_BUDGET)
        try:
            await self._open(comp)
            if comp.own_pubkey_hex != entry["advisor_key"]:
                outcome = "key_changed"
            else:
                await comp.ensure_contact(pubkey, entry["name"])
                outcome = await self._revoke_procedure(comp, pubkey, setperm_first=False,
                                                       cancel=cancel)
        except CompanionError as exc:
            logger.info("ledger retry attempt failed (%s)", type(exc).__name__)
        finally:
            await self._close(comp)
            if comp.mesh_requests:
                self._retry_mesh.extend([self._clock()] * comp.mesh_requests)
                self._save_state()
        await self._record_check(pubkey, outcome, entry)

    async def _ledger_loop(self) -> None:
        """Retry due entries LEDGER_START_DELAY_S after start, then every LEDGER_TICK_S
        while nothing else uses the companion. Backoff and the hourly budget bound it."""
        await self._sleep(C.LEDGER_START_DELAY_S)
        while not self._stop.is_set():
            idle = ((self._retry_task is None or self._retry_task.done())
                    and not self._review_active() and not self._companion_lock.locked())
            now = self._clock()
            if idle and any(self._due(e, now) and not self._skip(e["pubkey"], set())
                            for e in self._pending):
                self._retry_task = self._spawn(self.retry_ledger(set()))
            await self._sleep(C.LEDGER_TICK_S)

    # ---------------------------------------------------------------- companion state

    async def _open(self, comp: AdvisorCompanion) -> dict:
        self._comp_state, self._comp_error = "connecting", None
        self.write_runtime()
        try:
            info = await comp.open()
        except CompanionError as exc:
            self._comp_state, self._comp_error = "error", _companion_message(exc)
            raise
        self._comp_state = "connected"
        self._set_advisor_key(info["pubkey"])
        return info

    async def _close(self, comp: AdvisorCompanion) -> None:
        await comp.close()
        self._absorb(comp)
        if self._comp_state != "error":
            self._comp_state = "idle"

    def _absorb(self, comp: AdvisorCompanion) -> None:
        """Keep a session's unanswered requests: their replies may still come in a later
        session (openHop delivers them to whoever is connected)."""
        for pk, t in comp.unanswered_at.items():
            if t > self._unanswered.get(pk, 0.0):
                self._unanswered[pk] = t
        horizon = time.monotonic() - max(C.CONFIRM_QUIET_S, 3600.0)
        self._unanswered = {k: v for k, v in self._unanswered.items() if v > horizon}

    def _set_advisor_key(self, key: Optional[str]) -> None:
        if key and PUBKEY_RE.fullmatch(key) and key != self.advisor_key:
            self.advisor_key = key
            self._save_state()

    # ---------------------------------------------------------------- ledger, pins, state

    def _ledger_fault(self, exc: BaseException) -> None:
        logger.warning("revocation ledger error (%s)", type(exc).__name__)
        self._faults["ledger"] = LEDGER_FAULT

    async def _ledger_call(self, fn, *args) -> Any:
        """A ledger operation in a thread. None on failure (reported as a problem)."""
        try:
            out = await asyncio.to_thread(fn, *args)
        except (LedgerError, OSError, ValueError) as exc:
            self._ledger_fault(exc)
            return None
        self._faults.pop("ledger", None)
        return out

    async def _refresh_pending(self) -> list[dict]:
        pending = await self._ledger_call(self.ledger.pending)
        if pending is not None:
            self._pending = pending
        self.write_runtime()
        return list(self._pending)

    async def _refresh_pins(self) -> None:
        if self.store is not None:
            try:
                self._pins = await asyncio.to_thread(self.store.pins)
            except Exception as exc:
                logger.warning("could not read pins (%s)", type(exc).__name__)

    def _load_state(self) -> dict[str, Any]:
        state: dict[str, Any] = {"advisor_key": None, "review_starts": [], "last_start": {},
                                 "retry_mesh": []}
        try:
            data = json.loads((self.data_dir / C.STATE_FILE).read_text(encoding="utf-8"))
        except FileNotFoundError:
            return state
        except (OSError, ValueError):
            logger.warning("state.json is unreadable; starting fresh")
            return state
        if not isinstance(data, dict):
            return state
        key = data.get("advisor_key")
        if isinstance(key, str) and PUBKEY_RE.fullmatch(key):
            state["advisor_key"] = key
        starts = data.get("review_starts")
        if isinstance(starts, list):
            state["review_starts"] = [float(t) for t in starts
                                      if isinstance(t, (int, float))][-100:]
        spent = data.get("retry_mesh")
        if isinstance(spent, list):
            state["retry_mesh"] = [float(t) for t in spent
                                   if isinstance(t, (int, float))][-C.RETRY_MESH_PER_HOUR * 2:]
        last = data.get("last_start")
        if isinstance(last, dict):
            state["last_start"] = {k: float(v) for k, v in list(last.items())[:100]
                                   if isinstance(k, str) and PUBKEY_RE.fullmatch(k)
                                   and isinstance(v, (int, float))}
        return state

    def _save_state(self) -> None:
        self._prune_limits(self._clock())
        self._retry_budget_left()               # prunes _retry_mesh to the last hour
        self._write_json(C.STATE_FILE, {"schema": 1, "advisor_key": self.advisor_key,
                                        "review_starts": self._review_starts,
                                        "last_start": self._last_start,
                                        "retry_mesh": self._retry_mesh})

    # ---------------------------------------------------------------- runtime.json

    def companion_payload(self) -> dict[str, Any]:
        cfg = self.companion_cfg
        if not cfg["loopback"]:
            state, error = "error", "the companion host must be 127.0.0.1"
        elif not cfg["port"]:
            state, error = "unset", None
        else:
            state, error = self._comp_state, self._comp_error
        return {"state": state, "error": error, "name": cfg["name"], "port": cfg["port"]}

    def runtime_payload(self) -> dict[str, Any]:
        return {
            "version": __version__,
            "updated_at": self._clock(),
            "problems": list(self.problems) + list(self._faults.values()),
            "manager": dict(self.manager_info),
            "mailbox": self._mailbox_payload(),
            "advisor_key": self.advisor_key,
            "companion": self.companion_payload(),
            "ledger": {"pending": [dict(e) for e in self._pending]},
            "pins": dict(self._pins),
            "limits": self.limits_payload(),
            "review": dict(self.review),
        }

    def write_runtime(self) -> None:
        self._expire_results()
        self._write_json("runtime.json", self.runtime_payload())

    def _write_json(self, name: str, payload: dict[str, Any]) -> None:
        """Atomic: write a temp file (0600, from mkstemp) in the same directory, then rename it
        over the target, so a reader (the UI, a crash, a power cut) sees the old file or the
        new one, never half."""
        tmp = None
        try:
            fd, tmp = tempfile.mkstemp(prefix=f".{name}.", dir=self.data_dir)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(payload, fh)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self.data_dir / name)
        except OSError as exc:
            logger.error("could not write %s: %s", name, exc.strerror or type(exc).__name__)
            if tmp:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
