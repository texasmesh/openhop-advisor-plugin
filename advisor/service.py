"""The service: reads config.json, answers its `_cmd` mailbox, writes runtime.json.

Three loops share one asyncio event loop: the config poll, the heartbeat, and the plugin
manager check. The manager call blocks (a socket), so it runs in a thread and can never
delay the heartbeat. See docs/CONTRACT.md for every file shape.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import tempfile
import time
from pathlib import Path
from typing import Any, Callable

from . import __version__
from . import constants as C
from .manager import ManagerError, PluginManager, manager_socket

logger = logging.getLogger(__name__)

_CMD_KEYS = {"id", "action", "args"}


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
        self.greeting = C.DEFAULT_GREETING
        self.status_every_s = C.STATUS_EVERY_S_DEFAULT
        self.problems: list[str] = []
        self.pings = 0
        self.manager_info: dict[str, Any] = {
            "reachable": False, "error": None, "state": None, "checked_at": None}
        self.processed, self.results = self._load_mailbox()

    # ---------------------------------------------------------------- run / stop

    async def run(self) -> None:
        """Run until stop(). Writes runtime.json once more on the way out."""
        self.reload_config()
        loops = [asyncio.create_task(coro) for coro in
                 (self._config_loop(), self._heartbeat_loop(), self._manager_loop())]
        await self._stop.wait()
        for task in loops:
            task.cancel()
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
        """Ask openHop's plugin manager for our own status, every status_every_s."""
        while not self._stop.is_set():
            await self._check_manager()
            await self._sleep(self.status_every_s)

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
        self.greeting, self.status_every_s = config["greeting"], config["status_every_s"]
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
        """Validate, never raise: a bad value falls back to its default and is reported."""
        config: dict[str, Any] = {}
        problems: list[str] = []
        if raw.strip():
            try:
                loaded = json.loads(raw)
            except ValueError:
                loaded = None
                problems.append("config.json is not valid JSON; using the defaults")
            if isinstance(loaded, dict):
                config = loaded  # unknown keys are kept and ignored
            elif loaded is not None:
                problems.append("config.json must be a JSON object; using the defaults")
        greeting = config.get("greeting", C.DEFAULT_GREETING)
        if not (isinstance(greeting, str) and 1 <= len(greeting.strip()) <= C.GREETING_MAX):
            problems.append("greeting must be text of 1-%d characters" % C.GREETING_MAX)
            greeting = C.DEFAULT_GREETING
        every = config.get("status_every_s", C.STATUS_EVERY_S_DEFAULT)
        low, high = C.STATUS_EVERY_S_RANGE
        # bool is an int in Python; True must not pass as 1.
        if not (isinstance(every, int) and not isinstance(every, bool) and low <= every <= high):
            problems.append("status_every_s must be a whole number from %d to %d" % (low, high))
            every = C.STATUS_EVERY_S_DEFAULT
        return {**config, "greeting": greeting.strip(), "status_every_s": every}, problems

    # ---------------------------------------------------------------- mailbox

    @staticmethod
    def _cmd_id(cmd: Any) -> re.Match[str] | None:
        cid = cmd.get("id") if isinstance(cmd, dict) else None
        return C.CMD_ID_RE.match(cid) if isinstance(cid, str) else None

    def handle_command(self, cmd: Any) -> dict[str, Any] | None:
        """Run one `_cmd` once. Returns its recorded result, or None when the id is unusable
        or was already processed (the config file keeps its `_cmd` until someone replaces it,
        so every poll and every restart sees the same one again)."""
        match = self._cmd_id(cmd)
        if match is None or cmd["id"] in self.processed:
            return None
        sent_at = int(match.group(1)) / 1000
        now = self._clock()
        if now - sent_at > C.CMD_MAX_AGE_S or sent_at - now > C.CMD_MAX_FUTURE_S:
            result: dict[str, Any] = {"ok": False, "error": "expired"}
        else:
            result = self._run_action(cmd)
        # Remember the id before anything else can go wrong: at most once, never twice.
        self.processed = (self.processed + [cmd["id"]])[-C.MAILBOX_PROCESSED_KEPT:]
        self.results[cmd["id"]] = result
        while len(self.results) > C.MAILBOX_RESULTS_KEPT:
            del self.results[next(iter(self.results))]
        self._save_mailbox()
        return result

    def _run_action(self, cmd: dict[str, Any]) -> dict[str, Any]:
        """The strict schema: only id, action and args; only known actions and args."""
        extra = sorted(str(k)[:40] for k in set(cmd) - _CMD_KEYS)
        if extra:
            return {"ok": False, "error": "unknown keys: " + ", ".join(extra)}
        args = cmd.get("args", {})
        if not isinstance(args, dict):
            return {"ok": False, "error": "args must be an object"}
        if cmd.get("action") == "ping":
            if args:  # ping takes none
                return {"ok": False, "error": "unknown args: "
                        + ", ".join(sorted(str(k)[:40] for k in args))}
            self.pings += 1
            return {"ok": True, "result": {"pong": True, "greeting": self.greeting,
                                           "pings": self.pings}}
        return {"ok": False, "error": "unknown action"}

    def _load_mailbox(self) -> tuple[list[str], dict[str, Any]]:
        """mailbox.json survives restarts, so a command is not run again after one."""
        try:
            data = json.loads((self.data_dir / "mailbox.json").read_text(encoding="utf-8"))
            processed, results = data["processed"], data["results"]
            if isinstance(processed, list) and isinstance(results, dict):
                return [str(i) for i in processed][-C.MAILBOX_PROCESSED_KEPT:], results
        except FileNotFoundError:
            pass
        except (OSError, ValueError, KeyError, TypeError):
            logger.warning("mailbox.json is unreadable; starting with an empty mailbox")
        return [], {}

    def _save_mailbox(self) -> None:
        self._write_json("mailbox.json", self._mailbox_payload())

    def _mailbox_payload(self) -> dict[str, Any]:
        return {"processed": self.processed, "results": self.results}

    # ---------------------------------------------------------------- runtime.json

    def runtime_payload(self) -> dict[str, Any]:
        return {
            "version": __version__,
            "updated_at": self._clock(),
            "greeting": self.greeting,
            "pings": self.pings,
            "problems": list(self.problems),
            "manager": dict(self.manager_info),
            "mailbox": self._mailbox_payload(),
        }

    def write_runtime(self) -> None:
        self._write_json("runtime.json", self.runtime_payload())

    def _write_json(self, name: str, payload: dict[str, Any]) -> None:
        """Atomic: write a temp file in the same directory, then rename it over the target, so
        a reader (the UI, a crash, a power cut) sees the old file or the new one, never half."""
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
