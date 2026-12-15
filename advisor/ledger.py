"""Revocation ledger: remote repeaters that may still list Advisor's key as admin.

``{"schema": 1, "pending": [{"pubkey", "name", "since", "last_error"}]}`` in a 0600 file,
written atomically (temp file + rename), never through a symlink (docs/DESIGN.md A2).
"""

from __future__ import annotations

import errno
import json
import logging
import os
import secrets
import stat
import threading
import time
from typing import Any

from .contracts import NAME_MAX, PUBKEY_RE

log = logging.getLogger(__name__)

ERROR_MAX = 120
_MAX_BYTES = 1_000_000
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_CLOEXEC = getattr(os, "O_CLOEXEC", 0)


class LedgerError(Exception):
    pass


class Ledger:
    def __init__(self, path: str):
        self.path = str(path)
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ public

    def add(self, pubkey: str, name: str) -> None:
        _check_pubkey(pubkey)
        with self._lock:
            pending = self._load()
            if any(e["pubkey"] == pubkey for e in pending):
                return
            pending.append({"pubkey": pubkey, "name": str(name or "")[:NAME_MAX],
                            "since": time.time(), "last_error": None})
            self._save(pending)

    def pending(self) -> list[dict]:
        with self._lock:
            return [dict(e) for e in self._load()]

    def set_error(self, pubkey: str, error: str) -> None:
        _check_pubkey(pubkey)
        with self._lock:
            pending = self._load()
            for e in pending:
                if e["pubkey"] == pubkey:
                    e["last_error"] = str(error)[:ERROR_MAX]
                    self._save(pending)
                    return

    def clear(self, pubkey: str) -> None:
        _check_pubkey(pubkey)
        with self._lock:
            pending = self._load()
            kept = [e for e in pending if e["pubkey"] != pubkey]
            if len(kept) != len(pending):
                self._save(kept)

    # ------------------------------------------------------------------ file

    def _refuse_symlink(self) -> None:
        if os.path.islink(self.path):
            raise LedgerError("ledger path is a symlink; refused")

    def _load(self) -> list[dict]:
        self._refuse_symlink()
        try:
            fd = os.open(self.path, os.O_RDONLY | _NOFOLLOW | _CLOEXEC)
        except FileNotFoundError:
            return []
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.EMLINK):
                raise LedgerError("ledger path is a symlink; refused") from exc
            raise
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise LedgerError("ledger is not a regular file; refused")
            with os.fdopen(fd, "rb") as f:
                fd = -1
                raw = f.read(_MAX_BYTES + 1)
        finally:
            if fd >= 0:
                os.close(fd)
        try:
            if len(raw) > _MAX_BYTES:
                raise ValueError("too large")
            return _validate(json.loads(raw.decode("utf-8")))
        except (ValueError, UnicodeDecodeError) as exc:
            dest = f"{self.path}.corrupt-{int(time.time())}"
            try:
                os.replace(self.path, dest)
            except OSError:
                pass
            log.warning("revocation ledger was unreadable (%s); moved aside, starting empty",
                        exc.__class__.__name__)
            return []

    def _save(self, pending: list[dict]) -> None:
        self._refuse_symlink()
        data = json.dumps({"schema": 1, "pending": pending},
                          separators=(",", ":")).encode("utf-8")
        parent = os.path.dirname(os.path.abspath(self.path))
        tmp = os.path.join(parent, f".ledger.{secrets.token_hex(8)}.tmp")
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW | _CLOEXEC
        fd = os.open(tmp, flags, 0o600)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise


def _check_pubkey(pubkey: Any) -> None:
    if type(pubkey) is not str or not PUBKEY_RE.fullmatch(pubkey):
        raise ValueError("invalid pubkey")


def _validate(doc: Any) -> list[dict]:
    if not isinstance(doc, dict) or doc.get("schema") != 1 \
            or not isinstance(doc.get("pending"), list):
        raise ValueError("bad shape")
    out = []
    for e in doc["pending"]:
        if not isinstance(e, dict):
            raise ValueError("bad entry")
        pk = e.get("pubkey")
        if type(pk) is not str or not PUBKEY_RE.fullmatch(pk):
            raise ValueError("bad pubkey")
        since = e.get("since")
        if type(since) not in (int, float):
            raise ValueError("bad since")
        err = e.get("last_error")
        out.append({"pubkey": pk, "name": str(e.get("name") or "")[:NAME_MAX],
                    "since": float(since),
                    "last_error": err[:ERROR_MAX] if isinstance(err, str) else None})
    return out
