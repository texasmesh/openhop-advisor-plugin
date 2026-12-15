"""Revocation ledger: remote repeaters that may still list one of Advisor's keys as admin.

``{"schema": 1, "pending": [entry, ...]}`` in a 0600 file, written atomically (temp file +
rename), never through a symlink (docs/DESIGN.md A2, Revision 2). An entry::

    {"pubkey", "name", "since", "advisor_key", "status", "last_error", "last_try",
     "next_try", "tries"}

``advisor_key`` is the companion key that may be admin there (None for entries written before
Revision 2); ``since`` the time of the latest login that could have made it admin, so a check
that started before a newer one can't clear it (``clear(if_since_le=...)``).

Fail closed: a file that can't be read or doesn't validate raises ``LedgerError`` and is left
exactly as it is; nothing is ever dropped to "recover". At most ``LEDGER_MAX`` entries: a new
one beyond that raises ``LedgerFull``; old entries are never evicted.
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
from typing import Any, Optional

from .constants import LEDGER_MAX
from .contracts import NAME_MAX, PUBKEY_RE

log = logging.getLogger(__name__)

ERROR_MAX = 120
_MAX_BYTES = 1_000_000
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_CLOEXEC = getattr(os, "O_CLOEXEC", 0)

STATUSES = ("pending", "still_admin", "unconfirmed", "key_changed")
_UPDATABLE = frozenset({"status", "last_error", "last_try", "next_try", "tries"})


class LedgerError(Exception):
    """The ledger file can't be used (unreadable, invalid, a symlink). Nothing was changed."""


class LedgerFull(Exception):
    """``add`` refused: the ledger already holds LEDGER_MAX entries."""


class KeyConflict(Exception):
    """``add`` refused: the repeater is already tracked for a different (or unknown) Advisor
    key. Re-keying the entry would lose track of the old key, which may still be admin."""


class Ledger:
    def __init__(self, path: str):
        self.path = str(path)
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ public

    def add(self, pubkey: str, name: str, advisor_key: str) -> None:
        """Track ``pubkey`` before a login that may make ``advisor_key`` admin there.

        Already tracked for the same key: re-armed (``since`` moves forward, status back to
        pending, retries start over). Tracked for another key: ``KeyConflict``."""
        _check_pubkey(pubkey)
        _check_pubkey(advisor_key)
        with self._lock:
            pending = self._load()
            now = time.time()
            for e in pending:
                if e["pubkey"] != pubkey:
                    continue
                if e["advisor_key"] != advisor_key:
                    raise KeyConflict("tracked for another key")
                # strictly later, so a compare-and-clear that read the old value fails
                e.update(since=max(now, e["since"] + 1e-6), status="pending",
                         last_error=None, next_try=None, tries=0)
                self._save(pending)
                return
            if len(pending) >= LEDGER_MAX:
                raise LedgerFull("ledger full")
            pending.append({"pubkey": pubkey, "name": str(name or "")[:NAME_MAX],
                            "since": now, "advisor_key": advisor_key, "status": "pending",
                            "last_error": None, "last_try": None, "next_try": None,
                            "tries": 0})
            self._save(pending)

    def pending(self) -> list[dict]:
        with self._lock:
            return [dict(e) for e in self._load()]

    def update(self, pubkey: str, **fields: Any) -> bool:
        """Change status / last_error / last_try / next_try / tries. False when not tracked."""
        _check_pubkey(pubkey)
        unknown = set(fields) - _UPDATABLE
        if unknown:
            raise ValueError("not updatable: " + ", ".join(sorted(unknown)))
        clean = _clean_fields(fields)
        with self._lock:
            pending = self._load()
            for e in pending:
                if e["pubkey"] == pubkey:
                    e.update(clean)
                    self._save(pending)
                    return True
            return False

    def clear(self, pubkey: str, *, if_since_le: Optional[float] = None) -> bool:
        """Stop tracking ``pubkey``. With ``if_since_le``, only if its ``since`` is not later
        than that (compare-and-clear: a login tracked after the check began keeps it).
        True when an entry was removed."""
        _check_pubkey(pubkey)
        with self._lock:
            pending = self._load()
            kept = [e for e in pending if e["pubkey"] != pubkey
                    or (if_since_le is not None and e["since"] > if_since_le)]
            if len(kept) == len(pending):
                return False
            self._save(kept)
            return True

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
            # Fail closed: the file may be the only record of where Advisor is still admin.
            log.warning("revocation ledger is unreadable (%s); left untouched",
                        exc.__class__.__name__)
            raise LedgerError("ledger is unreadable") from None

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


def _number(v: Any) -> bool:
    return type(v) in (int, float)


def _clean_fields(fields: dict) -> dict:
    """Validate updatable fields (raises ValueError) and normalise them."""
    out: dict[str, Any] = {}
    if "status" in fields:
        if fields["status"] not in STATUSES:
            raise ValueError("bad status")
        out["status"] = fields["status"]
    if "last_error" in fields:
        err = fields["last_error"]
        if err is not None and not isinstance(err, str):
            raise ValueError("bad last_error")
        out["last_error"] = err[:ERROR_MAX] if err is not None else None
    for k in ("last_try", "next_try"):
        if k in fields:
            if fields[k] is not None and not _number(fields[k]):
                raise ValueError("bad " + k)
            out[k] = float(fields[k]) if fields[k] is not None else None
    if "tries" in fields:
        if type(fields["tries"]) is not int or fields["tries"] < 0:
            raise ValueError("bad tries")
        out["tries"] = fields["tries"]
    return out


def _validate(doc: Any) -> list[dict]:
    """Strict: anything off raises ValueError (the caller fails closed). Fields missing from
    entries written before Revision 2 get their defaults: advisor_key None, status pending."""
    if not isinstance(doc, dict) or doc.get("schema") != 1 \
            or not isinstance(doc.get("pending"), list):
        raise ValueError("bad shape")
    out = []
    seen = set()
    for e in doc["pending"]:
        if not isinstance(e, dict):
            raise ValueError("bad entry")
        pk = e.get("pubkey")
        if type(pk) is not str or not PUBKEY_RE.fullmatch(pk) or pk in seen:
            raise ValueError("bad pubkey")
        seen.add(pk)
        since = e.get("since")
        if not _number(since):
            raise ValueError("bad since")
        ak = e.get("advisor_key")
        if ak is not None and (type(ak) is not str or not PUBKEY_RE.fullmatch(ak)):
            raise ValueError("bad advisor_key")
        entry = {"pubkey": pk, "name": str(e.get("name") or "")[:NAME_MAX],
                 "since": float(since), "advisor_key": ak, "status": "pending",
                 "last_error": None, "last_try": None, "next_try": None, "tries": 0}
        entry.update(_clean_fields({k: e[k] for k in _UPDATABLE if k in e}))
        out.append(entry)
    return out
