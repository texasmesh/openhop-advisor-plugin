"""SQLite history of repeater reviews (docs/DESIGN.md "Store", Revision 1 A14).

WAL, ``secure_delete`` on, parameterised SQL only, directory 0700, db 0600. There is no
password anywhere in here and no API that accepts one (S1). One connection shared across
threads, every operation under one lock.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from typing import Any, Optional

from .contracts import NAME_MAX, PUBKEY_RE, REVIEW_ID_RE

SCHEMA_VERSION = 2
MAX_PER_PUBKEY = 20
MAX_TOTAL = 500
MAX_PINS = 500

_SCHEMA = """
CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS reviews (
  review_id TEXT PRIMARY KEY, pubkey TEXT NOT NULL, name TEXT NOT NULL,
  started_at REAL NOT NULL, finished_at REAL NOT NULL, window_s INTEGER NOT NULL,
  role TEXT NOT NULL, fw TEXT, snapshot_json TEXT NOT NULL, report_json TEXT NOT NULL,
  events_json TEXT);
CREATE INDEX IF NOT EXISTS reviews_pubkey_finished ON reviews(pubkey, finished_at);
CREATE TABLE IF NOT EXISTS pins (
  name TEXT PRIMARY KEY, pubkey TEXT NOT NULL, pinned_at REAL NOT NULL);
"""


def _dumps(obj: Any) -> str:
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False)


def _check_pubkey(pubkey: Any) -> str:
    if type(pubkey) is not str or not PUBKEY_RE.fullmatch(pubkey):
        raise ValueError("invalid pubkey")
    return pubkey


def _counts(report: dict) -> dict:
    counts = {"problem": 0, "check": 0, "unknown": 0, "fine": 0}
    for f in report.get("findings") or []:
        sev = f.get("severity") if isinstance(f, dict) else None
        if sev in counts:
            counts[sev] += 1
    return counts


class Store:
    def __init__(self, path: str):
        self._lock = threading.Lock()
        parent = os.path.dirname(os.path.abspath(path))
        os.makedirs(parent, mode=0o700, exist_ok=True)
        os.chmod(parent, 0o700)
        # Create the file 0600 before sqlite touches it (no window at a wider mode).
        fd = os.open(path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
        os.close(fd)
        os.chmod(path, 0o600)
        self._db = sqlite3.connect(path, check_same_thread=False)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA secure_delete=ON")
        self._db.executescript(_SCHEMA)
        if self._db.execute("SELECT COUNT(*) FROM schema_version").fetchone()[0] == 0:
            self._db.execute("INSERT INTO schema_version(version) VALUES (?)",
                             (SCHEMA_VERSION,))
        # v1 -> v2: reviews.events_json (a table made by v1 lacks it).
        cols = [r[1] for r in self._db.execute("PRAGMA table_info(reviews)")]
        if "events_json" not in cols:
            self._db.execute("ALTER TABLE reviews ADD COLUMN events_json TEXT")
        self._db.execute("UPDATE schema_version SET version = ? WHERE version < ?",
                         (SCHEMA_VERSION, SCHEMA_VERSION))
        self._db.commit()
        for suffix in ("-wal", "-shm"):
            try:
                os.chmod(path + suffix, 0o600)
            except OSError:
                pass

    # ------------------------------------------------------------------ reviews

    def save_review(self, report: dict, snapshot: dict, *, started_at: float,
                    window_s: int, role: str,
                    events: Optional[dict] = None) -> None:
        review_id = report.get("review_id")
        if type(review_id) is not str or not REVIEW_ID_RE.fullmatch(review_id):
            raise ValueError("invalid review_id")
        pubkey = _check_pubkey(report.get("pubkey"))
        name = str(report.get("name") or "")[:NAME_MAX]
        finished_at = float(report["finished_at"])
        fw = ((snapshot.get("firmware") or {}).get("text")
              if isinstance(snapshot, dict) else None)
        row = (review_id, pubkey, name, float(started_at), finished_at, int(window_s),
               str(role), fw if isinstance(fw, str) else None, _dumps(snapshot),
               _dumps(report), None if events is None else _dumps(events))
        with self._lock, self._db:
            self._db.execute(
                "INSERT OR REPLACE INTO reviews(review_id, pubkey, name, started_at,"
                " finished_at, window_s, role, fw, snapshot_json, report_json,"
                " events_json) VALUES (?,?,?,?,?,?,?,?,?,?,?)", row)
            self._db.execute(
                "DELETE FROM reviews WHERE review_id IN (SELECT review_id FROM reviews"
                " WHERE pubkey = ? ORDER BY finished_at DESC, review_id DESC LIMIT -1"
                " OFFSET ?)", (pubkey, MAX_PER_PUBKEY))
            self._db.execute(
                "DELETE FROM reviews WHERE review_id IN (SELECT review_id FROM reviews"
                " ORDER BY finished_at DESC, review_id DESC LIMIT -1 OFFSET ?)",
                (MAX_TOTAL,))
            if name:
                self._pin(name, pubkey, finished_at, replace=False)

    def history(self, pubkey: str) -> list[dict]:
        _check_pubkey(pubkey)
        with self._lock:
            rows = self._db.execute(
                "SELECT review_id, finished_at, window_s, role, fw, report_json FROM reviews"
                " WHERE pubkey = ? ORDER BY finished_at DESC, review_id DESC",
                (pubkey,)).fetchall()
        return [{"review_id": r[0], "finished_at": r[1], "window_s": r[2], "role": r[3],
                 "fw": r[4], "counts": _counts(json.loads(r[5]))} for r in rows]

    def report(self, review_id: str) -> Optional[dict]:
        with self._lock:
            row = self._db.execute(
                "SELECT report_json FROM reviews WHERE review_id = ?",
                (str(review_id),)).fetchone()
        return json.loads(row[0]) if row else None

    def events(self, review_id: str) -> Optional[dict]:
        with self._lock:
            row = self._db.execute(
                "SELECT events_json FROM reviews WHERE review_id = ?",
                (str(review_id),)).fetchone()
        return json.loads(row[0]) if row and row[0] is not None else None

    def previous_report(self, pubkey: str, before_finished_at: float) -> Optional[dict]:
        _check_pubkey(pubkey)
        with self._lock:
            row = self._db.execute(
                "SELECT report_json FROM reviews WHERE pubkey = ? AND finished_at < ?"
                " ORDER BY finished_at DESC, review_id DESC LIMIT 1",
                (pubkey, float(before_finished_at))).fetchone()
        return json.loads(row[0]) if row else None

    def forget(self, pubkey: str) -> int:
        _check_pubkey(pubkey)
        with self._lock, self._db:
            n = self._db.execute("DELETE FROM reviews WHERE pubkey = ?",
                                 (pubkey,)).rowcount
            self._db.execute("DELETE FROM pins WHERE pubkey = ?", (pubkey,))
        return n

    def forget_all(self) -> int:
        with self._lock, self._db:
            n = self._db.execute("DELETE FROM reviews").rowcount
            self._db.execute("DELETE FROM pins")
        return n

    # ------------------------------------------------------------------ pins

    def _pin(self, name: str, pubkey: str, at: float, *, replace: bool) -> None:
        verb = "INSERT OR REPLACE" if replace else "INSERT OR IGNORE"
        self._db.execute(f"{verb} INTO pins(name, pubkey, pinned_at) VALUES (?,?,?)",
                         (name, pubkey, at))
        self._db.execute(
            "DELETE FROM pins WHERE name IN (SELECT name FROM pins"
            " ORDER BY pinned_at DESC, name LIMIT -1 OFFSET ?)", (MAX_PINS,))

    def pin(self, name: str, pubkey: str) -> None:
        _check_pubkey(pubkey)
        with self._lock, self._db:
            self._pin(str(name)[:NAME_MAX], pubkey, time.time(), replace=True)

    def pinned(self, name: str) -> Optional[str]:
        with self._lock:
            row = self._db.execute("SELECT pubkey FROM pins WHERE name = ?",
                                   (str(name)[:NAME_MAX],)).fetchone()
        return row[0] if row else None

    def pins(self) -> dict[str, str]:
        with self._lock:
            rows = self._db.execute(
                "SELECT name, pubkey FROM pins ORDER BY pinned_at DESC, name LIMIT ?",
                (MAX_PINS,)).fetchall()
        return {n: p for n, p in rows}

    def close(self) -> None:
        with self._lock:
            self._db.close()
