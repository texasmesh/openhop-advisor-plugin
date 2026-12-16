"""Safe, read-only read of the sibling Mesh Lens plugin's runtime.json (Revision 3a C10).

Everything in the file is untrusted: it is size-capped, schema-checked, range-checked and
cleaned before any of it reaches a rule. Nothing is ever written to Mesh Lens.
"""
from __future__ import annotations

import errno
import json
import math
import os
import re
import stat
from pathlib import Path

from .contracts import (
    MESHLENS_FRESH_S,
    MESHLENS_FUTURE_S,
    MESHLENS_MAX_BYTES,
    MESHLENS_NODES_MAX,
    MESHLENS_RUNTIME,
    NAME_MAX,
    MeshLensContext,
    MeshLensNode,
    SourceStatus,
)
from .wire import clean_text

_HEX64 = re.compile(r"[0-9a-f]{64}")
_NODE_TYPES = ("Repeater", "Chat Node", "Room Server", "Sensor")
_COLLISION_GROUP_MAX = 200


class _Invalid(Exception):
    """Internal: carries a fixed service text, never remote or exception text."""


def _status(state: str, detail: str | None, updated_at: float | None = None) -> SourceStatus:
    return {"state": state, "detail": detail, "updated_at": updated_at, "instance": None}


def _num(v: object) -> float | None:
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return None
    try:
        f = float(v)
    except OverflowError:           # an int too big for a float (10**400)
        return None
    return f if math.isfinite(f) else None


def _read_capped(path: Path) -> bytes:
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except (FileNotFoundError, NotADirectoryError):
        raise
    except OSError as e:
        if e.errno == errno.ELOOP:
            raise _Invalid("file is a symbolic link") from None
        raise _Invalid("file could not be opened") from None
    try:
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise _Invalid("file is not a regular file")
            if st.st_size > MESHLENS_MAX_BYTES:
                raise _Invalid("file is too large")
            chunks: list[bytes] = []
            left = MESHLENS_MAX_BYTES + 1
            while left > 0:
                chunk = os.read(fd, min(left, 1 << 20))
                if not chunk:
                    break
                chunks.append(chunk)
                left -= len(chunk)
        except OSError:
            raise _Invalid("file could not be read") from None
    finally:
        os.close(fd)
    data = b"".join(chunks)
    if len(data) > MESHLENS_MAX_BYTES:
        raise _Invalid("file is too large")
    return data


def _parse_constant(_name: str) -> None:
    raise ValueError("non-finite number")


def _node(row: dict) -> MeshLensNode | None:
    lat, lon = _num(row.get("lat")), _num(row.get("lon"))
    if lat is None or lon is None or not (-90 <= lat <= 90 and -180 <= lon <= 180):
        return None
    if lat == 0 and lon == 0:
        return None
    ntype = row.get("type")
    count = row.get("advert_count")
    return {
        "name": clean_text(row["name"], NAME_MAX) if isinstance(row.get("name"), str) else "",
        "type": ntype if ntype in _NODE_TYPES else "",
        "lat": lat,
        "lon": lon,
        "first_seen": _num(row.get("first_seen")),
        "last_seen": _num(row.get("last_seen")),
        "advert_count": count if isinstance(count, int) and not isinstance(count, bool)
        and count >= 0 else None,
    }


def _key(v: object) -> str | None:
    if isinstance(v, str):
        k = v.lower()
        if _HEX64.fullmatch(k):
            return k
    return None


def _build(doc: dict, target: str) -> MeshLensContext:
    nodes_raw = doc["map"]["nodes"]
    collisions_raw = doc["collisions"]
    found: MeshLensNode | None = None
    nodes: dict[str, MeshLensNode] = {}
    for row in nodes_raw:
        if not isinstance(row, dict):
            continue
        key = _key(row.get("pubkey"))
        if key is None:
            continue
        if key == target and found is None:
            found = _node(row)
        if row.get("type") != "Repeater" or len(nodes) >= MESHLENS_NODES_MAX:
            continue
        prefix = key[:12]
        if prefix in nodes:
            continue
        n = _node(row)
        if n is not None:
            nodes[prefix] = n
    collisions: dict[str, list[dict]] = {}
    for n in (1, 2, 3):
        out: list[dict] = []
        groups = collisions_raw.get(str(n))
        if isinstance(groups, list):
            want = target[: 2 * n]
            for g in groups:
                if not isinstance(g, dict) or g.get("prefix") != want:
                    continue
                members = g.get("nodes")
                if not isinstance(members, list):
                    continue
                for m in members:
                    if not isinstance(m, dict):
                        continue
                    mk = _key(m.get("pubkey"))
                    if mk is None or mk == target or len(out) >= _COLLISION_GROUP_MAX:
                        continue
                    out.append({
                        "pubkey": mk,
                        "name": clean_text(m["name"], NAME_MAX)
                        if isinstance(m.get("name"), str) else "",
                        "active": m.get("active") is True,
                    })
        collisions[str(n)] = out
    return {"target": found, "collisions": collisions, "nodes": nodes}


def read_meshlens(plugins_dir: Path, target_pubkey: str, *, now: float
                  ) -> tuple[SourceStatus, MeshLensContext | None]:
    """Read Mesh Lens's runtime.json. Synchronous; the service calls it via a thread."""
    target = _key(target_pubkey)
    if target is None:
        return _status("invalid", "repeater key is not valid"), None
    path = plugins_dir.joinpath(*MESHLENS_RUNTIME)
    try:
        raw = _read_capped(path)
    except (FileNotFoundError, NotADirectoryError):
        return _status("not_installed", "Mesh Lens is not installed"), None
    except _Invalid as e:
        return _status("invalid", str(e)), None
    try:
        doc = json.loads(raw, parse_constant=_parse_constant)
    except (ValueError, RecursionError):
        return _status("invalid", "file is not valid JSON"), None
    try:
        if not isinstance(doc, dict):
            raise _Invalid("file has an unexpected layout")
        version = doc.get("version")
        m = re.match(r"([0-9]{1,3})\.", version) if isinstance(version, str) else None
        if m is None or int(m.group(1)) != 1:
            raise _Invalid("unsupported version")
        updated = _num(doc.get("updated_at"))
        if updated is None:
            raise _Invalid("file has no update time")
        mp = doc.get("map")
        if (not isinstance(doc.get("collisions"), dict) or not isinstance(mp, dict)
                or not isinstance(mp.get("nodes"), list)):
            raise _Invalid("file is missing expected data")
    except _Invalid as e:
        return _status("invalid", str(e)), None
    age = now - updated
    if age > MESHLENS_FRESH_S:
        return _status("stale", f"updated {int(age)} s ago", updated), None
    if age < -MESHLENS_FUTURE_S:
        return _status("stale", "update time is in the future", updated), None
    ctx = _build(doc, target)
    return _status("used", f"updated {max(0, int(age))} s ago", updated), ctx
