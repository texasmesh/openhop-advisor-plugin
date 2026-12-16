"""CoreScope client: Advisor's only internet egress (DESIGN Revision 3a, C1-C7).

One instance, chosen in Settings, queried over HTTPS for a few facts about the reviewed
repeater. The rules that keep this from becoming an SSRF or a hang:

- C1 the instance is a hostname, canonicalised to its A-label (``canonical_instance``);
- C2 every call resolves it once (``host + "."``), refuses the call unless *every* address is
  public unicast (``is_public``), connects to a vetted address and hands that socket to TLS
  and http.client, so nothing resolves it a second time;
- C3 verified TLS >= 1.2, GET on the fixed ``CORESCOPE_PATHS`` only, no redirects, no proxies
  (http.client never reads proxy variables; no URL opener is used);
- C4 one 8 s deadline from DNS to the last body byte, 1 MiB, JSON only, no decompression,
  one call in flight process-wide;
- C6 per-review / hourly / Test budgets (the hourly ones in one process-wide
  ``CoreScopeBudget`` the service persists) and a 10-minute cache in memory;
- C7 the request carries the target key in the path and nothing else about anyone.

The deadline. ``getaddrinfo`` cannot be interrupted, so the blocking call runs in its own
daemon thread and the coroutine waits on it for at most the deadline plus a short grace, then
reports ``timeout`` and leaves the thread behind. (Not ``asyncio.to_thread``: the default
executor is joined at loop shutdown, so an abandoned thread would hold up the plugin's exit and
occupy a shared executor slot.) A thread abandoned in DNS still holds the
process-wide call lock, so at most one such thread exists; the next calls wait for the lock
only until their own deadline, and the abandoned one stops before connecting. Once a socket
exists, a watchdog timer shuts it down at the deadline, which unblocks any read (a server
dripping one byte a second cannot stretch a call).

Errors leave this module only as ``CoreScopeError(category)``; never an exception text or an
address. The ``resolver``, ``connector`` and ``test_cafile`` parameters exist for tests; the
service never passes them and no config value reaches them.
"""

from __future__ import annotations

import asyncio
import calendar
import http.client
import ipaddress
import json
import math
import re
import socket
import ssl
import threading
import time
from typing import Any, Callable

from . import __version__
from .contracts import (
    CORESCOPE_BODY_MAX, CORESCOPE_CACHE_S, CORESCOPE_ERRORS, CORESCOPE_GLOBAL_PER_HOUR,
    CORESCOPE_PATHS, CORESCOPE_PER_HOUR, CORESCOPE_PER_REVIEW, CORESCOPE_TEST_MIN_GAP_S,
    CORESCOPE_TEST_PER_HOUR, CORESCOPE_TIMEOUT_S, CoreScopeContext)
from .wire import clean_text

_GRACE_S = 0.5                  # the coroutine gives up this long after the worker's deadline
_HOUR = 3600.0
_LIST_MAX, _SERIES_MAX, _NAME_MAX = 200, 400, 32
_KEY_RE = re.compile(r"[0-9a-f]{64}")
_LABEL_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_DENY_SUFFIXES = ("localhost", "local", "internal", "home.arpa", "in-addr.arpa", "ip6.arpa")
_HEADERS = {
    "Accept-Encoding": "identity",
    "Accept": "application/json",
    "User-Agent": "openhop-advisor/" + ".".join(__version__.split("-")[0].split(".")[:2]),
    "Connection": "close",
}
_DENY_NETS = tuple(ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.0.0.0/24", "192.168.0.0/16", "198.18.0.0/15", "240.0.0.0/4",
    "::/96", "::1/128", "fc00::/7", "fe80::/10", "64:ff9b::/96", "64:ff9b:1::/48",
    # Kubernetes / k3s / Docker pod and service ranges (already inside the above; kept
    # explicit so a later edit of the RFC ranges can't quietly open them).
    "10.42.0.0/16", "10.43.0.0/16", "10.96.0.0/12", "172.17.0.0/16", "fd00::/8",
    # Deprecated IPv6 site-local (RFC 3879): ipaddress still calls it global.
    "fec0::/10"))

# Globally routed IPv6 prefixes used *inside* the homelab or cluster (a delegated /56 on the
# LAN, a routed pod or service range). They pass ``is_global``, so the operator must list
# them here (CIDR strings, e.g. "2001:db8:1200::/56") to keep CoreScope from being pointed
# at an internal host. Empty by default.
LOCAL_GUA_PREFIXES: tuple[str, ...] = ()

# One CoreScope call in flight in the whole process (C4).
_INFLIGHT = threading.Lock()


class CoreScopeError(Exception):
    """A CoreScope failure, as one of ``CORESCOPE_ERRORS`` (no other detail, by design)."""

    def __init__(self, category: str):
        if category not in CORESCOPE_ERRORS:
            raise ValueError("unknown CoreScope error category")
        super().__init__(category)
        self.category = category


def canonical_instance(url: str) -> str:
    """The A-label host of an ``https://host[:443][/]`` URL (C1); else ``invalid_url``."""
    bad = CoreScopeError("invalid_url")
    if not isinstance(url, str) or len(url) > 300 or url[:8].lower() != "https://":
        raise bad
    rest = url[8:]
    # ASCII only: the page sends the A-label (``new URL``), and a Unicode host could hide a
    # look-alike (Cyrillic о in "scоpe") behind the same picture.
    if not rest.isascii():
        raise bad
    if any(c in rest for c in "@?#\\[]%") or any(c.isspace() or ord(c) < 32 for c in rest):
        raise bad
    hostport, slash, path = rest.partition("/")
    if path or (slash and not hostport):
        raise bad
    host, colon, port = hostport.partition(":")
    if colon and port != "443":
        raise bad
    host = host.lower()
    if host.endswith("."):
        host = host[:-1]
    labels = host.split(".")
    if (len(host) > 253 or len(labels) < 2 or not all(_LABEL_RE.fullmatch(x) for x in labels)
            or labels[-1].isdigit() or labels[-1].startswith("0x")
            or any(host == s or host.endswith("." + s) for s in _DENY_SUFFIXES)):
        raise bad
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise bad
    try:
        socket.inet_aton(host)
    except OSError:
        return host
    raise bad


def is_public(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Public unicast only (C2): unwraps IPv4-mapped / 6to4 / Teredo, then deny list + is_global."""
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return is_public(ip.ipv4_mapped)
        inner = [ip.sixtofour] if ip.sixtofour is not None else list(ip.teredo or ())
        if any(not is_public(a) for a in inner):
            return False
    local = tuple(ipaddress.ip_network(n) for n in LOCAL_GUA_PREFIXES)
    return (ip.is_global and not ip.is_multicast and not ip.is_reserved
            and not any(ip.version == n.version and ip in n for n in _DENY_NETS + local))


def path_for(kind: str, key: str | None, *, now: float | None = None) -> str:
    """The request path for ``kind``; ``key`` must be 64 lowercase hex (C3).

    ``{since}`` (observer metrics) is 7 days back, rounded down to the hour so the path, and
    therefore the cache key, stays the same within an hour. CoreScope defaults to 24 h.
    """
    template = CORESCOPE_PATHS.get(kind)
    if template is None:
        raise ValueError("not an allowlisted CoreScope path")
    if "{key}" not in template:
        return template
    if not isinstance(key, str) or not _KEY_RE.fullmatch(key):
        raise ValueError("key must be 64 lowercase hex")
    # CoreScope stores observer ids as the uppercase public key and matches them exactly.
    since = time.strftime("%Y-%m-%dT%H:00:00Z",
                          time.gmtime((time.time() if now is None else now) - 7 * 86400))
    return template.format(key=key.upper() if kind == "observer_metrics" else key, since=since)


def _default_connector(family: int, sockaddr: tuple, timeout: float) -> socket.socket:
    s = socket.socket(family, socket.SOCK_STREAM)
    try:
        s.settimeout(timeout)
        s.connect(sockaddr)
    except BaseException:
        s.close()
        raise
    return s


def _raise_constant(name: str) -> Any:
    raise ValueError("non-finite number")


def _parse_float(text: str) -> float:
    v = float(text)
    if not math.isfinite(v):
        raise ValueError("non-finite number")
    return v


class CoreScopeBudget:
    """The C6 hourly budgets: reviews 30, Test 10 (and 1 per 10 s), 40 in all.

    One object for the whole process, owned by the service and handed to every client it
    makes, so changing the instance or turning CoreScope off and on again never resets them.
    Stamps are wall-clock seconds so the service can keep them in ``state.json`` across a
    restart (``stamps()`` / ``stamps=``); one more than an hour away either way (the clock
    jumped) no longer counts. The per-review count is the review's (``CoreScope``).
    """

    BUCKETS = ("review", "test")

    def __init__(self, *, clock: Callable[[], float] = time.time,
                 stamps: Any = None, on_charge: Callable[[], None] | None = None):
        self._clock = clock
        self._on_charge = on_charge
        self._calls: dict[str, list[float]] = {b: [] for b in self.BUCKETS}
        if isinstance(stamps, dict):
            for b in self.BUCKETS:
                raw = stamps.get(b)
                if isinstance(raw, list):
                    kept = [_num(t, 0.0, 1e11) for t in raw[-CORESCOPE_GLOBAL_PER_HOUR:]]
                    self._calls[b] = [t for t in kept if t is not None]
        self._prune(self._clock())

    def _prune(self, now: float) -> None:
        for stamps in self._calls.values():
            stamps[:] = [t for t in stamps if -_HOUR < now - t < _HOUR]

    def left(self, bucket: str, review_calls: int = 0) -> int:
        """Calls ``bucket`` may still make; ``review_calls`` is the review's own count."""
        if bucket not in self._calls:
            raise ValueError("bucket must be 'review' or 'test'")
        now = self._clock()
        self._prune(now)
        mine = self._calls[bucket]
        left = CORESCOPE_GLOBAL_PER_HOUR - sum(len(s) for s in self._calls.values())
        if bucket == "review":
            return max(0, min(left, CORESCOPE_PER_HOUR - len(mine),
                              CORESCOPE_PER_REVIEW - review_calls))
        if any(abs(now - t) < CORESCOPE_TEST_MIN_GAP_S for t in mine):
            return 0
        return max(0, min(left, CORESCOPE_TEST_PER_HOUR - len(mine)))

    def charge(self, bucket: str, review_calls: int = 0) -> None:
        """Spend one call, or raise ``CoreScopeError("budget")``."""
        if self.left(bucket, review_calls) <= 0:
            raise CoreScopeError("budget")
        self._calls[bucket].append(self._clock())
        if self._on_charge is not None:
            self._on_charge()

    def stamps(self) -> dict[str, list[float]]:
        """The last hour's stamps per bucket, for persisting."""
        self._prune(self._clock())
        return {b: list(s) for b, s in self._calls.items()}


class CoreScope:
    """Client for one CoreScope instance: its cache, and the current review's call count.
    The hourly budgets are the shared ``budget`` (a private one when none is given)."""

    def __init__(self, instance: str, *, clock: Callable[[], float] = time.monotonic,
                 budget: CoreScopeBudget | None = None,
                 resolver: Callable[..., list] = socket.getaddrinfo,
                 connector: Callable[[int, tuple, float], socket.socket] | None = None,
                 test_cafile: str | None = None):
        # ``resolver``, ``connector`` and ``test_cafile`` are test-only hooks. Whatever they
        # return still goes through vetting, TLS verification and the hostname check.
        self.instance = canonical_instance(
            instance if "://" in instance else "https://" + instance)
        self._clock = clock
        self.budget = budget if budget is not None else CoreScopeBudget(clock=clock)
        self._resolver = resolver
        self._connector = connector or _default_connector
        self._ctx = ssl.create_default_context(cafile=test_cafile)
        self._ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        if self._ctx.verify_mode != ssl.CERT_REQUIRED or not self._ctx.check_hostname:
            raise RuntimeError("TLS verification must be on")
        self._cache: dict[tuple[str, str], tuple[float, dict | None]] = {}
        self._review_calls = 0

    # --- budgets and cache (C6) -----------------------------------------------------------

    def begin_review(self) -> None:
        """Start a new review's per-review call count (hourly budgets carry over)."""
        self._review_calls = 0

    def budget_left(self, bucket: str) -> int:
        return self.budget.left(bucket, self._review_calls)

    def _charge(self, bucket: str) -> None:
        self.budget.charge(bucket, self._review_calls)
        if bucket == "review":
            self._review_calls += 1

    def clear_cache(self) -> None:
        self._cache.clear()

    # --- calls ----------------------------------------------------------------------------

    async def fetch(self, kind: str, key: str | None, *, bucket: str) -> dict | None:
        """GET one allowlisted path; the parsed JSON object, or None for a 404."""
        if kind == "stats":
            raise ValueError("stats is fetched by test() only")
        path = path_for(kind, key)
        if bucket not in CoreScopeBudget.BUCKETS:
            raise ValueError("bucket must be 'review' or 'test'")
        now = self._clock()
        hit = self._cache.get((self.instance, path))
        if hit is not None and now - hit[0] < CORESCOPE_CACHE_S:
            return hit[1]
        self._charge(bucket)
        result = await self._call(path)
        self._cache = {k: v for k, v in self._cache.items() if now - v[0] < CORESCOPE_CACHE_S}
        self._cache[(self.instance, path)] = (now, result)
        return result

    async def test(self) -> dict:
        """The Settings Test button: ``/api/stats`` (never cached)."""
        self._charge("test")
        body = await self._call(path_for("stats", None))
        if body is None:
            raise CoreScopeError("not_corescope")
        return {"ok": True, "nodes": _int(body.get("totalNodes"), 0, 10**9)}

    async def _call(self, path: str) -> dict | None:
        deadline = time.monotonic() + CORESCOPE_TIMEOUT_S
        abandoned = threading.Event()
        loop = asyncio.get_running_loop()
        fut: asyncio.Future = loop.create_future()

        def deliver(result: Any, exc: BaseException | None) -> None:
            if not fut.done():
                fut.set_exception(exc) if exc is not None else fut.set_result(result)

        def work() -> None:
            result, exc = None, None
            try:
                result = self._blocking_call(path, deadline, abandoned)
            except BaseException as e:      # handed to the awaiting coroutine
                exc = e
            try:
                loop.call_soon_threadsafe(deliver, result, exc)
            except RuntimeError:            # the loop is gone: nobody is waiting
                pass

        threading.Thread(target=work, name="advisor-corescope", daemon=True).start()
        try:
            return await asyncio.wait_for(fut, CORESCOPE_TIMEOUT_S + _GRACE_S)
        except asyncio.TimeoutError:
            abandoned.set()
            raise CoreScopeError("timeout") from None
        except asyncio.CancelledError:      # e.g. the review's wall budget ran out
            abandoned.set()
            raise
        except CoreScopeError:
            raise
        except Exception:               # anything unforeseen still leaves as a category
            raise CoreScopeError("connect") from None

    def _blocking_call(self, path: str, deadline: float, abandoned: threading.Event):
        if not _INFLIGHT.acquire(timeout=max(0.0, deadline - time.monotonic())):
            raise CoreScopeError("timeout")
        try:
            addrs = self._resolve()
            if abandoned.is_set() or time.monotonic() >= deadline:
                raise CoreScopeError("timeout")
            return self._exchange(path, addrs, deadline)
        finally:
            _INFLIGHT.release()

    def _resolve(self) -> list[tuple[int, tuple]]:
        try:
            infos = self._resolver(self.instance + ".", 443, type=socket.SOCK_STREAM)
        except (OSError, UnicodeError):
            raise CoreScopeError("connect") from None
        vetted: list[tuple[int, tuple]] = []
        for family, _type, _proto, _name, sockaddr in infos:
            if family not in (socket.AF_INET, socket.AF_INET6):
                raise CoreScopeError("not_public")
            try:
                ip = ipaddress.ip_address(str(sockaddr[0]).split("%")[0])
            except ValueError:
                raise CoreScopeError("not_public") from None
            if not is_public(ip):
                raise CoreScopeError("not_public")      # one bad address refuses the call
            vetted.append((family, (str(ip), 443) + tuple(sockaddr[2:4])))
        if not vetted:
            raise CoreScopeError("connect")
        return vetted

    def _exchange(self, path: str, addrs: list[tuple[int, tuple]], deadline: float):
        sock = None
        for family, sockaddr in addrs:
            left = deadline - time.monotonic()
            if left <= 0:
                raise CoreScopeError("timeout")
            try:
                sock = self._connector(family, sockaddr, left)
                break
            except TimeoutError:
                raise CoreScopeError("timeout") from None
            except OSError:
                continue
        if sock is None:
            raise CoreScopeError("connect")
        fd = sock.fileno()              # the same fd after wrap_socket (which detaches sock)
        guard = threading.Lock()
        state = {"closed": False, "fired": False}

        def watchdog() -> None:
            with guard:
                if state["closed"]:
                    return
                state["fired"] = True
                try:                    # shut down by fd: unblocks a handshake or read
                    s = socket.socket(fileno=fd)
                    try:
                        s.shutdown(socket.SHUT_RDWR)
                    finally:
                        s.detach()
                except (OSError, ValueError):
                    pass

        timer = threading.Timer(max(0.0, deadline - time.monotonic()), watchdog)
        timer.daemon = True
        timer.start()
        try:
            sock.settimeout(max(0.01, deadline - time.monotonic()))
            try:
                tls = self._ctx.wrap_socket(sock, server_hostname=self.instance)
            except (ssl.SSLError, ssl.CertificateError):
                raise CoreScopeError("timeout" if state["fired"] else "tls") from None
            sock = tls
            return self._http(tls, path, deadline, state)
        except CoreScopeError:
            raise
        except TimeoutError:
            raise CoreScopeError("timeout") from None
        except OSError:
            raise CoreScopeError("timeout" if state["fired"] else "connect") from None
        finally:
            with guard:
                state["closed"] = True
                timer.cancel()
                sock.close()

    def _http(self, tls: ssl.SSLSocket, path: str, deadline: float, state: dict):
        def fail(category: str) -> CoreScopeError:
            return CoreScopeError("timeout" if state["fired"] else category)

        tls.settimeout(max(0.01, deadline - time.monotonic()))
        conn = http.client.HTTPSConnection(self.instance, 443, context=self._ctx)
        conn.sock = tls                 # preset: http.client never connects or resolves
        try:
            conn.request("GET", path, headers=_HEADERS)
            resp = conn.getresponse()
            if resp.status == 404:
                return None
            if 500 <= resp.status <= 599:   # the server is there but failing: retryable
                raise fail("server_error")
            if resp.status != 200:      # 3xx included: redirects are never followed
                raise fail("not_corescope")
            if resp.getheader("Content-Encoding", "identity").strip().lower() != "identity":
                raise fail("not_corescope")
            ctype = resp.getheader("Content-Type", "").split(";")[0].strip().lower()
            if ctype != "application/json":
                raise fail("not_corescope")
            length = resp.getheader("Content-Length")
            if length is not None and length.strip().isdigit() \
                    and int(length) > CORESCOPE_BODY_MAX:
                raise fail("too_large")
            body = bytearray()
            while len(body) <= CORESCOPE_BODY_MAX:
                chunk = resp.read(min(65536, CORESCOPE_BODY_MAX + 1 - len(body)))
                if not chunk:
                    break
                body += chunk
                if time.monotonic() >= deadline:
                    raise fail("timeout")
            if state["fired"]:
                raise fail("timeout")
            if len(body) > CORESCOPE_BODY_MAX:
                raise fail("too_large")
        except http.client.HTTPException:
            raise fail("not_corescope") from None
        try:
            data = json.loads(body.decode("utf-8"), parse_constant=_raise_constant,
                              parse_float=_parse_float)
        except (ValueError, RecursionError):
            raise CoreScopeError("not_corescope") from None
        if not isinstance(data, dict):
            raise CoreScopeError("not_corescope")
        return data


# --- response -> CoreScopeContext (C4, C9) -------------------------------------------------

_TS_RE = re.compile(r"(\d{4})-(\d\d)-(\d\d)[T ](\d\d):(\d\d):(\d\d)(\.\d{1,9})?"
                    r"(Z|[+-]\d\d:?\d\d)?")
_PREFIX_RE = re.compile(r"[0-9a-fA-F]{12,64}")


def _num(v: Any, lo: float, hi: float) -> float | None:
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return None
    try:
        v = float(v)
    except OverflowError:           # an int too big for a float (10**400)
        return None
    return v if math.isfinite(v) and lo <= v <= hi else None


def _int(v: Any, lo: int, hi: int) -> int | None:
    return v if isinstance(v, int) and not isinstance(v, bool) and lo <= v <= hi else None


def _name(v: Any) -> str | None:
    return (clean_text(v, _NAME_MAX) or None) if isinstance(v, str) else None


def _prefix(v: Any) -> str | None:
    return v[:12].lower() if isinstance(v, str) and _PREFIX_RE.fullmatch(v) else None


def _ts(v: Any) -> float | None:
    """Epoch seconds from CoreScope's ISO timestamps (UTC when no offset) or a number."""
    if not isinstance(v, str):
        return _num(v, 1.0, 1e11)
    m = _TS_RE.fullmatch(v.strip())
    if not m:
        return None
    y, mo, d, h, mi, s = (int(x) for x in m.groups()[:6])
    if not (1 <= mo <= 12 and 1 <= d <= 31 and h < 24 and mi < 60 and s < 61):
        return None
    t = calendar.timegm((y, mo, d, h, mi, s, 0, 0, 0)) + float(m.group(7) or 0)
    tz = (m.group(8) or "Z").replace(":", "")
    if tz != "Z":
        t -= (1 if tz[0] == "+" else -1) * (int(tz[1:3]) * 3600 + int(tz[3:5]) * 60)
    return t if t > 0 else None


def _rows(v: Any) -> list[dict]:
    return [r for r in v if isinstance(r, dict)] if isinstance(v, list) else []


def _median(xs: list[float]) -> float:
    xs = sorted(xs)
    n = len(xs)
    return xs[n // 2] if n % 2 else (xs[n // 2 - 1] + xs[n // 2]) / 2


def _series(rows: list[dict], tkey: str, vkey: str, out: str, lo: float, hi: float):
    pts = []
    for r in rows:
        t, v = _ts(r.get(tkey)), _num(r.get(vkey), lo, hi)
        if t is not None and v is not None:
            pts.append({"t": t, out: v})
    pts.sort(key=lambda p: p["t"])
    return pts[-_SERIES_MAX:] or None


def _observers(health: dict) -> list[dict] | None:
    if not isinstance(health.get("observers"), list):
        return None
    out = []
    for r in _rows(health.get("observers")):
        p, snr = _prefix(r.get("observer_id")), _num(r.get("avgSnr"), -40, 40)
        if p and snr is not None and len(out) < _LIST_MAX:
            out.append({"prefix": p, "name": _name(r.get("observer_name")), "snr_db": snr})
    return out


def _neighbours(nb: dict) -> list[dict] | None:
    if not isinstance(nb.get("neighbors"), list):
        return None
    out = []
    for r in _rows(nb.get("neighbors")):
        p = _prefix(r.get("pubkey"))            # unresolved short prefixes are left out
        if p and len(out) < _LIST_MAX:
            out.append({"prefix": p, "name": _name(r.get("name")),
                        "count": _int(r.get("count"), 0, 10**9) or 0,
                        "avg_snr_db": _num(r.get("avg_snr"), -40, 40),
                        "distance_km": _num(r.get("distance_km"), 0, 20000)})
    return out


def _links(reach: dict) -> dict | None:
    if not isinstance(reach.get("links"), list):
        return None
    links = _rows(reach["links"])
    return {"bidirectional": sum(1 for r in links if r.get("bidir") is True),
            "total": len(links)}


def _heard_trend(analytics: dict) -> dict | None:
    recent, earlier, count = [], [], 0
    for r in _rows(analytics.get("heardBy")):
        a, b = _num(r.get("recentMedianSnr"), -40, 40), _num(r.get("earlierMedianSnr"), -40, 40)
        if a is not None and b is not None:
            recent.append(a)
            earlier.append(b)
            count += _int(r.get("count"), 0, 10**9) or 0
    if not recent:
        return None
    return {"recent_median_snr_db": _median(recent), "earlier_median_snr_db": _median(earlier),
            "count": min(count, 10**9)}


def _heard_by(analytics: dict) -> list[dict] | None:
    if not isinstance(analytics.get("heardBy"), list):
        return None
    out = []
    for r in _rows(analytics.get("heardBy")):
        p, snr = _prefix(r.get("observer_id")), _num(r.get("medianSnr"), -40, 40)
        if p and snr is not None and len(out) < _LIST_MAX:
            out.append({"prefix": p, "name": _name(r.get("observer_name")),
                        "count": _int(r.get("count"), 0, 10**9) or 0, "median_snr_db": snr})
    return out


def describe_heard_by(ctx: CoreScopeContext) -> str | None:
    """Neutral one-line summary of ``heard_by`` for the service (no remote names), e.g.
    "heard by 1 observer, median +12 dB, 6009 packets"; None when there is nothing."""
    snrs, total = [], 0
    for r in _rows(ctx.get("heard_by")) if isinstance(ctx, dict) else []:
        snr = _num(r.get("median_snr_db"), -40, 40)
        if snr is not None:
            snrs.append(snr)
            total += _int(r.get("count"), 0, 10**9) or 0
    if not snrs:
        return None
    total = min(total, 10**9)
    med = round(_median(snrs), 1)
    n = len(snrs)
    return "heard by %d observer%s, median %s dB, %d packet%s" % (
        n, "" if n == 1 else "s", ("%+.1f" % med).replace(".0", "") if med else "0",
        total, "" if total == 1 else "s")


def _clock(skew: dict) -> dict | None:
    out = {"median_skew_s": _num(skew.get("medianSkewSec"), -1e10, 1e10),
           "drift_s_per_day": _num(skew.get("driftPerDaySec"), -1e7, 1e7)}
    return out if any(v is not None for v in out.values()) else None


def _relay(node: dict | None, health: dict | None) -> dict | None:
    n = node.get("node") if node else None
    n = n if isinstance(n, dict) else {}
    out = {"count_24h": _int(n.get("relay_count_24h"), 0, 10**9),
           "observers": _int(health.get("relayObserverCount"), 0, 10**6) if health else None}
    return out if any(v is not None for v in out.values()) else None


def to_context(instance: str, raw: dict[str, dict | None]) -> CoreScopeContext:
    """Validated, capped CoreScope facts; anything missing or malformed becomes None."""

    def part(kind: str, fn: Callable[[dict], Any]) -> Any:
        body = raw.get(kind) if isinstance(raw, dict) else None
        if not isinstance(body, dict):
            return None
        try:
            return fn(body)
        except Exception:               # hostile shape: drop the part, never the review
            return None

    def get(kind: str) -> dict | None:
        body = raw.get(kind) if isinstance(raw, dict) else None
        return body if isinstance(body, dict) else None

    return CoreScopeContext(
        instance=canonical_instance("https://" + instance),
        observers=part("health", _observers),
        neighbours=part("neighbors", _neighbours),
        links=part("reach", _links),
        heard_trend=part("analytics", _heard_trend),
        heard_by=part("analytics", _heard_by),
        noise_history=part("observer_metrics", lambda b: _series(
            _rows(b.get("metrics")), "timestamp", "noise_floor", "dbm", -160, 0)),
        battery=part("battery", lambda b: _series(
            _rows(b.get("samples")), "timestamp", "battery_mv", "mv", 0, 20000)),
        clock=part("clock_skew", _clock),
        relay=_relay(get("node"), get("health")),
    )
