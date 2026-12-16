"""CoreScope client (DESIGN Revision 3a C1-C7): URL canonicalisation, address vetting, the
pinned TLS fetch against a local server, limits, budgets, cache and ``to_context``.

Network tests use a TLS server on 127.0.0.1 with a CA and certificate made by ``openssl`` for
``scope.test``. The client resolves through an injected resolver that answers a public
address (so vetting passes) and an injected connector that records that vetted address and
connects to the local server instead. TLS verification and the hostname check stay on.
pytest-asyncio isn't a dependency, so each test drives its own loop with ``asyncio.run``.
"""

from __future__ import annotations

import asyncio
import calendar
import ipaddress
import json
import re
import shutil
import socket
import ssl
import subprocess
import threading
import time
from pathlib import Path

import pytest

from advisor import corescope
from advisor.corescope import (
    CoreScope, CoreScopeBudget, CoreScopeError, canonical_instance, describe_heard_by, is_public,
    path_for, to_context)

FIXTURES = Path(__file__).parent / "fixtures" / "corescope"
KEY = "dddd9b0a1c2e3f405162738495a6b7c8d9e0f1a2b3c4d5e6f708192a3b4c5d6e"
PUBLIC = "93.184.216.34"


def _gai(*ips):
    def resolver(host, port, type=0, **kw):
        resolver.calls.append((host, port, type))
        return [(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM, 6, "",
                 (ip, port) if ":" not in ip else (ip, port, 0, 0)) for ip in ips]
    resolver.calls = []
    return resolver


# --- C1: canonical instance ------------------------------------------------------------------

@pytest.mark.parametrize("url", ["http://scope.txme.sh", "https://scope.txme.sh:8443",
    "https://u@scope.txme.sh", "https://scope.txme.sh/x", "https://scope.txme.sh/?a=1",
    "https://127.1", "https://2130706433", "https://0x7f.1", "https://[::1]", "https://localhost",
    "https://" + "a" * 250 + ".com", "https://scope.txme.sh#f", "https://scope.txme.sh:",
    "https://scope.txme.sh//", "https://sc ope.txme.sh", "https://scope.txme.sh\\@evil.com",
    "https://10.0.0.1", "https://1.2.3.4.5", "https://x.localhost", "https://", "https:///",
    "scope.txme.sh", "https://-bad.txme.sh", "https://scope%2etxme.sh", "https://a..b",
    "https://" + ".".join(["abcdefgh"] * 30)])
def test_canonical_rejects(url):
    with pytest.raises(CoreScopeError) as e:
        canonical_instance(url)
    assert e.value.category == "invalid_url"


def test_canonical_idna():
    # The page sends A-labels (new URL); an A-label is taken as-is, Unicode never.
    assert canonical_instance("https://xn--scpe-65d.txme.sh/") == "xn--scpe-65d.txme.sh"
    assert canonical_instance("https://XN--Strae-oqa.de") == "xn--strae-oqa.de"   # straße
    for url in ("https://sc\u043epe.txme.sh/",          # Cyrillic о
                "https://stra\u00dfe.de",              # IDNA 2003 would make it strasse.de
                "https://scope.txme.sh\u00a0",         # no-break space
                "https://\uff53cope.txme.sh"):         # fullwidth s
        with pytest.raises(CoreScopeError) as e:
            canonical_instance(url)
        assert e.value.category == "invalid_url"
    assert canonical_instance("https://SCOPE.txme.sh") == "scope.txme.sh"
    assert canonical_instance("HTTPS://scope.txme.sh:443/") == "scope.txme.sh"
    assert canonical_instance("https://scope.txme.sh.") == "scope.txme.sh"


# --- C2: vetting -----------------------------------------------------------------------------

@pytest.mark.parametrize("ip", ["10.0.0.1", "127.0.0.1", "198.18.32.231", "100.64.1.1",
    "169.254.1.1", "::1", "::ffff:7f00:1", "2002:7f00:1::", "64:ff9b::a00:1", "fe80::1",
    "fc00::1", "240.0.0.1", "0.0.0.0", "224.0.0.1", "::7f00:1", "64:ff9b:1::1",
    "192.0.0.8", "172.16.5.4", "192.168.1.1", "255.255.255.255", "ff02::1", "::",
    "2001:0:4136:e378:8000:63bf:3fff:fdd2", "::ffff:10.1.2.3", "fd00::1", "2001:db8::1",
    "fec0::1", "feff:ffff::1", "fec0:1::1"])
def test_not_public(ip):
    assert not is_public(ipaddress.ip_address(ip))


def test_local_gua_prefixes_are_refused(monkeypatch):
    ip = ipaddress.ip_address("2a01:4f8:1200::10")
    assert corescope.LOCAL_GUA_PREFIXES == () and is_public(ip)
    monkeypatch.setattr(corescope, "LOCAL_GUA_PREFIXES", ("2a01:4f8:1200::/40",))
    assert not is_public(ip)
    assert not is_public(ipaddress.ip_address("2002:7f00:1::"))      # still refused
    assert is_public(ipaddress.ip_address("2a01:4f8:1300::10"))      # outside the prefix
    assert is_public(ipaddress.ip_address("1.1.1.1"))                # other family untouched


@pytest.mark.parametrize("ip", ["1.1.1.1", PUBLIC, "2606:4700:4700::1111", "::ffff:1.1.1.1"])
def test_public(ip):
    assert is_public(ipaddress.ip_address(ip))


def test_paths():
    assert path_for("health", KEY) == f"/api/nodes/{KEY}/health"
    # 7 days of hourly samples (CoreScope defaults to 24 h), rounded to the hour for caching
    assert path_for("observer_metrics", KEY, now=1797375000) == \
        f"/api/observers/{KEY.upper()}/metrics?resolution=1h&since=2026-12-08T22:00:00Z"
    assert path_for("stats", None) == "/api/stats"
    for kind, key in [("health", KEY.upper()), ("health", KEY[:-1]), ("health", None),
                      ("health", KEY + "/../x"), ("nodes", KEY), ("health", "a" * 63 + "\n")]:
        with pytest.raises(ValueError):
            path_for(kind, key)


def test_constructor_validates_instance():
    assert CoreScope("scope.txme.sh").instance == "scope.txme.sh"
    assert CoreScope("https://SCOPE.txme.sh/").instance == "scope.txme.sh"
    for bad in ("127.1", "https://localhost", "http://scope.txme.sh"):
        with pytest.raises(CoreScopeError):
            CoreScope(bad)


def test_error_carries_only_the_category():
    e = CoreScopeError("timeout")
    assert str(e) == "timeout" and e.category == "timeout"
    with pytest.raises(ValueError):
        CoreScopeError("something else")


# --- local TLS server --------------------------------------------------------------------------

@pytest.fixture(scope="module")
def pki(tmp_path_factory):
    if shutil.which("openssl") is None:
        pytest.skip("openssl not available to make a test certificate")
    d = tmp_path_factory.mktemp("pki")

    def run(*args):
        subprocess.run(["openssl", *args], cwd=d, check=True, capture_output=True, timeout=30)

    try:
        (d / "ca.ext").write_text("basicConstraints=critical,CA:TRUE\n"
                                  "keyUsage=critical,keyCertSign,cRLSign\n"
                                  "subjectKeyIdentifier=hash\n")
        (d / "leaf.ext").write_text("basicConstraints=critical,CA:FALSE\n"
                                    "keyUsage=critical,digitalSignature,keyEncipherment\n"
                                    "extendedKeyUsage=serverAuth\n"
                                    "subjectAltName=DNS:scope.test\n"
                                    "subjectKeyIdentifier=hash\n"
                                    "authorityKeyIdentifier=keyid\n")
        run("req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out",
            "ca.csr", "-subj", "/CN=Advisor Test CA")
        run("x509", "-req", "-in", "ca.csr", "-signkey", "ca.key", "-out", "ca.pem",
            "-days", "2", "-sha256", "-extfile", "ca.ext")
        run("req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", "leaf.key", "-out",
            "leaf.csr", "-subj", "/CN=scope.test")
        run("x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
            "-CAcreateserial", "-out", "leaf.pem", "-days", "2", "-sha256",
            "-extfile", "leaf.ext")
    except (subprocess.SubprocessError, OSError):
        pytest.skip("openssl could not make a test certificate")
    return d


class TLSServer:
    """Accepts TLS connections on 127.0.0.1; ``respond(conn, request)`` writes the answer."""

    def __init__(self, pki: Path, respond):
        self.respond, self.requests = respond, []
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(pki / "leaf.pem", pki / "leaf.key")
        self.lsock = socket.create_server(("127.0.0.1", 0))
        self.port = self.lsock.getsockname()[1]
        self.stop = threading.Event()
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        self.lsock.settimeout(0.2)
        while not self.stop.is_set():
            try:
                raw, _ = self.lsock.accept()
            except OSError:
                continue
            threading.Thread(target=self._one, args=(raw,), daemon=True).start()

    def _one(self, raw):
        try:
            raw.settimeout(15)
            with self.ctx.wrap_socket(raw, server_side=True) as conn:
                req = b""
                while b"\r\n\r\n" not in req:
                    chunk = conn.recv(4096)
                    if not chunk:
                        return
                    req += chunk
                self.requests.append(req)
                self.respond(conn, req)
        except OSError:
            pass

    def close(self):
        self.stop.set()
        self.lsock.close()


@pytest.fixture
def serve(pki):
    servers = []

    def make(respond, *, instance="scope.test", cafile=True, resolver=None, clock=time.monotonic):
        srv = TLSServer(pki, respond)
        servers.append(srv)
        dialled = []

        def connector(family, sockaddr, timeout):
            dialled.append(sockaddr)
            return socket.create_connection(("127.0.0.1", srv.port), timeout=timeout)

        cs = CoreScope(instance, clock=clock, resolver=resolver or _gai(PUBLIC),
                       connector=connector, test_cafile=str(pki / "ca.pem") if cafile else None)
        return cs, srv, dialled

    yield make
    for s in servers:
        s.close()


def reply(body: bytes | str = b"{}", *, status="200 OK", ctype="application/json",
          extra: str = "", length: int | None = None):
    body = body.encode() if isinstance(body, str) else body

    def respond(conn, _req):
        head = f"HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\n{extra}"
        head += f"Content-Length: {len(body) if length is None else length}\r\n\r\n"
        conn.sendall(head.encode() + body)
    return respond


def fetch(cs, kind="health", key=KEY, bucket="review"):
    return asyncio.run(cs.fetch(kind, key, bucket=bucket))


def category(cs, kind="health", key=KEY, bucket="review"):
    with pytest.raises(CoreScopeError) as e:
        fetch(cs, kind, key, bucket)
    return e.value.category


# --- C2/C3/C7: the request --------------------------------------------------------------------

def test_fetch_connects_to_vetted_address_and_sends_only_these_headers(serve):
    cs, srv, dialled = serve(reply('{"observers": []}'))
    assert fetch(cs) == {"observers": []}
    assert dialled == [(PUBLIC, 443)]
    assert cs._resolver.calls == [("scope.test.", 443, socket.SOCK_STREAM)]
    lines = srv.requests[0].decode().split("\r\n")
    assert lines[0] == f"GET /api/nodes/{KEY}/health HTTP/1.1"
    ua = "openhop-advisor/" + ".".join(corescope.__version__.split("-")[0].split(".")[:2])
    assert lines[1:-2] == ["Host: scope.test", "Accept-Encoding: identity",
                           "Accept: application/json", f"User-Agent: {ua}", "Connection: close"]
    assert re.fullmatch(r"openhop-advisor/\d+\.\d+", ua)


def test_one_private_address_refuses_the_call(serve):
    cs, _srv, dialled = serve(reply(), resolver=_gai(PUBLIC, "10.0.0.1"))
    assert category(cs) == "not_public"
    assert dialled == []


def test_ipv6_mapped_loopback_refused(serve):
    cs, _srv, dialled = serve(reply(), resolver=_gai("::ffff:127.0.0.1"))
    assert category(cs) == "not_public" and dialled == []


def test_dns_failure(serve):
    def resolver(*a, **kw):
        raise socket.gaierror(socket.EAI_NONAME, "no such host")
    cs, _srv, dialled = serve(reply(), resolver=resolver)
    assert category(cs) == "connect" and dialled == []


def test_404_is_none(serve):
    cs, _srv, _ = serve(reply('{"error": "Not found"}', status="404 Not Found"))
    assert fetch(cs) is None


@pytest.mark.parametrize("respond,cat", [
    (reply("", status="302 Found", extra="Location: https://127.0.0.1/\r\n"), "not_corescope"),
    (reply("{}", status="500 Internal Server Error"), "server_error"),
    (reply("<html></html>", status="502 Bad Gateway", ctype="text/html"), "server_error"),
    (reply("", status="503 Service Unavailable"), "server_error"),
    (reply("{}", status="599 Odd"), "server_error"),
    (reply("{}", status="429 Too Many Requests"), "not_corescope"),
    (reply("{}", status="600 Odd"), "not_corescope"),
    (reply("{}", status="499 Odd"), "not_corescope"),
    (reply(b"\x1f\x8b", extra="Content-Encoding: gzip\r\n"), "not_corescope"),
    (reply("<html></html>", ctype="text/html"), "not_corescope"),
    (reply("{}", ctype="application/jsonp"), "not_corescope"),
    (reply("[" * 100000), "not_corescope"),
    (reply('{"a": NaN}'), "not_corescope"),
    (reply('{"a": 1e999}'), "not_corescope"),
    (reply('{"a": -Infinity}'), "not_corescope"),
    (reply("[1, 2]"), "not_corescope"),
    (reply(b'{"a": "\xff"}'), "not_corescope"),
    (reply("{", length=1), "not_corescope"),
    (reply("{}", length=2 << 20), "too_large"),
    (reply(b'{"a": "' + b"x" * (2 << 20) + b'"}'), "too_large"),
])
def test_bad_answers(serve, respond, cat):
    cs, _srv, _ = serve(respond)
    assert category(cs) == cat


def test_chunked_body_over_cap_is_too_large(serve):
    def respond(conn, _req):
        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                     b"Transfer-Encoding: chunked\r\n\r\n")
        piece = b"x" * 65536
        for _ in range(20):
            conn.sendall(b"%x\r\n" % len(piece) + piece + b"\r\n")
        conn.sendall(b"0\r\n\r\n")
    cs, _srv, _ = serve(respond)
    assert category(cs) == "too_large"


def test_wrong_hostname_is_tls(serve):
    cs, _srv, _ = serve(reply(), instance="other.test")
    assert category(cs) == "tls"


def test_untrusted_certificate_is_tls(serve):
    cs, _srv, _ = serve(reply(), cafile=False)
    assert category(cs) == "tls"


# --- C4: the deadline -------------------------------------------------------------------------

def test_dripping_server_times_out_within_9s(serve):
    def respond(conn, _req):
        for b in b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 99\r\n':
            conn.sendall(bytes([b]))
            time.sleep(0.25)
    cs, _srv, _ = serve(respond)
    t0 = time.monotonic()
    assert category(cs) == "timeout"
    assert corescope.CORESCOPE_TIMEOUT_S - 0.5 < time.monotonic() - t0 < 9.0


def test_hung_dns_is_abandoned_and_never_connects(serve, monkeypatch):
    monkeypatch.setattr(corescope, "CORESCOPE_TIMEOUT_S", 1.0)
    release = threading.Event()

    def resolver(host, port, type=0, **kw):
        release.wait(20)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (PUBLIC, port))]
    cs, _srv, dialled = serve(reply(), resolver=resolver)
    t0 = time.monotonic()
    assert category(cs) == "timeout"
    # the abandoned thread still holds the in-flight lock: the next call waits only until
    # its own deadline
    assert category(cs, "reach") == "timeout"
    assert time.monotonic() - t0 < 2 * (1.0 + corescope._GRACE_S) + 0.5
    release.set()
    deadline = time.monotonic() + 5
    while corescope._INFLIGHT.locked() and time.monotonic() < deadline:
        time.sleep(0.02)
    assert not corescope._INFLIGHT.locked()
    assert dialled == []        # the abandoned call stopped before connecting


def test_silent_tls_handshake_times_out(monkeypatch):
    monkeypatch.setattr(corescope, "CORESCOPE_TIMEOUT_S", 1.0)
    lsock = socket.create_server(("127.0.0.1", 0))      # accepts TCP, never speaks TLS
    port = lsock.getsockname()[1]
    cs = CoreScope("scope.test", resolver=_gai(PUBLIC),
                   connector=lambda f, a, t: socket.create_connection(("127.0.0.1", port), 30))
    try:
        t0 = time.monotonic()
        assert category(cs) == "timeout"
        assert time.monotonic() - t0 < 1.0 + corescope._GRACE_S + 0.3
    finally:
        lsock.close()


# --- C6: budgets and cache --------------------------------------------------------------------

class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def offline(clock):
    """A client whose network call is replaced by a counter (budget and cache logic only)."""
    cs = CoreScope("scope.txme.sh", clock=clock)
    cs.paths = []

    async def call(path):
        cs.paths.append(path)
        return {"path": path}
    cs._call = call
    return cs


def test_one_call_over_the_review_budget_is_refused():
    per = corescope.CORESCOPE_PER_REVIEW
    cs = offline(Clock())
    for i in range(per):
        fetch(cs, "health", f"{i:064x}")
    assert cs.budget_left("review") == 0
    assert category(cs, "clock_skew") == "budget"
    assert fetch(cs, "health", f"{0:064x}") == {"path": path_for("health", f"{0:064x}")}  # cached
    cs.begin_review()
    assert cs.budget_left("review") == per
    assert len(cs.paths) == per


def test_thirty_review_calls_per_hour():
    clock = Clock()
    cs = offline(clock)
    keys = [f"{i:064x}" for i in range(40)]
    for i in range(30):
        if i % 6 == 0:
            cs.begin_review()
        fetch(cs, "health", keys[i])
    cs.begin_review()
    assert category(cs, "health", keys[30]) == "budget"
    clock.t += 3600
    fetch(cs, "health", keys[31])


def test_test_button_once_per_10s_and_10_per_hour():
    clock = Clock()
    cs = offline(clock)

    async def call(path):
        cs.paths.append(path)
        return {"totalNodes": 1234}
    cs._call = call
    assert asyncio.run(cs.test()) == {"ok": True, "nodes": 1234}
    with pytest.raises(CoreScopeError) as e:
        asyncio.run(cs.test())
    assert e.value.category == "budget"
    for _ in range(9):
        clock.t += 10
        asyncio.run(cs.test())
    clock.t += 10
    assert cs.budget_left("test") == 0
    assert cs.paths == ["/api/stats"] * 10


def test_budget_is_shared_by_every_client_that_gets_it():
    """C6: the hourly budgets live in one CoreScopeBudget, so a new client (another instance,
    or the same one after a toggle) doesn't start a fresh hour."""
    clock = Clock()
    budget = CoreScopeBudget(clock=clock)
    tests = 0
    for instance in ["scope.txme.sh", "analyzer.meshtexas.org"] * 5:
        cs = CoreScope(instance, clock=clock, budget=budget)
        assert cs.budget is budget

        async def call(path):
            return {"totalNodes": 1}
        cs._call = call
        asyncio.run(cs.test())
        tests += 1
        clock.t += 10
    assert tests == 10
    cs = CoreScope("scope.txme.sh", clock=clock, budget=budget)
    with pytest.raises(CoreScopeError) as e:
        asyncio.run(cs.test())
    assert e.value.category == "budget"
    # the per-review count is the client's (the review's), the hourly one the budget's
    a, b = offline(clock), offline(clock)
    a.budget = b.budget = budget
    per = corescope.CORESCOPE_PER_REVIEW
    for i in range(per):
        fetch(a, "health", f"{i:064x}")
    assert a.budget_left("review") == 0 and b.budget_left("review") == per
    assert len(budget.stamps()["review"]) == per


def test_budget_stamps_round_trip_and_are_vetted():
    clock = Clock()
    saved = []
    budget = CoreScopeBudget(clock=clock, on_charge=lambda: saved.append(budget.stamps()))
    budget.charge("review", 0)
    clock.t += 10
    budget.charge("test")
    assert saved[-1] == {"review": [1000.0], "test": [1010.0]}
    again = CoreScopeBudget(clock=clock, stamps=saved[-1])
    assert again.left("test") == 0                      # within 10 s of the last Test
    clock.t += 10
    per = corescope.CORESCOPE_PER_REVIEW
    assert again.left("test") == 9 and again.left("review", 0) == per
    assert again.left("review", per) == 0 and again.left("review", per - 1) == 1
    junk = {"review": [1015.0, "x", True, None, float("nan"), float("inf"), 10**400, -1,
                       1015.0 - 3600 * 2, 1015.0 + 3600 * 2], "test": "nope", "other": [1.0]}
    assert CoreScopeBudget(clock=clock, stamps=junk).stamps() == {"review": [1015.0],
                                                                  "test": []}
    assert CoreScopeBudget(clock=clock, stamps=[1, 2]).stamps() == {"review": [], "test": []}
    big = CoreScopeBudget(clock=clock, stamps={"review": [1015.0] * 500})
    assert len(big.stamps()["review"]) == corescope.CORESCOPE_GLOBAL_PER_HOUR


def test_budget_survives_the_clock_going_back():
    clock = Clock()
    budget = CoreScopeBudget(clock=clock)
    budget.charge("test")
    clock.t -= 5                                        # a stamp now 5 s in the future
    assert budget.left("test") == 0
    clock.t -= 1800
    assert budget.left("test") == 9                     # still counted against the hour
    clock.t -= 7200
    assert budget.left("test") == 10                    # an hour away: dropped


def test_numbers_too_big_for_a_float_are_dropped():
    assert corescope._num(10**400, -1e300, 1e300) is None
    assert corescope._ts(10**400) is None
    ctx = to_context("scope.txme.sh", {"clock_skew": {"medianSkewSec": 10**400,
                                                      "driftPerDaySec": 2}})
    assert ctx["clock"] == {"median_skew_s": None, "drift_s_per_day": 2.0}


def test_test_reports_nodes_only_when_sane():
    cs = offline(Clock())

    async def call(path):
        return {"totalNodes": "lots"}
    cs._call = call
    assert asyncio.run(cs.test()) == {"ok": True, "nodes": None}


def test_cache_ten_minutes_and_clear():
    clock = Clock()
    cs = offline(clock)
    fetch(cs)
    clock.t += 599
    fetch(cs)
    assert len(cs.paths) == 1
    cs.clear_cache()
    fetch(cs)
    assert len(cs.paths) == 2
    clock.t += 601
    fetch(cs)
    assert len(cs.paths) == 3


def test_404_is_cached():
    cs = offline(Clock())

    async def call(path):
        cs.paths.append(path)
    cs._call = call
    assert fetch(cs) is None and fetch(cs) is None
    assert len(cs.paths) == 1


def test_fetch_rejects_misuse():
    cs = offline(Clock())
    for kind, key, bucket in [("stats", None, "review"), ("health", "abc", "review"),
                              ("health", KEY, "other"), ("../x", KEY, "review")]:
        with pytest.raises(ValueError):
            fetch(cs, kind, key, bucket)
    assert cs.paths == [] and cs.budget_left("review") == corescope.CORESCOPE_PER_REVIEW


# --- C3: static check -------------------------------------------------------------------------

def test_source_has_no_insecure_constructs():
    src = (Path(corescope.__file__)).read_text()
    assert not re.search(r"urllib\.request|set_tunnel|verify_mode *= *ssl\.CERT_NONE|"
                         r"check_hostname *= *False|_create_unverified_context|"
                         r"\.connect\(\(self\.instance|create_connection", src)


# --- to_context ---------------------------------------------------------------------------------

def _fixtures():
    return {p.stem: json.loads(p.read_text()) for p in FIXTURES.glob("*.json")}


def test_to_context_from_recorded_shapes():
    ctx = to_context("scope.txme.sh", _fixtures())
    assert ctx["instance"] == "scope.txme.sh"
    assert ctx["observers"] == [
        {"prefix": "ab12cd34ef56", "name": "North Obs", "snr_db": 7.25},
        {"prefix": "0011aabbccdd", "name": "South Obs", "snr_db": -3.5}]
    assert ctx["neighbours"] == [
        {"prefix": "ab12cd34ef56", "name": "North Obs", "count": 55, "avg_snr_db": 6.5,
         "distance_km": 14.2},
        {"prefix": "0011aabbccdd", "name": "South Obs", "count": 9, "avg_snr_db": None,
         "distance_km": None}]
    assert ctx["links"] == {"bidirectional": 2, "total": 3}
    # Only North Obs has recent/earlier medians; the real Liberty Hill row (nulls) doesn't.
    assert ctx["heard_trend"] == {"recent_median_snr_db": 4.0, "earlier_median_snr_db": 8.0,
                                  "count": 30}
    # heard_by: every row with a hex id and a median SNR (no SNR and "c0ffee" are dropped)
    assert ctx["heard_by"] == [
        {"prefix": "a9cded6a7826", "name": "Liberty Hill - txme.sh", "count": 6009,
         "median_snr_db": 12.0},
        {"prefix": "ab12cd34ef56", "name": "North Obs", "count": 30, "median_snr_db": 6.0}]
    def utc(s):
        return float(calendar.timegm(time.strptime(s, "%Y-%m-%dT%H:%M:%S")))

    assert ctx["noise_history"] == [{"t": utc("2026-12-15T07:00:00"), "dbm": -110.0},
                                    {"t": utc("2026-12-15T09:00:00"), "dbm": -112.5}]
    assert ctx["battery"] == [{"t": utc("2026-12-14T02:00:00"), "mv": 3950.0},
                              {"t": utc("2026-12-15T02:00:00"), "mv": 3900.0}]
    assert ctx["clock"] == {"median_skew_s": 11.0, "drift_s_per_day": 75.5}
    assert ctx["relay"] == {"count_24h": 88, "observers": 9}


def test_timestamps():
    ts = corescope._ts
    assert ts("1970-01-02T00:00:00Z") == 86400.0
    assert ts("1970-01-02 00:00:00") == 86400.0
    assert ts("1970-01-02T01:00:00+01:00") == 86400.0
    assert ts("1970-01-02T00:00:00.5Z") == 86400.5
    for bad in ("2026-13-01T00:00:00Z", "yesterday", "1970-01-01T00:00:00Z", None, True, -5):
        assert ts(bad) is None


def test_to_context_everything_missing():
    ctx = to_context("scope.txme.sh", {})
    assert ctx == {"instance": "scope.txme.sh", "observers": None, "neighbours": None,
                   "links": None, "heard_trend": None, "noise_history": None, "battery": None,
                   "clock": None, "relay": None, "heard_by": None}
    assert to_context("scope.txme.sh", {k: None for k in corescope.CORESCOPE_PATHS}) == ctx


def test_to_context_hostile_values():
    bidi = "‮Evil​ " + "x" * 500
    rows = [{"observer_id": f"{i:064x}", "observer_name": bidi, "avgSnr": 5} for i in range(1000)]
    raw = {
        "health": {"observers": rows + [{"observer_id": KEY, "avgSnr": 1e300},
                                       {"observer_id": KEY, "avgSnr": True},
                                       {"observer_id": KEY, "avgSnr": "5"}],
                   "relayObserverCount": -1},
        "neighbors": {"neighbors": [{"pubkey": "../" + KEY, "count": 5},
                                    {"pubkey": KEY, "count": True, "avg_snr": 99,
                                     "distance_km": -1, "name": 7}, "junk", None, 5]},
        "reach": {"links": "many"},
        "analytics": {"heardBy": [{"recentMedianSnr": 1, "earlierMedianSnr": 2,
                                   "count": 10**12}]
                      + [{"observer_id": f"{i:064X}", "observer_name": bidi, "count": True,
                          "medianSnr": 3} for i in range(300)]
                      + [{"observer_id": "zz" * 32, "medianSnr": 1},
                         {"observer_id": KEY, "medianSnr": 41},
                         {"observer_id": KEY, "medianSnr": "5"},
                         {"observer_id": KEY, "medianSnr": float("nan")}]},
        "observer_metrics": {"metrics": [{"timestamp": f"2026-12-{1 + i % 28:02d}T00:00:00Z",
                                          "noise_floor": -100 - i % 20} for i in range(1000)]
                            + [{"timestamp": "2026-12-15T00:00:00Z", "noise_floor": 5}]},
        "battery": {"samples": [{"timestamp": "2026-12-14T00:00:00Z", "battery_mv": 25000},
                                {"timestamp": "bad", "battery_mv": 3900}]},
        "clock_skew": {"medianSkewSec": "11", "driftPerDaySec": 1e20},
        "node": {"node": ["not", "a", "dict"]},
    }
    ctx = to_context("scope.txme.sh", raw)
    assert len(ctx["observers"]) == 200
    assert all(o["name"].startswith("Evil") and "\u202e" not in o["name"]
               and len(o["name"]) <= 32 for o in ctx["observers"])
    assert ctx["neighbours"] == [{"prefix": KEY[:12], "name": None, "count": 0,
                                  "avg_snr_db": None, "distance_km": None}]
    assert ctx["links"] is None
    assert ctx["heard_trend"]["count"] == 0
    assert len(ctx["heard_by"]) == 200
    assert all(r["count"] == 0 and r["median_snr_db"] == 3.0 and len(r["name"]) <= 32
               and "\u202e" not in r["name"] and re.fullmatch("[0-9a-f]{12}", r["prefix"])
               for r in ctx["heard_by"])
    assert len(ctx["noise_history"]) == 400
    assert all(-160 <= p["dbm"] <= 0 and p["t"] > 0 for p in ctx["noise_history"])
    assert ctx["battery"] is None and ctx["clock"] is None and ctx["relay"] is None
    assert to_context("scope.txme.sh", {"health": [1, 2], "reach": "x"})["observers"] is None


def test_heard_by_needs_a_list():
    for bad in ({"a": 1}, "x", None, 5):
        assert to_context("scope.txme.sh", {"analytics": {"heardBy": bad}})["heard_by"] is None
    ctx = to_context("scope.txme.sh", {"analytics": {"heardBy": []}})
    assert ctx["heard_by"] == [] and ctx["heard_trend"] is None


def test_describe_heard_by():
    ctx = to_context("scope.txme.sh", _fixtures())
    assert describe_heard_by(ctx) == "heard by 2 observers, median +9 dB, 6039 packets"
    one = dict(ctx, heard_by=ctx["heard_by"][:1])
    assert describe_heard_by(one) == "heard by 1 observer, median +12 dB, 6009 packets"
    rows = [{"prefix": "a" * 12, "name": "x", "count": 1, "median_snr_db": -2.5},
            {"prefix": "b" * 12, "name": "y", "count": 0, "median_snr_db": "bad"}]
    assert describe_heard_by(dict(ctx, heard_by=rows)) == \
        "heard by 1 observer, median -2.5 dB, 1 packet"
    assert describe_heard_by(dict(ctx, heard_by=[{"median_snr_db": 0.0, "count": 2}])) == \
        "heard by 1 observer, median 0 dB, 2 packets"
    for empty in (None, [], [{"median_snr_db": None}], "x"):
        assert describe_heard_by(dict(ctx, heard_by=empty)) is None
    assert describe_heard_by(to_context("scope.txme.sh", {})) is None
    # neutral text: no remote names ever
    assert "Liberty" not in describe_heard_by(ctx) and "North" not in describe_heard_by(ctx)


def test_to_context_never_raises_on_random_shapes():
    import random
    rnd = random.Random(7)
    atoms = [None, True, 0, -1, 1e308, -1e308, "", "x" * 300, "‮", [], {}, KEY]

    def junk(depth=0):
        r = rnd.random()
        if depth > 3 or r < 0.4:
            return rnd.choice(atoms)
        if r < 0.7:
            return [junk(depth + 1) for _ in range(rnd.randint(0, 4))]
        keys = ["observers", "neighbors", "links", "heardBy", "metrics", "samples", "node",
                "observer_id", "avgSnr", "pubkey", "timestamp", "noise_floor", "battery_mv",
                "recentMedianSnr", "earlierMedianSnr", "count", "bidir", "medianSkewSec",
                "medianSnr", "observer_name"]
        return {rnd.choice(keys): junk(depth + 1) for _ in range(rnd.randint(0, 5))}

    for _ in range(500):
        raw = {k: junk() for k in corescope.CORESCOPE_PATHS}
        ctx = to_context("scope.txme.sh", raw)
        json.dumps(ctx, allow_nan=False)
        assert describe_heard_by(ctx) is None or describe_heard_by(ctx).startswith("heard by")
