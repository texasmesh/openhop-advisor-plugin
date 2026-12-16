"""Audit additions (1.0.0 readiness): C1/C2 vetting properties that the example-based tests in
test_corescope.py only sample: every embedding of a private IPv4 in IPv6, and a seeded fuzz of
canonical_instance."""

import ipaddress
import random
import string

import pytest

from advisor.corescope import CoreScopeError, canonical_instance, is_public, path_for


@pytest.mark.parametrize("text", [
    "::a00:1", "::ffff:a00:1", "::ffff:0:a00:1", "64:ff9b::a00:1", "64:ff9b:1::a00:1",
    "2002:a00:1::", "2002:c0a8:1::", "2002:7f00:1::", "2002:a9fe:1::", "2002:6440:1::",
    "2001:0:4136:e378:8000:63bf:3fff:fdd2",                 # Teredo
    "2001:db8::1", "2001:10::1", "3fff::1", "5f00::1", "fec0::1", "100::1", "2001::1",
    "::", "::1", "ff02::1", "ff0e::1", "fd00::1", "fe80::1%1", "::ffff:0:0",
    "0.0.0.0", "0.1.2.3", "10.255.255.255", "100.64.0.0", "100.127.255.255", "127.255.255.254",
    "169.254.169.254", "172.16.0.1", "172.31.255.255", "192.0.0.1", "192.0.2.1", "192.168.0.1",
    "198.18.0.1", "198.19.255.255", "198.51.100.1", "203.0.113.1", "224.0.0.1", "239.255.255.250",
    "240.0.0.1", "255.255.255.255", "192.0.0.9",
])
def test_nothing_private_or_special_is_public_however_it_is_written(text):
    assert is_public(ipaddress.ip_address(text.split("%")[0])) is False


@pytest.mark.parametrize("text", ["8.8.8.8", "1.1.1.1", "93.184.216.34", "2001:4860:4860::8888",
                                  "2606:4700::1111", "11.0.0.1", "172.15.255.255", "172.32.0.1",
                                  "100.63.255.255", "100.128.0.0", "198.17.255.255",
                                  "198.20.0.0", "223.255.255.255"])
def test_ordinary_public_addresses_are_public(text):
    assert is_public(ipaddress.ip_address(text)) is True


def test_every_private_ipv4_boundary_is_refused_in_every_embedding():
    nets = ["10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
            "192.168.0.0/16", "198.18.0.0/15"]
    for net in map(ipaddress.ip_network, nets):
        for v4 in (net[0], net[1], net[2], net[-2], net[-1]):
            h = "%08x" % int(v4)
            for wrapper in ("::ffff:%s:%s", "::%s:%s", "64:ff9b::%s:%s", "::ffff:0:%s:%s",
                            "64:ff9b:1::%s:%s"):
                v6 = ipaddress.ip_address(wrapper % (h[:4], h[4:]))
                assert is_public(v6) is False, (str(v4), str(v6))
            assert is_public(ipaddress.ip_address("2002:%s:%s::" % (h[:4], h[4:]))) is False
            assert is_public(v4) is False


_ALPHABET = string.ascii_letters + string.digits + "-._:/@?#%[]\\ \téо١"


def test_canonical_instance_fuzz_only_ever_raises_the_category_and_accepts_only_clean_hosts():
    rng = random.Random(1337)
    accepted = 0
    for _ in range(20000):
        n = rng.randrange(0, 40)
        body = "".join(rng.choice(_ALPHABET) for _ in range(n))
        prefix = rng.choice(["https://", "https://", "HTTPS://", "http://", ""])
        suffix = rng.choice(["", "", "/", ":443", ":443/", ".", ":80", "//"])
        url = prefix + body + suffix
        try:
            host = canonical_instance(url)
        except CoreScopeError as exc:
            assert exc.category == "invalid_url"
            continue
        accepted += 1
        assert host == host.lower() and host.isascii() and "." in host and len(host) <= 253
        assert not host.endswith(".") and not host.replace(".", "").replace("-", "").isdigit()
        assert all(c in string.ascii_lowercase + string.digits + "-." for c in host)
        assert canonical_instance("https://" + host) == host          # a fixpoint
        for bad in ("localhost", "127.", "local", "internal"):
            assert not host.endswith("." + bad) and host != bad
        assert not host.split(".")[-1].isdigit()
    # the fuzz does reach valid hosts
    assert accepted > 0


@pytest.mark.parametrize("url", ["https://scope.txme.sh:0443", "https://scope.txme.sh:443:443",
                                 "https://.scope.txme.sh", "https://scope.txme.sh/ ",
                                 "https://scope.txme.sh/.", "https://scope._tcp.example.com",
                                 "https://a_b.example.com", "https://example.com:+443",
                                 "https://ex\x00ample.com", "https://1.2.3", "https://0x7f.0.0.1",
                                 "https://010.1.1.1", "https://sc\tope.com",
                                 "https://scope.txme.sh/\x00", "https://exa%6dple.com",
                                 "https://example.com..", "https://x.local", "https://x.internal"])
def test_more_urls_that_must_not_become_instances(url):
    with pytest.raises(CoreScopeError):
        canonical_instance(url)


@pytest.mark.parametrize("key", ["A" * 64, "g" * 64, "a" * 63, "a" * 65, "a" * 64 + "\n",
                                 "../" + "a" * 61, "a" * 32 + "/" + "a" * 31, "", None, 5])
def test_paths_refuse_anything_but_64_lowercase_hex(key):
    for kind in ("health", "reach", "neighbors", "analytics", "observer_metrics", "battery",
                 "clock_skew", "node"):
        try:
            path_for(kind, key)
        except ValueError:
            continue
        pytest.fail("path_for accepted %r" % (key,))
