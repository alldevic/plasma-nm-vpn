# IPv6 through the tunnel (8.6): the proxy protocols when the profile opts in (ipv6), AmneziaWG by its fields;
# NM's Ip6Config, the proxies' ULA, IPv6 DNS, the reconnect cycle and the cleanup. The bench "internet" is not
# reachable past the tunnel, so an answer from it came through the tunnel.
import re

import pytest

from conftest import sh
from helpers import core_pid, cursor, fetch, journal, no_traces, ok, run_dir_exists, tun, units, wait_for
from test_32_network import connect, hy2
from test_40_awg import CLIENT6, awg
from test_50_xray import names, vless  # noqa: F401
from test_60_killswitch import daemon_of, succeeded

PROTOCOLS = ["hysteria2", "vless", "amneziawg"]
SERVERS = ("198.51.100.1", "2001:db8:100::1")
INTERNET6 = "2001:db8:113::1"
DNS = f"203.0.113.1, {INTERNET6}"


def make(protocol, name, ipv6=True, dns=None, **fields):
    """A bench profile with IPv6 through the tunnel, or one of 0.1.0 (ipv6=False: IPv4 DNS, no IPv6 fields)."""
    dns = dns or (DNS if ipv6 else "203.0.113.1")
    if protocol == "hysteria2":
        return hy2(name, data={**({"ipv6": "yes"} if ipv6 else {}), **{k.replace("_", "-"): v for k, v in fields.items()}},
                   dns=dns)
    if protocol == "vless":
        return vless(name, dns=dns, **({"ipv6": "yes"} if ipv6 else {}), **fields)
    six = {"address": "100.64.0.2/24, 2001:db8:64::2/128", "allowed_ips": "0.0.0.0/0, ::/0"} if ipv6 else \
        {"allowed_ips": "0.0.0.0/0"}
    return awg(name, dns=dns, **{**six, **fields})


def default6(uuid):
    return f"dev {tun(uuid)}" in sh("ip -6 route show default")


def works6():
    return "pnv stand: internet" in fetch(f"http://[{INTERNET6}]/", timeout=10)


def dns6():
    return INTERNET6 in sh(f"dig +short +tries=2 +time=3 @{INTERNET6} stand.test AAAA", check=False)


def global6(uuid):
    return sh(f"ip -6 -o addr show dev {tun(uuid)} scope global")


def up(name):
    """Connected and past the first liveness check, so that a core crash then means a reconnect."""
    since = cursor()
    assert connect(name, wait=40).returncode == 0
    assert succeeded(since, sh(f"nmcli -g connection.uuid connection show {name}").strip())
    return journal(since, "GLIB_DOMAIN=plasma-nm-vpn")


@pytest.mark.parametrize("protocol", PROTOCOLS)
def test_ipv6_through_the_tunnel(names, protocol):
    names.append("pnv-6-up")
    uuid = make(protocol, "pnv-6-up")
    log = up("pnv-6-up")
    assert "Config, Ip4Config and Ip6Config sent" in log
    assert wait_for(lambda: default6(uuid), timeout=10)
    assert works6() and dns6()
    assert INTERNET6 in sh("nmcli -g IP6.DNS connection show pnv-6-up").replace("\\", "")
    if protocol == "amneziawg":
        assert "2001:db8:64::2/128" in global6(uuid)
    else:
        assert re.search(r"inet6 fd[0-9a-f]{2}:[0-9a-f:]+::1/64", global6(uuid))
        assert ok(f"test -f /run/plasma-nm-vpn/{uuid}/subnet6")
    # IPv4 as before.
    assert "pnv stand: internet" in fetch("http://203.0.113.1/")


@pytest.mark.parametrize("protocol", PROTOCOLS)
def test_ipv6_off_as_before(names, protocol):
    names.append("pnv-6-off")
    uuid = make(protocol, "pnv-6-off", ipv6=False)
    log = up("pnv-6-off")
    assert "Config and Ip4Config sent" in log and "Ip6Config sent" not in log and "TUN IPv6 address" not in log
    assert not global6(uuid).strip() and not default6(uuid)
    assert not ok(f"test -e /run/plasma-nm-vpn/{uuid}/subnet6")
    assert not works6()


def test_awg_over_an_ipv6_endpoint(names):
    names.append("pnv-6-ep6")
    uuid = make("amneziawg", "pnv-6-ep6", client=CLIENT6, server="2001:db8:100::1",
                address="100.64.0.3/24, 2001:db8:64::3/128")
    up("pnv-6-ep6")
    assert wait_for(lambda: default6(uuid), timeout=10)
    assert works6()


def test_ipv6_method_other_than_auto(names):
    names.append("pnv-6-ign")
    uuid = make("hysteria2", "pnv-6-ign")
    sh("nmcli connection modify pnv-6-ign ipv6.method ignore")
    log = up("pnv-6-ign")
    assert "ipv6.method is ignore" in log and "Ip6Config sent" not in log
    assert not default6(uuid) and not works6()


def test_never_default_passes_no_ipv6_dns(names):
    names.append("pnv-6-nd")
    uuid = make("vless", "pnv-6-nd")
    sh("nmcli connection modify pnv-6-nd ipv4.never-default yes")
    log = up("pnv-6-nd")
    assert "the IPv6 DNS servers are not passed" in log
    assert not default6(uuid)
    assert INTERNET6 not in sh("nmcli -g IP6.DNS connection show pnv-6-nd").replace("\\", "")


@pytest.mark.parametrize("protocol", PROTOCOLS)
def test_ipv6_after_a_core_crash(names, protocol):
    """sing-box leaves an `oif <tun>` IPv6 rule when killed, which would fail its next start (8.3)."""
    names.append("pnv-6-crash")
    uuid = make(protocol, "pnv-6-crash")
    up("pnv-6-crash")
    for _ in range(2):
        since = cursor()
        sh(f"kill -9 {core_pid(uuid)}")
        assert wait_for(lambda: f"[{uuid}] reconnected" in journal(since, "GLIB_DOMAIN=plasma-nm-vpn"), timeout=60)
        assert wait_for(lambda: default6(uuid), timeout=10) and works6()
    assert sh("ip -6 rule").count(f"oif {tun(uuid)}") == (1 if protocol == "hysteria2" else 0)


@pytest.mark.parametrize("protocol", PROTOCOLS)
def test_nothing_of_ipv6_left(names, protocol):
    names.append("pnv-6-clean")
    uuid = make(protocol, "pnv-6-clean")
    up("pnv-6-clean")
    sh("nmcli connection down pnv-6-clean")
    assert no_traces(uuid, server_ips=SERVERS) == []
    up("pnv-6-clean")
    sh(f"kill -9 {daemon_of(uuid)}")
    assert wait_for(lambda: not units(uuid), timeout=30)
    assert no_traces(uuid, server_ips=SERVERS) == []
    assert not run_dir_exists(uuid)
