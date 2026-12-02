# IPv6 leak protection (8.7): with IPv6 through the tunnel nothing else leaves over IPv6; the guard and the kill
# switch hold for IPv6; unique local addresses are local networks. Driven over vsock like 5.6. With IPv6 off, the
# captures of test_33, test_41 and test_50 cover the three protocols.
import subprocess
import time

import pytest

from conftest import sh
from helpers import ND_MLD, core_pid, cursor, daemon_timers, fetch, journal, ok, units, wait_for
from test_55_ipv6 import INTERNET6, default6, works6
from test_60_killswitch import (PROTOCOLS, capture, captured, connect, daemon_of, entry, kill_switch, make6,  # noqa: F401
                                names, succeeded)
from test_70_blocks import dead_server, gave_up  # noqa: F401

pytestmark = pytest.mark.test_build

SERVER6 = "2001:db8:100::1"
LAN6 = "fd77::1"
GATEWAY6 = "2001:db8:1::1"
# DNS past the tunnel, and IPv6 on the parent that is neither the core's own to the server, nor ND or MLD, nor
# link-local or multicast.
LEAK6 = (f"(port 53 or port 853) or (ip6 and not host {SERVER6} and not {ND_MLD} and not ip6 net fe80::/10 and "
         "not ip6 net ff00::/8")


def up(protocol, name, **fields):
    uuid = make6(protocol, name, **fields)
    since = cursor()
    assert connect(name).returncode == 0 and succeeded(since, uuid)
    assert wait_for(lambda: default6(uuid), timeout=10)
    return uuid


def router_link_local():
    out = sh("ip netns exec stand ip -6 -o addr show dev stand-srv scope link")
    return out.split()[3].split("/")[0]


def tries():
    """What an application might send past the tunnel: the on-link global gateway, the ISP's IPv6 DNS, a DNS
    server on the router's link-local address."""
    subprocess.run(f"ping -6 -c1 -W2 {GATEWAY6}; dig +tries=1 +time=2 @{GATEWAY6} stand.test; "
                   f"dig +tries=1 +time=2 @{router_link_local()}%stand-cli stand.test", shell=True,
                   capture_output=True)


@pytest.mark.parametrize("protocol", PROTOCOLS + ["tuic", "anytls", "shadowtls"])
def test_nothing_leaks_with_ipv6(names, protocol):
    names.append("pnv-l6-leak")
    up(protocol, "pnv-l6-leak", kill_switch="no")
    cap = capture(LEAK6)
    time.sleep(1)
    assert works6() and "pnv stand: internet" in fetch("http://203.0.113.1/")
    assert ok(f"ping -6 -c1 -W3 {INTERNET6}")
    tries()
    assert not ok(f"ping -6 -c1 -W2 {GATEWAY6}")
    assert captured(cap) == []


def test_routes_past_the_tunnel_are_rejected(names):
    """A more specific route via the parent, as a router advertisement would install, does not take IPv6 past the
    tunnel: the guard rejects it at once."""
    names.append("pnv-l6-ra")
    up("hysteria2", "pnv-l6-ra", kill_switch="no")
    sh(f"ip -6 route add {INTERNET6.rsplit(':', 2)[0]}::/64 via {GATEWAY6} dev stand-cli metric 1")
    try:
        cap = capture(LEAK6)
        time.sleep(1)
        start = time.monotonic()
        assert not ok(f"curl -s -6 -m 5 http://[{INTERNET6}]/")
        assert time.monotonic() - start < 3, "not rejected at once"
        assert captured(cap) == []
    finally:
        sh(f"ip -6 route del {INTERNET6.rsplit(':', 2)[0]}::/64 via {GATEWAY6} dev stand-cli", check=False)


def test_unique_local_is_lan_dns_is_not(names):
    names.append("pnv-l6-ula")
    up("hysteria2", "pnv-l6-ula", kill_switch="no")
    cap = capture(f"dst host {LAN6} and (port 53 or port 853)")
    time.sleep(1)
    assert "pnv stand: lan" in fetch(f"http://[{LAN6}]/")
    subprocess.run(f"dig +tries=1 +time=2 @{LAN6} stand.test", shell=True, capture_output=True)
    assert captured(cap) == []


@pytest.mark.parametrize("allow_lan", ["yes", "no"])
def test_unique_local_in_a_block(names, allow_lan):
    names.append("pnv-l6-block")
    uuid = up("hysteria2", "pnv-l6-block", allow_lan=allow_lan)
    sh(f"kill -9 {daemon_of(uuid)}")
    assert wait_for(lambda: not units(uuid), timeout=20) and kill_switch(uuid) and entry(uuid)
    cap = capture(f"{LEAK6} and not ip6 net fc00::/7")
    time.sleep(1)
    assert ok(f"curl -s -m 3 http://[{LAN6}]/") == (allow_lan == "yes")
    assert not ok(f"curl -s -6 -m 3 http://[{INTERNET6}]/")
    tries()
    assert captured(cap) == []


@pytest.mark.parametrize("protocol", PROTOCOLS)
def test_core_restart_with_ipv6(names, protocol):
    names.append("pnv-l6-core")
    uuid = up(protocol, "pnv-l6-core")
    cap = capture(LEAK6)
    load = subprocess.Popen(f"while true; do curl -s -6 -m 2 http://[{INTERNET6}]/ >/dev/null; sleep 0.2; done",
                            shell=True)
    ping = subprocess.Popen(["ping", "-6", "-q", "-i", "0.02", INTERNET6], stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)
    since = cursor()
    sh(f"kill -9 {core_pid(uuid)}")
    assert wait_for(lambda: f"[{uuid}] reconnected" in journal(since, "GLIB_DOMAIN=plasma-nm-vpn"), timeout=60)
    time.sleep(2)
    load.kill()
    ping.kill()
    assert works6()
    assert captured(cap) == []


def test_give_up_with_ipv6(names, dead_server):
    names.append("pnv-l6-dead")
    with daemon_timers(liveness_interval=5, liveness_timeout=5, cycle_timeout=30):
        uuid = up("hysteria2", "pnv-l6-dead", server="198.51.100.1")
        since = cursor()
        dead_server()
        assert gave_up(since, uuid, timeout=120)
    assert wait_for(lambda: not units(uuid), timeout=20) and kill_switch(uuid) and entry(uuid)
    cap = capture(LEAK6)
    time.sleep(1)
    assert not ok(f"curl -s -6 -m 3 http://[{INTERNET6}]/")
    tries()
    assert captured(cap) == []
