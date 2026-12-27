# Routing for AmneziaWG (9.14): the IP lists and the user's subnets, by the oracle of test_61. AmneziaWG sees
# addresses only: the Russian site (5.255.255.77) is direct by its address in the RU list, the blocked range
# (203.0.113.0/24) goes through the tunnel by the blocked list. The marking, its rules, table and NAT are session
# state, gone with the session on every path.
import subprocess

import pytest

from conftest import sh
from helpers import core_pid, cursor, daemon_timers, fetch, journal, lists_mirror, no_traces, ok, serve_lists, units, wait_for
from test_40_awg import CLIENT6, awg
from test_60_killswitch import daemon_of, kill_switch, names  # noqa: F401
from test_61_routing import BANNER, DIRECT, SERVER, UDP_PROXIED, Uplink, banner, check_reused_ports, raw, routing_up, up

pytestmark = pytest.mark.routing

STORE = "/var/cache/plasma-nm-vpn/lists"
RU_SITE = "http://5.255.255.77/"
INTERNET = "http://203.0.113.1/"


@pytest.fixture(autouse=True)
def mirror():
    with lists_mirror():
        yield


def routed(name, mode, second=False, **fields):
    """The bench's AmneziaWG profile as a default-route tunnel with the mode; second: the other peer."""
    peer = {"client": CLIENT6, "server": "2001:db8:100::1", "address": "100.64.0.3/24"} if second else {}
    fields = {"schema": "3", **fields}
    return awg(name, routing=mode, allowed_ips="0.0.0.0/0", **peer, **{k.replace("_", "-"): v for k, v in fields.items()})


def marking(uuid):
    """The session's chains, sets and ip rules that exist."""
    hex_ = uuid.replace("-", "_")
    table = sh("nft list table inet plasma_nm_vpn 2>/dev/null || true")
    found = [c for c in (f"rt-{uuid}", f"rtp-{uuid}", f"nat-{uuid}") if f"chain {c} " in table]
    found += [s for s in (f"direct4_{hex_}", f"proxied4_{hex_}") if f"set {s} " in table]
    slot = sh(f"sed -n 's/^direct-slot=//p' /run/plasma-nm-vpn/{uuid}/state 2>/dev/null || true").strip()
    return found, slot


def rules():
    return [l for l in (sh("ip rule") + sh("ip -6 rule")).splitlines() if "fwmark 0x50" in l]


def test_except_ru_by_the_oracle(names):
    names.append("pnv-a-ru")
    uuid = routed("pnv-a-ru", "except-ru")
    since = routing_up("pnv-a-ru", uuid, "except-ru")
    assert "prefixes of the list, slot" in journal(since, "GLIB_DOMAIN=plasma-nm-vpn")
    cap = Uplink()
    assert DIRECT in fetch(RU_SITE, timeout=5)
    assert DIRECT in fetch("http://ya.ru/", timeout=5)
    assert "pnv stand: internet" in fetch(INTERNET, timeout=5)
    assert "pnv stand: internet" in fetch("http://stand.test/", timeout=5)
    far, lines = cap.stop()
    assert far <= {"5.255.255.77"}, lines
    assert not [l for l in lines if ".53:" in l or ".853:" in l or ".53 " in l], lines
    sh("nmcli connection down pnv-a-ru")
    assert no_traces(uuid, server_ips=SERVER) == [] and not rules()


def test_doh_and_dot_go_through_the_tunnel(names):
    """In "only blocked sites" a browser's own resolver would otherwise go direct (10.27): the known DoH addresses and
    port 853 go through the tunnel, as with the proxy cores."""
    names.append("pnv-a-doh")
    uuid = routed("pnv-a-doh", "blocked")
    routing_up("pnv-a-doh", uuid, "blocked")
    cap = Uplink()
    sh("curl -sk -m 3 https://1.1.1.1/dns-query", check=False)
    sh("curl -sk -m 3 https://[2606:4700:4700::1111]/dns-query", check=False)
    raw("5.255.255.77", 853)
    far, lines = cap.stop()
    assert not far, lines


def test_blocked_by_the_oracle(names):
    names.append("pnv-a-bl")
    uuid = routed("pnv-a-bl", "blocked")
    routing_up("pnv-a-bl", uuid, "blocked")
    cap = Uplink()
    assert "pnv stand: internet" in fetch(INTERNET, timeout=5)
    assert "pnv stand: internet" in fetch("http://blocked.stand.test/", timeout=5)
    assert DIRECT in fetch(RU_SITE, timeout=5)
    far, lines = cap.stop()
    assert not any(a.startswith("203.0.113.") for a in far), lines
    assert far <= {"5.255.255.77"}, lines


@pytest.mark.parametrize("mode,fields", [("except-ru", {}), ("blocked", {}), ("blocked", UDP_PROXIED)],
                         ids=["except-ru", "blocked", "blocked-proxied-udp"])
def test_reused_udp_ports(names, mode, fields):
    """The kernel routes every datagram by its own address: what 0.6.3 fixed in the proxy cores was never here."""
    names.append("pnv-a-udp")
    uuid = routed("pnv-a-udp", mode, kill_switch="yes", **fields)
    routing_up("pnv-a-udp", uuid, mode)
    check_reused_ports(udp_direct=not fields)


def test_user_subnets_win(names):
    """Proxied over direct, and both over the list."""
    names.append("pnv-a-user")
    uuid = routed("pnv-a-user", "except-ru", proxied_subnets="5.255.255.77/32", direct_subnets="5.255.255.0/24")
    routing_up("pnv-a-user", uuid, "except-ru")
    assert "you are 192.0.2.2" not in fetch(RU_SITE, timeout=5)
    assert "direct site" in fetch(RU_SITE, timeout=5)


def test_first_connect_without_a_list_then_routes(names):
    names.append("pnv-a-first")
    sh(f"rm -rf {STORE}")
    uuid = routed("pnv-a-first", "except-ru")
    since = up("pnv-a-first", uuid)
    assert "routing: all traffic through the tunnel for now" in journal(since, "GLIB_DOMAIN=plasma-nm-vpn")
    assert banner("pnv-a-first") == BANNER
    assert marking(uuid)[0] == []
    assert "you are 192.0.2.2" not in fetch(RU_SITE, timeout=5)
    assert wait_for(lambda: f"[{uuid}] routing: except-ru, list ru" in journal(since, "GLIB_DOMAIN=plasma-nm-vpn"),
                    timeout=180)
    assert wait_for(lambda: DIRECT in fetch(RU_SITE, timeout=5), timeout=30)
    assert wait_for(lambda: banner("pnv-a-first") == "", timeout=15)


def test_list_update_applies_in_place(names):
    """The sets are replaced in one transaction: no reconnect, and the site keeps answering meanwhile."""
    names.append("pnv-a-upd")
    try:
        uuid = routed("pnv-a-upd", "blocked")
        routing_up("pnv-a-upd", uuid, "blocked")
        assert DIRECT in fetch(RU_SITE, timeout=5)
        since = cursor()
        serve_lists("good2")
        assert "blocked: installed" in sh("/usr/lib/plasma-nm-vpn/plasma-nm-vpn-lists update blocked", timeout=600)
        assert wait_for(lambda: "routing: the list reloaded" in journal(since, "GLIB_DOMAIN=plasma-nm-vpn"), timeout=20)
        assert wait_for(lambda: "you are 192.0.2.2" not in fetch(RU_SITE, timeout=5), timeout=10)
        assert "reconnect step" not in journal(since, "GLIB_DOMAIN=plasma-nm-vpn")
    finally:
        # good2 stays the newest publication: the next cases get the good lists again.
        sh(f"rm -rf {STORE}")


def test_kill_switch_block_stops_direct(names):
    """--daemon-gone removes the marking with the session: the block then stops direct traffic too."""
    names.append("pnv-a-ks")
    uuid = routed("pnv-a-ks", "except-ru", kill_switch="yes")
    routing_up("pnv-a-ks", uuid, "except-ru")
    assert DIRECT in fetch(RU_SITE, timeout=5)
    sh(f"kill -9 {daemon_of(uuid)}")
    assert wait_for(lambda: not units(uuid), timeout=20)
    assert kill_switch(uuid) and marking(uuid)[0] == [] and not rules()
    assert "direct site" not in fetch(RU_SITE, timeout=3)
    sh(f"plasma-nm-vpn-guard --clear {uuid}")
    assert no_traces(uuid, server_ips=SERVER) == []


@pytest.mark.test_build
def test_give_up_removes_the_marking(names):
    """A give-up keeps the block (fail closed) and takes the marking with the session."""
    names.append("pnv-a-gu")
    uuid = routed("pnv-a-gu", "except-ru", kill_switch="yes")
    routing_up("pnv-a-gu", uuid, "except-ru")
    since = cursor()
    sh("ip netns exec stand nft add table inet tst-dead && ip netns exec stand nft add chain inet tst-dead input "
       "'{ type filter hook input priority -10; }' && ip netns exec stand nft add rule inet tst-dead input "
       "udp dport 51820 drop")
    try:
        # The core's crash starts the reconnect cycle, whose first handshake never comes.
        with daemon_timers(liveness_timeout=5, cycle_timeout=10):
            sh(f"kill -9 {core_pid(uuid)}")
            assert wait_for(lambda: f"[{uuid}] giving up" in journal(since, "GLIB_DOMAIN=plasma-nm-vpn"), timeout=90)
        assert wait_for(lambda: not units(uuid), timeout=30)
        assert kill_switch(uuid) and marking(uuid)[0] == [] and not rules()
        assert "direct site" not in fetch(RU_SITE, timeout=3)
    finally:
        sh("ip netns exec stand nft destroy table inet tst-dead", check=False)
    sh(f"plasma-nm-vpn-guard --clear {uuid}")
    assert no_traces(uuid, server_ips=SERVER) == []


def test_two_sessions_at_once(names):
    """Each its own slot, mark, rules and table; one going leaves the other's alone."""
    names += ["pnv-a-one", "pnv-a-two"]
    one = routed("pnv-a-one", "except-ru")
    two = routed("pnv-a-two", "except-ru", second=True)
    routing_up("pnv-a-one", one, "except-ru")
    routing_up("pnv-a-two", two, "except-ru")
    (found1, slot1), (found2, slot2) = marking(one), marking(two)
    assert len(found1) == 5 and len(found2) == 5 and slot1 and slot2 and slot1 != slot2
    assert len(rules()) == 4
    assert DIRECT in fetch(RU_SITE, timeout=5)
    sh("nmcli connection down pnv-a-one")
    assert wait_for(lambda: marking(one)[0] == [], timeout=20)
    assert marking(two) == (found2, slot2) and len(rules()) == 2
    assert DIRECT in fetch(RU_SITE, timeout=5)


def test_forwarded_traffic_is_routed_as_the_host(names):
    """A container behind the host (a namespace on a veth, masqueraded as Docker does) follows the same mode."""
    names.append("pnv-a-fwd")
    uuid = routed("pnv-a-fwd", "except-ru")
    routing_up("pnv-a-fwd", uuid, "except-ru")
    sh("ip netns add tst-ctr && ip link add tst-ctr0 type veth peer name eth0 netns tst-ctr && "
       "ip addr add 10.99.0.1/24 dev tst-ctr0 && ip link set tst-ctr0 up && "
       "ip netns exec tst-ctr ip addr add 10.99.0.2/24 dev eth0 && ip netns exec tst-ctr ip link set eth0 up && "
       "ip netns exec tst-ctr ip link set lo up && ip netns exec tst-ctr ip route add default via 10.99.0.1 && "
       "sysctl -qw net.ipv4.ip_forward=1 && nft add table ip tst-ctr && "
       "nft add chain ip tst-ctr post '{ type nat hook postrouting priority srcnat; }' && "
       "nft add rule ip tst-ctr post ip saddr 10.99.0.0/24 oifname != tst-ctr0 masquerade")
    try:
        def get(url):
            return subprocess.run(["ip", "netns", "exec", "tst-ctr", "curl", "-s", "-m", "5", url],
                                  capture_output=True, text=True).stdout
        cap = Uplink()
        assert wait_for(lambda: DIRECT in get(RU_SITE), timeout=15)
        assert "pnv stand: internet" in get(INTERNET)
        far, lines = cap.stop()
        assert far <= {"5.255.255.77"}, lines
    finally:
        sh("nft destroy table ip tst-ctr; ip netns del tst-ctr; ip link del tst-ctr0", check=False)


def test_attack_vector_domains_refused(names):
    names.append("pnv-a-attack")
    uuid = routed("pnv-a-attack", "except-ru")
    subprocess.run(["nmcli", "connection", "modify", "pnv-a-attack", "+vpn.data", "direct-domains=ya.ru"], check=True,
                   capture_output=True)
    since = cursor()
    assert subprocess.run(["nmcli", "--wait", "40", "connection", "up", "pnv-a-attack"],
                          capture_output=True).returncode != 0
    assert "profile rejected (addresses-only)" in journal(since, "GLIB_DOMAIN=plasma-nm-vpn")
    assert not units(uuid) and not ok(f"test -d /run/plasma-nm-vpn/{uuid}")
