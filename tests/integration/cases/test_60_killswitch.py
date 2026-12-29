# The kill switch in CI (5.6): its chains and their lifecycle for all three protocols. The harness drives the VM
# over vsock, so the cases that block the network (allow-lan=no included) do not cut it off.
import subprocess
import time

import pytest

from conftest import sh
from helpers import (ND_MLD, core_pid, cursor, daemon_pid, fetch, journal, no_traces, ok, run_dir_exists, scope_pids,
                     tun, tun_exists, units, wait_for)
from test_32_network import hy2
from test_40_awg import awg
from test_50_xray import vless

pytestmark = [pytest.mark.system, pytest.mark.test_build]

PROTOCOLS = ["hysteria2", "amneziawg", "vless"]
# The other sing-box protocols get the block itself too (0.2.0 acceptance, 8.22); the rest of the suite stays once
# per core (design.md, "Testing").
SB_MORE = ["tuic", "anytls", "shadowtls", "trojan", "shadowsocks", "vmess"]
SERVERS = ("198.51.100.1", "2001:db8:100::1")
# Direct traffic that a block allows: DHCP, DHCPv6, ND, MLD and local networks (unique local ones too, 8.7); and
# the core's own to the server.
ALLOWED = ("not host 198.51.100.1 and not host 2001:db8:100::1 and "
           f"not (udp port 67 or udp port 68 or udp port 546 or udp port 547) and not {ND_MLD} and "
           "not net 10.0.0.0/8 and not net 172.16.0.0/12 and not net 192.168.0.0/16 and not net 169.254.0.0/16 "
           "and not net 224.0.0.0/4 and not ip6 net fe80::/10 and not ip6 net ff00::/8 and not ip6 net fc00::/7 "
           "and not arp")


def make(protocol, name, release=None, **fields):
    """A kill-switch profile for the bench; keyword fields use _ for -. release: see keyfile()."""
    # The bench's AmneziaWG client config has narrow allowed-ips; the kill switch is for default-route tunnels.
    defaults = {"allowed_ips": "0.0.0.0/0"} if protocol == "amneziawg" else {}
    fields = {"kill_switch": "yes", "dns": "203.0.113.1", **defaults, **fields}
    if protocol == "hysteria2":
        return hy2(name, data={k.replace("_", "-"): v for k, v in fields.items() if k != "dns"},
                   dns=fields["dns"], release=release)
    if protocol == "tuic":
        from test_35_tuic import tuic
        return tuic(name, release=release, **fields)
    if protocol == "anytls":
        from test_36_anytls import anytls
        return anytls(name, release=release, **fields)
    if protocol == "shadowtls":
        from test_37_shadowtls import shadowtls
        return shadowtls(name, release=release, **fields)
    if protocol == "trojan":
        from test_38_trojan import trojan
        return trojan(name, release=release, **fields)
    if protocol == "shadowsocks":
        from test_39_shadowsocks import shadowsocks
        return shadowsocks(name, release=release, **fields)
    if protocol == "vmess":
        from test_53_vmess import vmess
        return vmess(name, release=release, **fields)
    return (awg if protocol == "amneziawg" else vless)(name, release=release, **fields)


DNS6 = "203.0.113.1, 2001:db8:113::1"


def make6(protocol, name, **fields):
    """A kill-switch profile with IPv6 through the tunnel (8.6): ipv6=yes, or AmneziaWG's IPv6 fields."""
    six = {"address": "100.64.0.2/24, 2001:db8:64::2/128", "allowed_ips": "0.0.0.0/0, ::/0"} \
        if protocol == "amneziawg" else {"ipv6": "yes"}
    return make(protocol, name, dns=DNS6, **{**six, **fields})


def connect(name, wait=40):
    return subprocess.run(["nmcli", "--wait", str(wait), "connection", "up", name], capture_output=True, text=True)


def kill_switch(uuid):
    return ok(f"nft list chain inet plasma_nm_vpn ks-out-{uuid}")


def guard(uuid):
    return ok(f"nft list chain inet plasma_nm_vpn guard-out-{uuid}")


def entry(uuid):
    return ok(f"grep -q '^\\[{uuid}\\]' /run/plasma-nm-vpn/guard-status")


def direct():
    return ok("ping -c1 -W2 -I stand-cli 192.0.2.1")


def daemon_of(uuid):
    return [p for p in scope_pids(uuid) if p in daemon_pid()][0]


def succeeded(since, uuid):
    return wait_for(lambda: f"[{uuid}] session succeeded" in journal(since, "GLIB_DOMAIN=plasma-nm-vpn"), timeout=30)


def capture(expr):
    return subprocess.Popen(["timeout", "120", "tcpdump", "-n", "-l", "-Q", "out", "-i", "stand-cli", expr],
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)


def captured(cap):
    time.sleep(1)
    cap.terminate()
    return [l for l in cap.communicate()[0].splitlines() if l.strip()]


@pytest.fixture
def names():
    made = []
    yield made
    uuids = [u for name in made for u in sh(f"nmcli -g connection.uuid connection show {name}", check=False).split()]
    for name in made:
        sh(f"nmcli connection down {name}", check=False)
        sh(f"nmcli connection delete {name}", check=False)
    # nmcli returns before the daemons are done, and the next case would find their tunnel.
    wait_for(lambda: not any(scope_pids(u) for u in uuids))
    sh("plasma-nm-vpn-guard --clear", check=False)


@pytest.mark.parametrize("protocol", PROTOCOLS)
def test_core_crash_after_success_recovers(names, protocol):
    names.append("pnv-k-core")
    uuid = make(protocol, "pnv-k-core")
    since = cursor()
    assert connect("pnv-k-core").returncode == 0 and succeeded(since, uuid)
    since = cursor()
    sh(f"kill -9 {core_pid(uuid)}")
    assert wait_for(lambda: f"[{uuid}] reconnected" in journal(since, "GLIB_DOMAIN=plasma-nm-vpn"), timeout=60)
    assert wait_for(lambda: sh("nmcli -g GENERAL.STATE connection show pnv-k-core").strip() == "activated", timeout=15)
    assert "pnv stand: internet" in fetch("http://203.0.113.1/")
    assert kill_switch(uuid) and not entry(uuid)


@pytest.mark.parametrize("protocol,allow_lan", [(p, a) for p in PROTOCOLS for a in ("yes", "no")] +
                         [(p, "yes") for p in SB_MORE])
def test_daemon_crash_after_success_blocks(names, protocol, allow_lan):
    names.append("pnv-k-crash")
    uuid = make(protocol, "pnv-k-crash", allow_lan=allow_lan)
    since = cursor()
    assert connect("pnv-k-crash").returncode == 0 and succeeded(since, uuid)
    cap = capture(ALLOWED)
    time.sleep(1)
    sh(f"kill -9 {daemon_of(uuid)}")
    assert wait_for(lambda: not units(uuid), timeout=20)
    assert kill_switch(uuid) and not guard(uuid) and not tun_exists(uuid) and not run_dir_exists(uuid)
    assert entry(uuid)
    assert not direct()
    lan = ok("curl -s -m 3 http://192.168.77.1/")
    assert lan == (allow_lan == "yes")
    subprocess.run("curl -s -m 2 http://203.0.113.1/; dig +tries=1 +time=2 @192.0.2.1 stand.test", shell=True,
                   capture_output=True)
    assert captured(cap) == []
    # The next successful connect takes the block over and removes its entry.
    since = cursor()
    assert connect("pnv-k-crash").returncode == 0 and succeeded(since, uuid)
    assert wait_for(lambda: not entry(uuid), timeout=10)
    assert "inherited=true" not in sh(f"cat /run/plasma-nm-vpn/{uuid}/state")


@pytest.fixture
def container():
    """What a container manager makes: a network namespace on a bridge-like link, forwarding and masquerading."""
    forward = sh("cat /proc/sys/net/ipv4/ip_forward").strip()
    sh("""ip netns add pnv-ct && ip link add pnvct0 type veth peer name eth0 netns pnv-ct
          ip addr add 10.77.0.1/24 dev pnvct0 && ip link set pnvct0 up
          ip -n pnv-ct addr add 10.77.0.2/24 dev eth0 && ip -n pnv-ct link set eth0 up
          ip -n pnv-ct route add default via 10.77.0.1
          echo 1 > /proc/sys/net/ipv4/ip_forward
          nft 'table ip pnvct { chain nat { type nat hook postrouting priority srcnat; ip saddr 10.77.0.0/24 oifname != "pnvct0" masquerade; }; }'""")
    yield "ip netns exec pnv-ct "
    sh(f"nft destroy table ip pnvct; ip netns del pnv-ct; ip link del pnvct0 2>/dev/null; "
       f"echo {forward} > /proc/sys/net/ipv4/ip_forward", check=False)


@pytest.mark.parametrize("protocol", PROTOCOLS)
def test_container_through_the_tunnel_without_the_lan(names, container, protocol):
    """0.6.3: allow-lan=no keeps the host off the containers' network, not their traffic out of the tunnel."""
    names.append("pnv-k-ct")
    uuid = make(protocol, "pnv-k-ct", allow_lan="no")
    since = cursor()
    assert connect("pnv-k-ct").returncode == 0 and succeeded(since, uuid)
    assert "pnv stand: internet" in sh(f"{container} curl -s -m 5 http://203.0.113.1/", check=False)
    for _ in range(3):
        assert ok(f"{container} dig +short +tries=1 +time=3 @1.1.1.1 stand.test")
    assert not ok("ping -c 1 -W 1 10.77.0.2")


@pytest.fixture
def behind_the_router():
    """A client of a VPN of the router's: a private address that this computer reaches by its default route only."""
    sh("ip netns exec stand ip addr replace 10.20.0.5/32 dev inet0")
    yield "10.20.0.5"
    sh("ip netns exec stand ip addr del 10.20.0.5/32 dev inet0", check=False)


def answered(src, port=22):
    ping = ok(f"ip netns exec stand ping -c 1 -W 2 -I {src} 192.168.77.2")
    tcp = ok(f"ip netns exec stand curl -s -m 3 --interface {src} telnet://192.168.77.2:{port} </dev/null -o /dev/null "
             f"-w '%{{time_connect}}' | grep -qv '^0.000000'")
    return ping, tcp


@pytest.mark.parametrize("protocol", PROTOCOLS)
def test_private_network_behind_the_router_is_answered(names, behind_the_router, container, protocol):
    """0.8.0: answers go back the way the connection came, those of a published port too; what this computer starts
    itself stays in the tunnel, and without the local network allowed nothing is answered."""
    sh("systemctl start ssh")
    sh("""nft add chain ip pnvct pre '{ type nat hook prerouting priority dstnat; }'
          nft add rule ip pnvct pre iifname stand-cli tcp dport 8099 dnat to 10.77.0.2:8099""")
    server = subprocess.Popen(["ip", "netns", "exec", "pnv-ct", "python3", "-m", "http.server", "8099"],
                              cwd="/usr/share/plasma-nm-vpn", stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        names.append("pnv-k-lanans")
        uuid = make(protocol, "pnv-k-lanans", allow_lan="yes")
        since = cursor()
        assert connect("pnv-k-lanans").returncode == 0 and succeeded(since, uuid)
        assert answered(behind_the_router) == (True, True)
        assert answered(behind_the_router, 8099)[1]
        cap = capture(f"dst host {behind_the_router}")
        time.sleep(1)
        sh(f"ping -c 2 -W 1 {behind_the_router}; curl -s -m 2 http://{behind_the_router}/", check=False)
        assert captured(cap) == []
        sh("nmcli connection down pnv-k-lanans")
        assert no_traces(uuid) == []
        names.append("pnv-k-lannone")
        uuid = make(protocol, "pnv-k-lannone", allow_lan="no")
        since = cursor()
        assert connect("pnv-k-lannone").returncode == 0 and succeeded(since, uuid)
        assert answered(behind_the_router) == (False, False)
    finally:
        server.terminate()


@pytest.mark.parametrize("protocol", PROTOCOLS)
def test_private_networks_past_the_vpn(names, behind_the_router, protocol):
    """0.8.0: private-direct sends what this computer starts itself to private networks past the tunnel, with its own
    address there; not to the connection's DNS servers, and not with the local network shut out."""
    names.append("pnv-k-private")
    dns = "10.20.0.9"
    uuid = make(protocol, "pnv-k-private", schema="9", private_direct="yes", dns=f"203.0.113.1, {dns}")
    since = cursor()
    assert connect("pnv-k-private").returncode == 0 and succeeded(since, uuid)
    assert ok(f"ping -c 1 -W 2 {behind_the_router}")
    assert sh(f"ip -4 route get {behind_the_router}").split(" src ")[1].split()[0] == "192.0.2.2"
    assert answered(behind_the_router) == (True, True)
    assert "pnv stand: internet" in fetch("http://203.0.113.1/")
    cap = capture(f"host {dns} or port 53")
    time.sleep(1)
    sh(f"ping -c 1 -W 1 {dns}; dig +tries=1 +time=1 @{behind_the_router} stand.test", check=False)
    assert captured(cap) == []
    sh("nmcli connection down pnv-k-private")
    assert no_traces(uuid) == []
    names.append("pnv-k-privnone")
    uuid = make(protocol, "pnv-k-privnone", schema="9", private_direct="yes", allow_lan="no")
    since = cursor()
    assert connect("pnv-k-privnone").returncode == 0 and succeeded(since, uuid)
    # In the tunnel, whose server answers for that address too.
    cap = capture(f"dst host {behind_the_router}")
    time.sleep(1)
    sh(f"ping -c 1 -W 1 {behind_the_router}", check=False)
    assert captured(cap) == []


REACH = """
import socket, sys
host = sys.argv[1]
with socket.create_connection((host, 80), 3) as s:
    print(s.getsockname()[0])
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
u.connect((host, 5000))
print(u.getsockname()[0])
"""


@pytest.mark.parametrize("protocol,mode", [("vless", "except-ru"), ("vless", "blocked"), ("hysteria2", "except-ru"),
                                           ("hysteria2", "blocked"), ("amneziawg", "except-ru"), ("amneziawg", "blocked")])
def test_private_networks_past_the_vpn_with_lists(names, behind_the_router, protocol, mode):
    """private-direct in the modes with lists: what this computer starts leaves on its own link."""
    from helpers import lists_mirror
    from test_61_routing import routing_up
    names.append("pnv-k-privlist")
    web = subprocess.Popen(["ip", "netns", "exec", "stand", "python3", "-m", "http.server", "-b", behind_the_router, "80"],
                           cwd="/usr/share/plasma-nm-vpn", stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        with lists_mirror():
            uuid = make(protocol, "pnv-k-privlist", schema="9", private_direct="yes", allow_lan="yes", routing=mode)
            routing_up("pnv-k-privlist", uuid, mode)
            cap = capture(f"dst host {behind_the_router}")
            time.sleep(1)
            r = subprocess.run(["python3", "-I", "-c", REACH, behind_the_router], capture_output=True, text=True)
            assert ok(f"ping -c 1 -W 2 {behind_the_router}")
            assert r.stdout.split() == ["192.0.2.2", "192.0.2.2"], r.stdout + r.stderr + sh("ip rule")
            assert captured(cap)
            assert answered(behind_the_router) == (True, True)
    finally:
        web.terminate()


@pytest.mark.parametrize("protocol", PROTOCOLS)
def test_private_routes_outlive_the_link(names, behind_the_router, protocol):
    """0.8.1: the kernel takes our routes with the link, NM puts back only its own, and the parent is the same."""
    def way():
        return sh(f"ip -4 route get {behind_the_router}")
    names.append("pnv-k-flap")
    uuid = make(protocol, "pnv-k-flap", schema="9", private_direct="yes", allow_lan="yes")
    since = cursor()
    assert connect("pnv-k-flap").returncode == 0 and succeeded(since, uuid)
    assert "via 192.0.2.1 dev stand-cli" in way()
    sh("ip link set stand-cli down; sleep 2; ip link set stand-cli up")
    try:
        assert wait_for(lambda: "via 192.0.2.1 dev stand-cli" in way(), timeout=20), way()
        assert wait_for(lambda: answered(behind_the_router) == (True, True), timeout=20)
        old = sh("ip -4 route show default dev stand-cli").strip().splitlines()[0]
        sh(f"ip route replace {old.replace('192.0.2.1 ', '192.0.2.9 ')} dev stand-cli")
        assert wait_for(lambda: "via 192.0.2.9 dev stand-cli" in way(), timeout=10), way()
        sh(f"ip route replace {old} dev stand-cli")
        assert wait_for(lambda: "via 192.0.2.1 dev stand-cli" in way(), timeout=10), way()
    finally:
        sh("nmcli device reapply stand-cli", check=False)


DISCOVERY = """
import socket
def sent(family, to, setup):
    s = socket.socket(family, socket.SOCK_DGRAM)
    setup(s)
    try:
        s.sendto(b"x", to)
        return True
    except OSError:
        return False
link = socket.if_nametoindex("stand-cli")
v4 = lambda s: s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton("192.168.77.2"))
v6 = lambda s: s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, link)
def all_hosts(s):
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"stand-cli")
print(*[int(x) for x in (
    sent(socket.AF_INET, ("224.0.0.251", 5353), v4), sent(socket.AF_INET, ("224.0.0.252", 5355), v4),
    sent(socket.AF_INET, ("239.255.255.250", 1900), v4), sent(socket.AF_INET, ("255.255.255.255", 9), all_hosts),
    sent(socket.AF_INET6, ("ff02::fb", 5353), v6),
    # Never: DNS by multicast, a group a router may forward.
    sent(socket.AF_INET, ("224.0.0.251", 53), v4), sent(socket.AF_INET, ("239.1.2.3", 5000), v4))])
"""


@pytest.mark.parametrize("lan,discovery,want", [("yes", "yes", "1 1 1 1 1 0 0"), ("yes", None, "0 0 0 0 0 0 0"),
                                                ("no", "yes", "0 0 0 0 0 0 0")])
def test_discovery_in_the_local_network(names, lan, discovery, want):
    """0.8.0: lan-discovery lets mDNS, LLMNR, SSDP and broadcast out to the local link, only with allow-lan."""
    names.append("pnv-k-disc")
    fields = {"schema": "9", "lan_discovery": discovery} if discovery else {}
    uuid = make("hysteria2", "pnv-k-disc", allow_lan=lan, **fields)
    since = cursor()
    assert connect("pnv-k-disc").returncode == 0 and succeeded(since, uuid)
    r = subprocess.run(["python3", "-I", "-c", DISCOVERY], capture_output=True, text=True)
    assert r.stdout.strip() == want, r.stderr


def test_lan_dns_is_rejected_while_blocked(names):
    names.append("pnv-k-landns")
    uuid = make("hysteria2", "pnv-k-landns", allow_lan="yes")
    since = cursor()
    assert connect("pnv-k-landns").returncode == 0 and succeeded(since, uuid)
    sh(f"kill -9 {daemon_of(uuid)}")
    assert wait_for(lambda: not units(uuid), timeout=20) and kill_switch(uuid)
    cap = capture("dst net 192.168.0.0/16 and (port 53 or port 853)")
    time.sleep(1)
    start = time.monotonic()
    r = subprocess.run("dig +tries=1 +time=5 @192.168.77.1 stand.test", shell=True, capture_output=True, text=True)
    assert "refused" in r.stdout + r.stderr and time.monotonic() - start < 2
    start = time.monotonic()
    assert not ok("curl -s -m 5 telnet://192.168.77.1:853") and time.monotonic() - start < 2
    assert captured(cap) == []


def test_ipv6_only_server_with_the_kill_switch(names):
    names.append("pnv-k-v6")
    uuid = make("hysteria2", "pnv-k-v6", server="srv6.stand.test")
    since = cursor()
    assert connect("pnv-k-v6").returncode == 0 and succeeded(since, uuid)
    nd = capture("icmp6 and (ip6[40] == 135 or ip6[40] == 136) and ip6 dst 2001:db8:1::1")
    failed = False
    end = time.monotonic() + 130
    while time.monotonic() < end:
        assert "pnv stand: internet" in fetch("http://203.0.113.1/", timeout=10)
        failed = failed or "FAILED" in sh("ip -6 neigh show 2001:db8:1::1 dev stand-cli")
        time.sleep(5)
    assert not failed
    assert captured(nd), "no unicast neighbour discovery to the gateway"
    # The core's own last datagrams to the server, until the guard has stopped it, are exempt by design.
    cap = capture(f"ip6 and not {ND_MLD} and not ip6 net fe80::/10 and not ip6 net ff00::/8 and "
                  "not host 2001:db8:100::1")
    time.sleep(1)
    sh(f"kill -9 {daemon_of(uuid)}")
    assert wait_for(lambda: not units(uuid), timeout=20) and kill_switch(uuid)
    subprocess.run("curl -6 -s -m 2 http://[2001:db8:113::1]/", shell=True, capture_output=True)
    assert captured(cap) == []


@pytest.mark.parametrize("protocol", PROTOCOLS)
def test_nm_restart_keeps_the_block(names, protocol):
    names.append("pnv-k-nm")
    uuid = make(protocol, "pnv-k-nm")
    since = cursor()
    assert connect("pnv-k-nm").returncode == 0 and succeeded(since, uuid)
    sh("systemctl restart NetworkManager")
    assert wait_for(lambda: not units(uuid), timeout=30)
    assert kill_switch(uuid) and entry(uuid) and not direct()
    wait_for(lambda: ok("nmcli -t general status"), timeout=30)
    since = cursor()
    assert connect("pnv-k-nm").returncode == 0 and succeeded(since, uuid)
    assert wait_for(lambda: not entry(uuid), timeout=10)


@pytest.mark.parametrize("protocol", PROTOCOLS)
@pytest.mark.parametrize("how", ["delete", "down"])
def test_explicit_end_removes_the_block(names, protocol, how):
    names.append("pnv-k-end")
    uuid = make(protocol, "pnv-k-end")
    since = cursor()
    assert connect("pnv-k-end").returncode == 0 and succeeded(since, uuid)
    sh(f"nmcli connection {how} pnv-k-end")
    assert no_traces(uuid, server_ips=SERVERS) == []
    assert not kill_switch(uuid) and not entry(uuid) and direct()


@pytest.mark.parametrize("protocol", PROTOCOLS)
@pytest.mark.parametrize("failure", ["core-fails", "kill-daemon", "kill-core"])
def test_first_connection_failed(names, protocol, failure):
    names.append("pnv-k-first")
    hook = "broken-config" if failure == "core-fails" else "hold-before-config"
    uuid = make(protocol, "pnv-k-first", pnv_test_hook=hook)
    sh(f"rm -f /var/lib/plasma-nm-vpn/{uuid}")
    since = cursor()
    up = subprocess.Popen(["nmcli", "--wait", "60", "connection", "up", "pnv-k-first"], stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True)
    if failure != "core-fails":
        assert wait_for(lambda: "holding Ip4Config" in journal(since, "GLIB_DOMAIN=plasma-nm-vpn"), timeout=30)
        assert kill_switch(uuid)
        sh(f"kill -9 {daemon_of(uuid) if failure == 'kill-daemon' else core_pid(uuid)}")
    assert up.wait(timeout=90) != 0
    assert no_traces(uuid, server_ips=SERVERS) == []
    assert not kill_switch(uuid) and not entry(uuid)
    assert not ok(f"test -e /var/lib/plasma-nm-vpn/{uuid}")
    assert direct()
