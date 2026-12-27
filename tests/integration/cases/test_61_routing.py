# Routing in sing-box (9.12), by 9.4's oracle: on the uplink only the server and, in "all except Russian sites",
# the Russian sites (5.255.255.77) may appear; in "only blocked sites" never a blocked one (203.0.113.0/24); never DNS.
# The lists come from the bench's mirror through the session's own tunnel. The Russian sites answer with the client
# address they see: 192.0.2.2 is direct, anything else came through the server.
import contextlib
import random
import socket
import struct
import subprocess
import time

import pytest

from conftest import sh
from helpers import cursor, fetch, journal, lists_mirror, no_traces, serve_lists, tun, units, wait_for
from test_32_network import hy2
from test_60_killswitch import daemon_of, kill_switch, names, succeeded  # noqa: F401

pytestmark = pytest.mark.routing

STORE = "/var/cache/plasma-nm-vpn/lists"
SERVER = ("198.51.100.1", "2001:db8:100::1")
DIRECT = "direct site, you are 192.0.2.2"
BANNER = "Routing is off for now: the list is not ready, so all traffic goes through the VPN."


@pytest.fixture(autouse=True)
def mirror():
    with lists_mirror():
        yield


def routed(name, mode, **fields):
    data = {"schema": "3", "routing": mode, **{k.replace("_", "-"): v for k, v in fields.items()}}
    return hy2(name, data=data)


def up(name, uuid):
    since = cursor()
    assert subprocess.run(["nmcli", "--wait", "40", "connection", "up", name], capture_output=True).returncode == 0
    assert succeeded(since, uuid)
    return since


def routing_up(name, uuid, mode):
    """Up, and routing by its list: fetched through the session itself and applied by a reconnect if it was missing."""
    since = up(name, uuid)
    list_ = "ru" if mode == "except-ru" else "blocked"
    assert wait_for(lambda: f"[{uuid}] routing: {mode}, list {list_}" in journal(since, "GLIB_DOMAIN=plasma-nm-vpn"),
                    timeout=180)
    assert wait_for(lambda: sh(f"nmcli -g GENERAL.STATE connection show {name}").strip() == "activated", timeout=30)
    return since


def banner(name):
    path = sh(f"nmcli -g GENERAL.DBUS-PATH connection show {name}", check=False).strip()
    out = sh(f"busctl get-property org.freedesktop.NetworkManager {path} org.freedesktop.NetworkManager.VPN.Connection "
             "Banner", check=False).strip() if path else ""
    return out.removeprefix("s ").strip('"')


class Uplink:
    """Flows on stand-cli other than to the server, ARP and IPv6 neighbour discovery, multicast."""
    def __init__(self):
        self.p = subprocess.Popen(
            ["tcpdump", "-n", "-l", "-q", "-i", "stand-cli",
             "not host 198.51.100.1 and not host 2001:db8:100::1 and not arp and not icmp6 and not multicast"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        time.sleep(1)

    def stop(self):
        time.sleep(1)
        self.p.terminate()
        lines = self.p.communicate()[0].splitlines()
        # "time IP a.port > b.port: ..." -> the far end's address.
        far = set()
        for line in lines:
            parts = line.split()
            if len(parts) > 4 and parts[1] in ("IP", "IP6"):
                for end in (parts[2], parts[4].rstrip(":")):
                    # ICMP has no port.
                    addr = end.rsplit(".", 1)[0] if end.count(".") in (1, 4) else end
                    if addr not in ("192.0.2.2", "2001:db8:1::2"):
                        far.add(addr)
        return far, lines


def test_first_connect_without_a_list_then_routes(names):
    """No list yet: the full tunnel and the banner, the list fetched through it, then applied by a reconnect."""
    names.append("pnv-r-first")
    sh(f"rm -rf {STORE}")
    uuid = routed("pnv-r-first", "except-ru")
    since = up("pnv-r-first", uuid)
    log = journal(since, "GLIB_DOMAIN=plasma-nm-vpn")
    assert "routing: all traffic through the tunnel for now" in log
    assert banner("pnv-r-first") == BANNER
    assert "you are 192.0.2.2" not in fetch("http://ya.ru/", timeout=5)
    assert wait_for(lambda: f"[{uuid}] routing: except-ru, list ru" in journal(since, "GLIB_DOMAIN=plasma-nm-vpn"),
                    timeout=180)
    assert wait_for(lambda: DIRECT in fetch("http://ya.ru/", timeout=5), timeout=30)
    assert wait_for(lambda: banner("pnv-r-first") == "", timeout=15)


def test_except_ru_by_the_oracle(names):
    names.append("pnv-r-ru")
    uuid = routed("pnv-r-ru", "except-ru")
    routing_up("pnv-r-ru", uuid, "except-ru")
    cap = Uplink()
    for site in ("ya.ru", "mail.ru", "xn--d1acpjx3f.xn--p1ai", "direct.stand.test"):
        assert DIRECT in fetch(f"http://{site}/", timeout=5), site
    # A name not under .ru with a Russian address goes direct too; the rest through the server.
    assert DIRECT in fetch("http://other.stand.test/", timeout=5)
    assert "pnv stand: internet" in fetch("http://stand.test/", timeout=5)
    assert "pnv stand: internet" in fetch("http://203.0.113.1/", timeout=5)
    # The ISP's resolver would have answered 5.255.255.99: the names came through the tunnel.
    assert "5.255.255.99" not in sh("getent ahostsv4 ya.ru", check=False)
    far, lines = cap.stop()
    assert far <= {"5.255.255.77"}, lines
    assert not [l for l in lines if ".53:" in l or ".853:" in l or ".53 " in l], lines


def test_blocked_by_the_oracle(names):
    names.append("pnv-r-bl")
    uuid = routed("pnv-r-bl", "blocked")
    routing_up("pnv-r-bl", uuid, "blocked")
    cap = Uplink()
    assert "pnv stand: internet" in fetch("http://stand.test/", timeout=5)
    assert "pnv stand: internet" in fetch("http://blocked.stand.test/", timeout=5)
    assert DIRECT in fetch("http://ya.ru/", timeout=5)
    assert DIRECT in fetch("http://other.stand.test/", timeout=5)
    far, lines = cap.stop()
    assert not any(a.startswith("203.0.113.") for a in far), lines
    assert far <= {"5.255.255.77"}, lines


def raw(address, port):
    """A TCP connection that sends bytes no sniffer knows: sing-box routes it by its address alone."""
    sh(f"timeout 5 bash -c 'exec 3<>/dev/tcp/{address}/{port}; printf \"\\x00\\x01pnv\\r\\n\" >&3; "
       "timeout 2 cat <&3' >/dev/null 2>&1 || true")


def test_failed_sniff_routes_by_address(names):
    """9.5's open item: no name to match, so the address lists decide, in the direction each mode is safe in."""
    names.append("pnv-r-sniff")
    uuid = routed("pnv-r-sniff", "blocked")
    routing_up("pnv-r-sniff", uuid, "blocked")
    cap = Uplink()
    raw("203.0.113.1", 80)
    far, lines = cap.stop()
    assert not far, lines
    cap = Uplink()
    raw("5.255.255.77", 80)
    far, lines = cap.stop()
    assert far == {"5.255.255.77"}, lines


UDP_PROXIED = {"schema": "9", "proxied_udp": "yes"}  # only TCP goes direct (0.8.0)
RU, FOREIGN, RESOLVER = "5.255.255.77", "203.0.113.1", "1.1.1.1"


def udp(port=0):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    s.settimeout(3)
    return s


def answered(s, server):
    """A query for stand.test on the socket: whether the server itself answered it."""
    query = random.randrange(65536)
    s.sendto(struct.pack(">6H", query, 0x100, 1, 0, 0, 0) + b"\x05stand\x04test\0\0\1\0\1", (server, 53))
    try:
        data, sender = s.recvfrom(2048)
    except TimeoutError:
        return False
    return sender[0] == server and data[:2] == struct.pack(">H", query)


def first_sent(s, to):
    # HTTP/3 to a direct site may be refused on this computer already.
    with contextlib.suppress(OSError):
        s.sendto(b"direct", to)


def udp_after(first, then):
    """A datagram to one address and port, then from the same socket to another."""
    with udp() as s:
        first_sent(s, first)
        time.sleep(0.1)
        s.sendto(b"then", then)


def check_reused_ports(udp_direct, other_ports=True):
    """0.6.3: the proxy cores tell UDP flows apart by their source alone, so a port used before must change nothing.
    udp_direct: whether the mode sends UDP to the direct site directly; other_ports: UDP other than DNS and QUIC too."""
    with udp() as s:
        assert all([answered(s, server) for server in (RESOLVER, FOREIGN) * 3])
    for port in (443, 9999):
        with udp() as s:
            first_sent(s, (RU, port))
            number = s.getsockname()[1]
        time.sleep(0.1)
        with udp(number) as s:
            assert answered(s, RESOLVER), port
    cap = Uplink()
    for port in (443, 9999):
        udp_after((RU, port), (FOREIGN, 443))
        if other_ports:
            udp_after((RU, port), (FOREIGN, 9998))
    far, lines = cap.stop()
    assert far == ({RU} if udp_direct else set()), lines


def check_sources(uuid):
    """The sources DNS enters the proxy core's TUN from: 198.19.0.0/16, one per server but for a rare collision."""
    cap = subprocess.Popen(["tcpdump", "-n", "-l", "-i", tun(uuid), "udp dst port 53"], stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL, text=True)
    time.sleep(1)
    for last in range(1, 21):
        with udp() as s:
            s.sendto(b"source", (f"203.0.113.{last}", 53))
    time.sleep(1)
    cap.terminate()
    sources = {l.split()[2].rsplit(".", 1)[0] for l in cap.communicate()[0].splitlines() if " > 203.0.113." in l}
    assert all(a.startswith("198.19.") for a in sources) and len(sources) > 15, sources


@pytest.mark.parametrize("mode,fields", [("except-ru", {}), ("blocked", {}), ("blocked", UDP_PROXIED)],
                         ids=["except-ru", "blocked", "blocked-proxied-udp"])
def test_reused_udp_ports(names, mode, fields):
    names.append("pnv-r-udp")
    uuid = routed("pnv-r-udp", mode, kill_switch="yes", **fields)
    routing_up("pnv-r-udp", uuid, mode)
    # "Only blocked sites" leaves UDP direct, and with it the ports other than DNS's and QUIC's (0.6.3).
    check_reused_ports(udp_direct=mode == "blocked" and not fields, other_ports=mode == "except-ru" or bool(fields))
    check_sources(uuid)


def test_doh_and_dot_go_through_the_server(names):
    """In "only blocked sites" a browser's own resolver would otherwise go direct: the known DoH names and
    addresses and port 853 go through the server, whatever the lists say."""
    names.append("pnv-r-doh")
    uuid = routed("pnv-r-doh", "blocked")
    routing_up("pnv-r-doh", uuid, "blocked")
    cap = Uplink()
    # A DoH name at an address that is not blocked, and a known DoH address.
    sh("curl -sk -m 3 --connect-to cloudflare-dns.com:443:5.255.255.77:443 https://cloudflare-dns.com/dns-query",
       check=False)
    sh("curl -sk -m 3 https://1.1.1.1/dns-query", check=False)
    raw("5.255.255.77", 853)
    far, lines = cap.stop()
    assert not far, lines


def test_user_entries_win(names):
    """Proxied over direct, and both over the list and the mode's own suffixes."""
    names.append("pnv-r-user")
    uuid = routed("pnv-r-user", "except-ru", proxied_domains="ya.ru", direct_domains="other.stand.test,ya.ru")
    routing_up("pnv-r-user", uuid, "except-ru")
    assert "you are 192.0.2.2" not in fetch("http://ya.ru/", timeout=5)
    assert DIRECT in fetch("http://other.stand.test/", timeout=5)
    assert DIRECT in fetch("http://mail.ru/", timeout=5)


def test_list_update_while_connected(names):
    """A newer blocked list applies without a reconnect: sing-box reloads its local rule-sets."""
    names.append("pnv-r-upd")
    try:
        uuid = routed("pnv-r-upd", "blocked")
        routing_up("pnv-r-upd", uuid, "blocked")
        since = cursor()
        assert DIRECT in fetch("http://other.stand.test/", timeout=5)
        serve_lists("good2")
        assert "blocked: installed" in sh("/usr/lib/plasma-nm-vpn/plasma-nm-vpn-lists update blocked", timeout=600)
        assert wait_for(lambda: "you are 192.0.2.2" not in fetch("http://other.stand.test/", timeout=5), timeout=20)
        assert "reconnect step" not in journal(since, "GLIB_DOMAIN=plasma-nm-vpn")
    finally:
        # good2 stays the newest publication: the next cases get the good lists again.
        sh(f"rm -rf {STORE}")


def test_kill_switch_block_stops_direct(names):
    names.append("pnv-r-ks")
    uuid = routed("pnv-r-ks", "except-ru", kill_switch="yes")
    routing_up("pnv-r-ks", uuid, "except-ru")
    assert DIRECT in fetch("http://ya.ru/", timeout=5)
    sh(f"kill -9 {daemon_of(uuid)}")
    assert wait_for(lambda: not units(uuid), timeout=20)
    assert kill_switch(uuid)
    assert "direct site" not in fetch("http://5.255.255.77/", timeout=3)
    sh(f"plasma-nm-vpn-guard --clear {uuid}")
    assert no_traces(uuid, server_ips=SERVER) == []


def test_never_default_ignores_the_mode(names):
    names.append("pnv-r-nd")
    uuid = routed("pnv-r-nd", "blocked")
    sh("nmcli connection modify pnv-r-nd ipv4.never-default yes")
    since = up("pnv-r-nd", uuid)
    assert "routing=blocked is ignored" in journal(since, "GLIB_DOMAIN=plasma-nm-vpn")
    assert '"rule_set"' not in sh(f"cat /run/plasma-nm-vpn/{uuid}/config.json")


def test_own_core_dns_is_rejected(names):
    """The split (9.12): the session's own core reaches its server, not a resolver past the tunnel."""
    names.append("pnv-r-split")
    uuid = routed("pnv-r-split", "except-ru")
    up("pnv-r-split", uuid)
    cg = f"/sys/fs/cgroup/system.slice/plasma-nm-vpn-core-{uuid}.service/cgroup.procs"
    out = sh(f"sh -c 'echo $$ > {cg}; exec dig +short +time=2 +tries=1 @192.0.2.1 ya.ru' 2>&1 || true")
    assert "5.255.255.99" not in out and ("refused" in out or "timed out" in out or not out.strip()), out
    chain = sh(f"nft list chain inet plasma_nm_vpn guard-out-{uuid}")
    own, cores = chain.index("pnv-own-dns"), chain.index("pnv-cores-2")
    assert own < cores and chain.count("pnv-cores-2") == 1
    sh("nmcli connection down pnv-r-split")
    assert no_traces(uuid, server_ips=SERVER) == []


VECTORS = [
    ("direct-domains", "regexp:.*", "bad-domain"),
    ("direct-domains", "geosite:category-ru", "bad-domain"),
    ("proxied-domains", "keyword:ya", "bad-domain"),
    ("direct-domains", "ru", "bad-domain"),
    ("direct-domains", "\u044f.\u0440\u0444", "bad-domain"),
    ("direct-domains", "pages.dev", "public-suffix"),
    ("direct-subnets", "0.0.0.0/0", "whole-family"),
    ("proxied-subnets", "::/0", "whole-family"),
    ("direct-subnets", "192.0.2.0/24\n0.0.0.0/0", "control-char"),
    ("routing-lists", "work\nx", "control-char"),
    ("routing", "everything", "bad-enum"),
]


@pytest.mark.parametrize("key,value,code", VECTORS)
def test_attack_vectors_via_nmcli(names, key, value, code):
    """The routing keys as anyone who may edit the profile can set them: refused before anything starts."""
    names.append("pnv-r-attack")
    uuid = routed("pnv-r-attack", "except-ru")
    subprocess.run(["nmcli", "connection", "modify", "pnv-r-attack", "+vpn.data", f"{key}={value}"], check=True,
                   capture_output=True)
    since = cursor()
    assert subprocess.run(["nmcli", "--wait", "40", "connection", "up", "pnv-r-attack"],
                          capture_output=True).returncode != 0
    log = journal(since, "GLIB_DOMAIN=plasma-nm-vpn")
    assert f"profile rejected ({code})" in log, log
    assert not units(uuid)
