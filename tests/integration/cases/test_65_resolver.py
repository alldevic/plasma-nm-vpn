# AmneziaWG's session resolver (10.14) and its sets (10.15): in a routing mode the session runs its resolver,
# socket-activated on an address of the TUN from the TUN pool, as a dynamic user, forwarding to the profile's DNS
# through the tunnel, and NM's DNS for the session is the resolver. Its answers carry clamped TTLs, the canary gets
# NXDOMAIN, TCP works, a kill -9 loses no query. Root fills the sets from its records: a name the user listed as
# direct goes direct at the addresses it resolved to, but never at one the tunnel holds; a proxied name goes through
# the tunnel. When systemd gives up restarting it, or a set reaches its cap, the session goes to the full tunnel with
# the profile's DNS and a banner, and a resolver that sees no queries is said in the banner too (10.17). Nothing of
# it stays after the session, a kill -9 of the daemon included: no unit, set or pinned conntrack entry.
import time

import pytest

from conftest import sh
from helpers import fetch, ip4_dns, journal, no_traces, ok, units, wait_for
from test_60_killswitch import daemon_of, names  # noqa: F401
from test_61_routing import DIRECT, SERVER, Uplink, banner, routing_up
from test_63_routing_awg import RU_SITE, mirror, routed, rules  # noqa: F401

pytestmark = pytest.mark.routing


def address(uuid):
    """The first host of the /30 the session reserved."""
    a, b, c, d = sh(f"cat /run/plasma-nm-vpn/{uuid}/subnet").split("/")[0].split(".")
    return f"{a}.{b}.{c}.{int(d) + 1}"


def dig(server, name, *options):
    return sh(f"dig +tries=1 +time=5 {' '.join(options)} @{server} {name}", check=False)


def service(uuid):
    return f"plasma-nm-vpn-resolver-{uuid}.service"


def main_pid(uuid):
    return sh(f"systemctl show -P MainPID {service(uuid)}").strip()


NEUTRAL = "http://mine.stand.test/"
RESOLVER_DOWN = "Domain rules are off for now: all traffic goes through the VPN, with the profile's DNS."
NO_QUERIES = "Domain rules see no DNS queries: sites an application resolves by itself follow the address lists only."
SET_FULL = "Too many addresses for the domain rules: all traffic goes through the VPN until you reconnect."


def through(url):
    """The bench's echo site reached through the tunnel: it sees another address than the client's."""
    out = fetch(url, timeout=5)
    return "direct site, you are" in out and DIRECT not in out


def domains(names, mode, **fields):
    names.append("pnv-a-res")
    uuid = routed("pnv-a-res", mode, schema="4", **fields)
    since = routing_up("pnv-a-res", uuid, mode)
    assert wait_for(lambda: "resolver: " in journal(since, "GLIB_DOMAIN=plasma-nm-vpn"), timeout=20)
    return uuid, since


def elements(uuid, kind):
    return sh(f"nft list set inet plasma_nm_vpn {kind}4_{uuid.replace('-', '_')}", check=False)


@pytest.fixture
def session(names):
    return domains(names, "except-ru")


def test_answers_through_the_tunnel(session):
    uuid, since = session
    res = address(uuid)
    assert "forwarding to 1 servers" in journal(since, "GLIB_DOMAIN=plasma-nm-vpn")
    assert f"inet {res}/32 scope host" in sh(f"ip -4 address show dev pnv-{uuid[:8]}")
    # Not the tunnel's source: the server takes the profile's address only.
    assert "src 100.64.0.2" in sh("ip route get 203.0.113.1")
    cap = Uplink()
    out = dig(res, "stand.test", "+noall", "+answer")
    far, lines = cap.stop()
    assert "203.0.113.1" in out, out
    # The answer's TTL is raised to the minimum, 300 s.
    assert int(out.split()[1]) >= 290, out
    assert not [l for l in lines if ".53:" in l or ".53 " in l], lines
    assert "203.0.113.1" in dig(res, "stand.test", "+tcp", "+short")
    assert "NXDOMAIN" in dig(res, "use-application-dns.net")
    assert ok(f"systemctl is-active {service(uuid)}")
    uid = sh(f"stat -c %u /proc/{main_pid(uuid)}").strip()
    assert uid != "0"
    assert sh(f"systemctl show -P CapabilityBoundingSet {service(uuid)}").strip() == ""


def test_a_killed_resolver_comes_back(session):
    uuid, _ = session
    res = address(uuid)
    assert "203.0.113.1" in dig(res, "stand.test", "+short")
    pid = main_pid(uuid)
    sh(f"kill -9 {pid}")
    assert "203.0.113.1" in dig(res, "stand.test", "+short")
    assert main_pid(uuid) not in ("0", pid)


def test_the_full_tunnel_when_it_keeps_failing(session):
    uuid, since = session
    res = address(uuid)
    assert DIRECT in sh(f"curl -s -m 5 {RU_SITE}", check=False)
    for _ in range(6):
        dig(res, "stand.test", "+short")
        pid = main_pid(uuid)
        if pid == "0":
            break
        sh(f"kill -9 {pid}", check=False)
        time.sleep(0.5)
    assert wait_for(lambda: "systemd gave up restarting it" in journal(since, "GLIB_DOMAIN=plasma-nm-vpn"),
                    timeout=30)
    assert wait_for(lambda: not rules(), timeout=10)
    assert DIRECT not in sh(f"curl -s -m 5 {RU_SITE}", check=False)
    # NM's DNS is the profile's again, and the banner says why.
    assert wait_for(lambda: ip4_dns(f"pnv-{uuid[:8]}") == "203.0.113.1", timeout=10)
    assert RESOLVER_DOWN in shown("pnv-a-res")


def test_dns_is_the_resolver(session):
    uuid, _ = session
    assert ip4_dns(f"pnv-{uuid[:8]}") == address(uuid)
    assert "pnv stand: internet" in fetch("http://stand.test/")


def test_a_direct_name_goes_direct(names):
    uuid, _ = domains(names, "except-ru", direct_domains="mine.stand.test, hint.stand.test")
    # Through the tunnel by the lists: the neutral site is in neither.
    assert through("http://198.51.100.77/")
    cap = Uplink()
    assert DIRECT in fetch(NEUTRAL, timeout=5)
    far, lines = cap.stop()
    assert far <= {"198.51.100.77"}, lines
    assert "198.51.100.77" in elements(uuid, "dd")
    # The sets hold addresses: a name nobody listed at the same address goes direct beside it.
    assert DIRECT in fetch("http://evil.ru/", timeout=5)
    # An HTTPS record's ipv4hint counts as an address of the name.
    sh(f"nft flush set inet plasma_nm_vpn dd4_{uuid.replace('-', '_')}")
    sh(f"dig +short @{address(uuid)} hint.stand.test HTTPS")
    assert "198.51.100.77" in elements(uuid, "dd")


def test_a_direct_name_at_a_tunnel_address_stays(names):
    uuid, _ = domains(names, "except-ru", direct_domains="mine-blocked.stand.test", proxied_subnets="203.0.113.0/24")
    cap = Uplink()
    assert "pnv stand: internet" in fetch("http://mine-blocked.stand.test/", timeout=5)
    far, lines = cap.stop()
    assert not any(a.startswith("203.0.113.") for a in far), lines
    assert "203.0.113.1" not in elements(uuid, "dd")


def test_a_proxied_name_goes_through_the_tunnel(names):
    uuid, _ = domains(names, "blocked", proxied_domains="direct.stand.test")
    assert DIRECT in fetch("http://other.stand.test/", timeout=5)
    assert through("http://direct.stand.test/")
    assert "5.255.255.77" in elements(uuid, "dp")
    # The flow's conntrack mark keeps it there; a name at the same address now follows the element too.
    assert through("http://other.stand.test/")


def test_a_blocked_name_goes_through_the_tunnel(names):
    """10.16: in "all except Russian sites" the session fetches the blocked list too, and its resolver, started again
    with the compiled names, sends a blocked service at a Russian (CDN) address through the tunnel; a Russian name at
    the same address follows it while the element lives."""
    uuid, since = domains(names, "except-ru")
    assert wait_for(lambda: "with the blocked names" in journal(since, "GLIB_DOMAIN=plasma-nm-vpn"), timeout=180)
    assert DIRECT in fetch(RU_SITE, timeout=5)
    assert through("http://cdn.blocked-svc.stand.test/")
    assert "5.255.255.77" in elements(uuid, "dp")
    assert through("http://ya.ru/")


def test_a_cname_target_does_not_count(names):
    """The name asked decides, never a CNAME's target: trick.stand.test points at the listed mine.stand.test."""
    uuid, _ = domains(names, "except-ru", direct_domains="mine.stand.test")
    assert through("http://trick.stand.test/")
    assert "198.51.100.77" not in elements(uuid, "dd")


def shown(name):
    """The banner as NM holds it; busctl escapes the quotes."""
    return banner(name).replace("\\'", "'")


def pinned(mark):
    """Conntrack entries with the mark's slot bits, as the kernel lists them."""
    return [l for l in sh("cat /proc/net/nf_conntrack", check=False).splitlines()
            if f"mark={int(mark, 16)}" in l]


def test_a_killed_daemon_leaves_nothing(names):
    uuid, _ = domains(names, "except-ru", direct_domains="mine.stand.test")
    slot = int(sh(f"sed -n 's/^direct-slot=//p' /run/plasma-nm-vpn/{uuid}/state").strip())
    mark = f"0x50{slot:02x}0000"
    assert DIRECT in fetch(NEUTRAL, timeout=5)
    assert pinned(mark), "the direct flow is not pinned"
    sh(f"kill -9 {daemon_of(uuid)}")
    # The guard's --daemon-gone, as systemd runs it once the daemon's scope is gone.
    assert wait_for(lambda: not units(uuid), timeout=20)
    assert not pinned(mark)
    assert uuid.replace("-", "_") not in sh("nft list sets inet plasma_nm_vpn 2>/dev/null || true")
    assert not rules()


@pytest.mark.test_build
def test_a_full_set_takes_the_full_tunnel(names):
    uuid, since = domains(names, "except-ru", direct_domains="stand.test", pnv_test_hook="resolver-cap")
    res = address(uuid)
    # The third answer fills the set. A query the bench's DNS lets go unanswered is asked again (CI, 0.6.1).
    answers = {}
    for name in ("mine.stand.test", "lists.stand.test", "panel.stand.test"):
        for _ in range(3):
            answers[name] = dig(res, name, "+short").strip()
            if answers[name]:
                break
    assert wait_for(lambda: "the direct set is full" in journal(since, "GLIB_DOMAIN=plasma-nm-vpn"), timeout=10), \
        (answers, elements(uuid, "dd"))
    assert wait_for(lambda: SET_FULL in shown("pnv-a-res"), timeout=10)
    assert not rules()
    assert ip4_dns(f"pnv-{uuid[:8]}") == "203.0.113.1"


@pytest.mark.test_build
def test_no_queries_said_and_cleared(names):
    """With its list in the store a session fetches nothing, so nothing asks the resolver until the case does."""
    uuid, _ = domains(names, "blocked", pnv_test_hook="resolver-quiet")
    assert wait_for(lambda: NO_QUERIES in shown("pnv-a-res"), timeout=20)
    assert "203.0.113.1" in sh("dig +short stand.test")
    assert wait_for(lambda: NO_QUERIES not in shown("pnv-a-res"), timeout=10)


def test_nothing_left(session):
    uuid, _ = session
    res = address(uuid)
    sh("nmcli connection down pnv-a-res")
    assert no_traces(uuid, server_ips=SERVER) == []
    assert f"inet {res}/" not in sh("ip -4 address show")
