# AmneziaWG's session resolver (10.14): in a routing mode the session runs its resolver, socket-activated on an
# address of the TUN from the TUN pool, as a dynamic user, forwarding to the profile's DNS through the tunnel. Its
# answers carry clamped TTLs, the canary gets NXDOMAIN, TCP works, a kill -9 loses no query, and when systemd gives up
# restarting it the session goes to the full tunnel. Nothing of it stays after the session.
import time

import pytest

from conftest import sh
from helpers import journal, no_traces, ok, wait_for
from test_60_killswitch import names  # noqa: F401
from test_61_routing import DIRECT, SERVER, Uplink, routing_up
from test_63_routing_awg import RU_SITE, routed, rules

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


@pytest.fixture
def session(names):
    names.append("pnv-a-res")
    uuid = routed("pnv-a-res", "except-ru")
    since = routing_up("pnv-a-res", uuid, "except-ru")
    assert wait_for(lambda: "resolver: " in journal(since, "GLIB_DOMAIN=plasma-nm-vpn"), timeout=20)
    return uuid, since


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


def test_nothing_left(session):
    uuid, _ = session
    res = address(uuid)
    sh("nmcli connection down pnv-a-res")
    assert no_traces(uuid, server_ips=SERVER) == []
    assert f"inet {res}/" not in sh("ip -4 address show")
