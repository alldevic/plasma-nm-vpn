# Routing in xray (9.13), by the oracle of test_61: VLESS over XHTTP in "all except Russian sites", over TCP with
# Vision in "only blocked sites". xray loads its lists at start: a newer list waits for the next reconnect.
import subprocess

import pytest

from conftest import sh
from helpers import cursor, fetch, journal, lists_mirror, no_traces, serve_lists, units, wait_for
from test_50_xray import vless
from test_51_vision import vision
from test_60_killswitch import daemon_of, kill_switch, names  # noqa: F401
from test_61_routing import (BANNER, DIRECT, SERVER, UDP_PROXIED, Uplink, banner, check_reused_ports, check_sources, raw, routing_up,
                             up)

pytestmark = pytest.mark.routing

STORE = "/var/cache/plasma-nm-vpn/lists"


@pytest.fixture(autouse=True)
def mirror():
    with lists_mirror():
        yield


def routed(name, mode, transport="xhttp", **fields):
    """A VLESS profile of the bench with the mode; transport raw is Vision on its own port."""
    fields = {"schema": "3", "routing": mode, **{k.replace("_", "-"): v for k, v in fields.items()}}
    return vision(name, **fields) if transport == "raw" else vless(name, **fields)


def test_first_connect_without_a_list_then_routes(names):
    names.append("pnv-x-first")
    sh(f"rm -rf {STORE}")
    uuid = routed("pnv-x-first", "except-ru")
    since = up("pnv-x-first", uuid)
    assert "routing: all traffic through the tunnel for now" in journal(since, "GLIB_DOMAIN=plasma-nm-vpn")
    assert banner("pnv-x-first") == BANNER
    assert "you are 192.0.2.2" not in fetch("http://ya.ru/", timeout=5)
    assert wait_for(lambda: f"[{uuid}] routing: except-ru, list ru" in journal(since, "GLIB_DOMAIN=plasma-nm-vpn"),
                    timeout=180)
    assert wait_for(lambda: DIRECT in fetch("http://ya.ru/", timeout=5), timeout=30)
    assert wait_for(lambda: banner("pnv-x-first") == "", timeout=15)


def test_except_ru_by_the_oracle(names):
    names.append("pnv-x-ru")
    uuid = routed("pnv-x-ru", "except-ru")
    routing_up("pnv-x-ru", uuid, "except-ru")
    cap = Uplink()
    for site in ("ya.ru", "mail.ru", "xn--d1acpjx3f.xn--p1ai", "direct.stand.test", "other.stand.test"):
        assert DIRECT in fetch(f"http://{site}/", timeout=5), site
    assert "pnv stand: internet" in fetch("http://stand.test/", timeout=5)
    assert "pnv stand: internet" in fetch("http://203.0.113.1/", timeout=5)
    assert "5.255.255.99" not in sh("getent ahostsv4 ya.ru", check=False)
    far, lines = cap.stop()
    assert far <= {"5.255.255.77"}, lines
    assert not [l for l in lines if ".53:" in l or ".853:" in l or ".53 " in l], lines


def test_blocked_by_the_oracle_over_vision(names):
    names.append("pnv-x-bl")
    uuid = routed("pnv-x-bl", "blocked", transport="raw")
    routing_up("pnv-x-bl", uuid, "blocked")
    cap = Uplink()
    assert "pnv stand: internet" in fetch("http://stand.test/", timeout=5)
    assert "pnv stand: internet" in fetch("http://blocked.stand.test/", timeout=5)
    assert DIRECT in fetch("http://ya.ru/", timeout=5)
    assert DIRECT in fetch("http://other.stand.test/", timeout=5)
    raw("203.0.113.1", 80)
    far, lines = cap.stop()
    assert not any(a.startswith("203.0.113.") for a in far), lines
    assert far <= {"5.255.255.77"}, lines


@pytest.mark.parametrize("mode,fields", [("except-ru", {}), ("blocked", {}), ("blocked", UDP_PROXIED)],
                         ids=["except-ru", "blocked", "blocked-proxied-udp"])
def test_reused_udp_ports(names, mode, fields):
    names.append("pnv-x-udp")
    uuid = routed("pnv-x-udp", mode, kill_switch="yes", **fields)
    routing_up("pnv-x-udp", uuid, mode)
    check_reused_ports(udp_direct=mode == "blocked" and not fields, other_ports=mode == "except-ru" or bool(fields))
    check_sources(uuid)


def test_user_entries_win(names):
    names.append("pnv-x-user")
    uuid = routed("pnv-x-user", "except-ru", proxied_domains="ya.ru", direct_domains="other.stand.test,ya.ru")
    routing_up("pnv-x-user", uuid, "except-ru")
    assert "you are 192.0.2.2" not in fetch("http://ya.ru/", timeout=5)
    assert DIRECT in fetch("http://other.stand.test/", timeout=5)
    assert DIRECT in fetch("http://mail.ru/", timeout=5)


def test_list_update_waits_for_a_reconnect(names):
    """The update fetches through the live session's inbound; xray keeps the list it started with until the next
    reconnect, and the session is never restarted for a list."""
    names.append("pnv-x-upd")
    try:
        uuid = routed("pnv-x-upd", "blocked")
        routing_up("pnv-x-upd", uuid, "blocked")
        since = cursor()
        serve_lists("good2")
        assert "blocked: installed" in sh("/usr/lib/plasma-nm-vpn/plasma-nm-vpn-lists update blocked", timeout=600)
        assert DIRECT in fetch("http://other.stand.test/", timeout=5)
        log = journal(since, "GLIB_DOMAIN=plasma-nm-vpn")
        assert "reconnect step" not in log and "routing:" not in log
        sh("nmcli connection down pnv-x-upd")
        routing_up("pnv-x-upd", uuid, "blocked")
        assert wait_for(lambda: "you are 192.0.2.2" not in fetch("http://other.stand.test/", timeout=5), timeout=20)
    finally:
        # good2 stays the newest publication: the next cases get the good lists again.
        sh(f"rm -rf {STORE}")


def test_kill_switch_block_stops_direct(names):
    names.append("pnv-x-ks")
    uuid = routed("pnv-x-ks", "except-ru", kill_switch="yes")
    routing_up("pnv-x-ks", uuid, "except-ru")
    assert DIRECT in fetch("http://ya.ru/", timeout=5)
    sh(f"kill -9 {daemon_of(uuid)}")
    assert wait_for(lambda: not units(uuid), timeout=20)
    assert kill_switch(uuid)
    assert "direct site" not in fetch("http://5.255.255.77/", timeout=3)
    sh(f"plasma-nm-vpn-guard --clear {uuid}")
    assert no_traces(uuid, server_ips=SERVER) == []


def test_own_core_dns_is_rejected(names):
    names.append("pnv-x-split")
    uuid = routed("pnv-x-split", "except-ru")
    up("pnv-x-split", uuid)
    cg = f"/sys/fs/cgroup/system.slice/plasma-nm-vpn-core-{uuid}.service/cgroup.procs"
    out = sh(f"sh -c 'echo $$ > {cg}; exec dig +short +time=2 +tries=1 @192.0.2.1 ya.ru' 2>&1 || true")
    assert "5.255.255.99" not in out, out
    assert f"XRAY_LOCATION_ASSET={STORE}" in sh(f"systemctl show -p Environment plasma-nm-vpn-core-{uuid}.service")
    subprocess.run(["nmcli", "connection", "down", "pnv-x-split"], capture_output=True)
    assert no_traces(uuid, server_ips=SERVER) == []
