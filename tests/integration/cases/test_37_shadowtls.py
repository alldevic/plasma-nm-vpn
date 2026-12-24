# ShadowTLS v3 over Shadowsocks (8.15), the fourth protocol of the sing-box daemon and the first chain of two outbounds,
# by the per-protocol budget (design.md, "Testing"): TCP, UDP and DNS through UDP over TCP with the liveness check
# reaching success, no leak, a core crash, IPv6, the attack vectors through nmcli. Liveness and give-up are in
# test_70, package removal in test_80 (over the package's services).
import subprocess
import time

import pytest

from conftest import sh
from helpers import ND_MLD, core_pid, cursor, fetch, isolated, journal, keyfile, no_traces, units, wait_for
from test_32_network import bench_secrets, connect
from test_50_xray import names  # noqa: F401

pytestmark = pytest.mark.test_build

SERVICE = "org.freedesktop.NetworkManager.pnv.shadowtls"
SERVERS = ("198.51.100.1", "2001:db8:100::1")


def shadowtls(name, server="198.51.100.1", release=None, **override):
    """A ShadowTLS profile for the bench's server (TCP 8445, cover www.stand.test, self-signed); keyword arguments
    replace vpn.data fields, an empty value removes one."""
    s = bench_secrets()
    data = {"server": server, "port": "8445", "tls-sni": "www.stand.test", "tls-insecure": "yes",
            "dns": "203.0.113.1"}
    data.update({k.replace("_", "-"): v for k, v in override.items()})
    data = {k: v for k, v in data.items() if v != ""}
    return keyfile(name, data, {"password": s["SHADOWTLS_PASSWORD"], "ss-password": s["SS_PASSWORD"]},
                   service=SERVICE, release=release)


def test_tcp_udp_and_dns_and_the_liveness_check(names):
    """The liveness check is a DNS query over UDP: it succeeds only through UDP over TCP."""
    names.append("pnv-s-up")
    uuid = shadowtls("pnv-s-up")
    since = cursor()
    assert connect("pnv-s-up").returncode == 0
    assert wait_for(lambda: f"[{uuid}] session succeeded" in journal(since, "GLIB_DOMAIN=plasma-nm-vpn"), timeout=30)
    assert "pnv stand: internet" in fetch("http://stand.test/")
    assert "203.0.113.1" in sh("dig +short +tries=2 +time=3 @203.0.113.1 stand.test A")
    assert isolated(uuid, core_pid(uuid))


def test_nothing_leaks(names):
    names.append("pnv-s-leak")
    shadowtls("pnv-s-leak")
    assert connect("pnv-s-leak").returncode == 0
    cap = subprocess.Popen(["timeout", "30", "tcpdump", "-n", "-l", "-Q", "out", "-i", "stand-cli",
                            "(port 53 or port 853) or (ip6 and not dst net fe80::/10 and not dst net ff00::/8 "
                            f"and not dst net fc00::/7 and not {ND_MLD})"], stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL, text=True)
    time.sleep(1)
    assert "pnv stand: internet" in fetch("http://stand.test/")
    subprocess.run("dig +tries=1 +time=2 @192.0.2.1 srv.stand.test; ping -6 -c1 -W2 2001:db8:1::1", shell=True,
                   capture_output=True)
    time.sleep(1)
    cap.terminate()
    assert cap.communicate()[0].strip() == ""


def test_core_crash_reconnects(names):
    names.append("pnv-s-crash")
    uuid = shadowtls("pnv-s-crash")
    since = cursor()
    assert connect("pnv-s-crash").returncode == 0
    assert wait_for(lambda: f"[{uuid}] session succeeded" in journal(since, "GLIB_DOMAIN=plasma-nm-vpn"), timeout=30)
    since = cursor()
    sh(f"kill -9 {core_pid(uuid)}")
    assert wait_for(lambda: f"[{uuid}] reconnected" in journal(since, "GLIB_DOMAIN=plasma-nm-vpn"), timeout=60)
    assert "pnv stand: internet" in fetch("http://203.0.113.1/")
    sh("nmcli connection down pnv-s-crash")
    assert no_traces(uuid, server_ips=SERVERS) == []


@pytest.mark.parametrize("server", ["198.51.100.1", "2001:db8:100::1"])
def test_ipv6_through_the_tunnel(names, server):
    names.append("pnv-s-six")
    uuid = shadowtls("pnv-s-six", server=server, ipv6="yes", dns="203.0.113.1, 2001:db8:113::1")
    assert connect("pnv-s-six").returncode == 0
    assert f"dev pnv-{uuid[:8]}" in sh("ip -6 route show default")
    assert "pnv stand: internet" in fetch("http://[2001:db8:113::1]/")
    assert "2001:db8:113::1" in sh("dig +short +tries=2 +time=3 @2001:db8:113::1 stand.test AAAA")


@pytest.mark.parametrize("item,code", [
    ("ss-method=aes-128-ctr", "bad-enum"),
    ("ss-method=2022-blake3-aes-256-gcm", "bad-length"),
    ("shadowtls-version=1", "out-of-range"),
    ('extra={"connect_timeout":"5s"}', "extra-not-allowed"),
    ('extra={"detour":"direct"}', "extra-forbidden"),
    ("tls-sni=", "missing"),
])
def test_rejected_via_nmcli(names, item, code):
    names.append("pnv-s-reject")
    uuid = shadowtls("pnv-s-reject")
    key, value = item.split("=", 1)
    args = ["-vpn.data", key] if not value else ["+vpn.data", item]
    subprocess.run(["nmcli", "connection", "modify", "pnv-s-reject", *args], check=True, capture_output=True)
    since = cursor()
    assert connect("pnv-s-reject").returncode != 0
    assert f"profile rejected ({code})" in journal(since, "GLIB_DOMAIN=plasma-nm-vpn")
    assert not units(uuid)
