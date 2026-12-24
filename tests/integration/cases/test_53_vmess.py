# VMess (10.10, 10.11), a protocol of the sing-box daemon added for subscriptions, by the per-protocol budget (design.md,
# "Testing"): each transport connects with TCP, UDP and DNS, TLS by the bench's CA, which sing-box takes from the
# system, and none; a self-signed certificate refused unless tls-insecure; no leak, a core crash, IPv6, the attack
# vectors through nmcli. Liveness and give-up are in test_70, the block in test_60, package removal in test_80.
import subprocess
import time

import pytest

from conftest import sh
from helpers import ND_MLD, core_pid, cursor, fetch, isolated, journal, keyfile, no_traces, units, wait_for
from test_32_network import bench_secrets, connect
from test_50_xray import names  # noqa: F401

pytestmark = pytest.mark.test_build

SERVICE = "org.freedesktop.NetworkManager.pnv.vmess"
SERVERS = ("198.51.100.1", "2001:db8:100::1")
# The bench's VMess inbounds (stand-up): no TLS, or TLS of the bench's CA for vl.stand.test.
TRANSPORTS = {
    "tcp": {"port": "8470"},
    "ws": {"port": "8471", "transport": "ws", "ws-path": "/vm"},
    "ws-tls": {"port": "8472", "transport": "ws", "ws-path": "/vm", "security": "tls", "tls-sni": "vl.stand.test"},
    "grpc-tls": {"port": "8473", "transport": "grpc", "grpc-service": "pnv-grpc", "security": "tls",
                 "tls-sni": "vl.stand.test"},
    "httpupgrade-tls": {"port": "8474", "transport": "httpupgrade", "httpupgrade-path": "/hu", "security": "tls",
                        "tls-sni": "vl.stand.test"},
}


def vmess(name, transport="tcp", server="198.51.100.1", release=None, **override):
    """A VMess profile for one of the bench's inbounds; keyword arguments replace vpn.data fields, an empty value
    removes one."""
    s = bench_secrets()
    data = {"server": server, "dns": "203.0.113.1", "schema": "4", **TRANSPORTS[transport]}
    data.update({k.replace("_", "-"): v for k, v in override.items()})
    data = {k: v for k, v in data.items() if v != ""}
    return keyfile(name, data, {"uuid": s["VLESS_UUID"]}, service=SERVICE, release=release)


@pytest.mark.parametrize("transport", list(TRANSPORTS))
def test_tcp_udp_and_dns_through_the_tunnel(names, transport):
    names.append("pnv-vm-up")
    uuid = vmess("pnv-vm-up", transport)
    assert connect("pnv-vm-up").returncode == 0
    assert "pnv stand: internet" in fetch("http://stand.test/")
    assert "203.0.113.1" in sh("dig +short +tries=2 +time=3 @203.0.113.1 stand.test A")
    assert isolated(uuid, core_pid(uuid))


@pytest.mark.parametrize("insecure", ["", "yes"], ids=["refused", "insecure"])
def test_self_signed_certificate(names, insecure):
    """The self-signed inbound: refused by the certificate check, accepted only with tls-insecure."""
    names.append("pnv-vm-cert")
    uuid = vmess("pnv-vm-cert", "ws-tls", port="8475", tls_sni="srv.stand.test", tls_insecure=insecure)
    since = cursor()
    connect("pnv-vm-cert")
    if insecure:
        assert "pnv stand: internet" in fetch("http://stand.test/")
        return
    assert "pnv stand" not in fetch("http://203.0.113.1/", timeout=5)
    log = sh(f"journalctl --no-pager -o cat -u plasma-nm-vpn-core-{uuid}.service --since=-2min", check=False)
    assert "certificate" in log, log
    assert f"[{uuid}] session succeeded" not in journal(since, "GLIB_DOMAIN=plasma-nm-vpn")


def test_nothing_leaks(names):
    names.append("pnv-vm-leak")
    vmess("pnv-vm-leak", "ws")
    assert connect("pnv-vm-leak").returncode == 0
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
    names.append("pnv-vm-crash")
    uuid = vmess("pnv-vm-crash", "grpc-tls")
    since = cursor()
    assert connect("pnv-vm-crash").returncode == 0
    assert wait_for(lambda: f"[{uuid}] session succeeded" in journal(since, "GLIB_DOMAIN=plasma-nm-vpn"), timeout=30)
    since = cursor()
    sh(f"kill -9 {core_pid(uuid)}")
    assert wait_for(lambda: f"[{uuid}] reconnected" in journal(since, "GLIB_DOMAIN=plasma-nm-vpn"), timeout=60)
    assert "pnv stand: internet" in fetch("http://203.0.113.1/")
    sh("nmcli connection down pnv-vm-crash")
    assert no_traces(uuid, server_ips=SERVERS) == []


@pytest.mark.parametrize("server", ["198.51.100.1", "2001:db8:100::1"])
def test_ipv6_through_the_tunnel(names, server):
    names.append("pnv-vm-six")
    uuid = vmess("pnv-vm-six", "tcp", server=server, ipv6="yes", dns="203.0.113.1, 2001:db8:113::1")
    assert connect("pnv-vm-six").returncode == 0
    assert f"dev pnv-{uuid[:8]}" in sh("ip -6 route show default")
    assert "pnv stand: internet" in fetch("http://[2001:db8:113::1]/")


@pytest.mark.parametrize("item,code", [
    ("ws-path=/vm", "not-for-transport"),
    ("tls-sni=vl.stand.test", "not-for-security"),
    ("cipher=none", "bad-enum"),
    ("cipher=zero", "bad-enum"),
    ("transport=kcp", "bad-enum"),
    ('extra={"detour":"direct"}', "extra-forbidden"),
    ('extra={"transport":{"headers":{"X":"y"}}}', "extra-not-allowed"),
    ("grpc-service=/x", "bad-grpc-service"),
])
def test_rejected_via_nmcli(names, item, code):
    names.append("pnv-vm-reject")
    uuid = vmess("pnv-vm-reject")
    subprocess.run(["nmcli", "connection", "modify", "pnv-vm-reject", "+vpn.data", item], check=True,
                   capture_output=True)
    since = cursor()
    assert connect("pnv-vm-reject").returncode != 0
    assert f"profile rejected ({code})" in journal(since, "GLIB_DOMAIN=plasma-nm-vpn")
    assert not units(uuid)
