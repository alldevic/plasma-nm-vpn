# VLESS over TLS and over gRPC, WebSocket, HTTPUpgrade and TCP (10.8, 10.9; TCP with TLS 0.6.1): the bench serves each transport with TLS by
# a certificate of its CA for vl.stand.test, and gRPC with Reality too. xray trusts only its own roots (Mozilla's),
# not the system's, so the bench's certificate is pinned (tls-pin-sha256); a self-signed certificate without a pin,
# or with another certificate's pin, gets no traffic through. The profiles the daemon refuses through nmcli, and a
# link imported in the editor.
import json
import subprocess
import time

import pytest

from conftest import sh
from editors import form, form_available, show, up, works  # noqa: F401
from helpers import core_pid, cursor, fetch, isolated, journal, units
from test_32_network import bench_secrets
from test_50_xray import ND_MLD, connect, vless
from test_60_killswitch import names, succeeded  # noqa: F401

VLESS = "org.freedesktop.NetworkManager.pnv.vless"
TRANSPORTS = {
    "ws": ("8460", {"ws_path": "/vl"}),
    "grpc": ("8461", {"grpc_service": "pnv-grpc"}),
    "httpupgrade": ("8462", {"httpupgrade_path": "/hu"}),
    "xhttp": ("8463", {}),
    "raw": ("8466", {}),
}


def pin(path="/run/pnv-stand/vl.crt"):
    return sh(f"openssl x509 -in {path} -outform der | sha256sum").split()[0]


def tls(name, transport, port=None, sni="vl.stand.test", **override):
    """The bench's VLESS over TLS with its certificate pinned: schema 4 (7 for TCP, 0.6.1), no Reality keys; the XHTTP
    path only for XHTTP."""
    default_port, fields = TRANSPORTS[transport]
    fields = {"schema": "7" if transport == "raw" else "4", "security": "tls", "transport": transport, "port": port or default_port,
              "tls_sni": sni, "tls_pin_sha256": pin(), "reality_pbk": "", "reality_sid": "", **fields, **override}
    if transport != "xhttp":
        fields["xhttp_path"] = ""
    return vless(name, **fields)


def tls_link(transport="ws"):
    s = bench_secrets()
    return (f"vless://{s['VLESS_UUID']}@198.51.100.1:8460?type={transport}&security=tls&encryption=none"
            f"&sni=vl.stand.test&fp=chrome&pcs={pin()}&path=%2Fvl#bench-ws")


@pytest.mark.parametrize("transport", list(TRANSPORTS))
def test_tls_through_the_tunnel(names, transport):
    names.append("pnv-vt-up")
    uuid = tls("pnv-vt-up", transport)
    assert connect("pnv-vt-up").returncode == 0
    assert "pnv stand: internet" in fetch("http://stand.test/")
    assert "203.0.113.1" in sh("dig +short +tries=2 +time=3 @203.0.113.1 stand.test A")
    assert isolated(uuid, core_pid(uuid))
    config = sh(f"cat /run/plasma-nm-vpn/{uuid}/config.json")
    assert f'"network" : "{transport}"' in config and '"security" : "tls"' in config
    assert "realitySettings" not in config


def test_tcp_tls_with_vision(names):
    """0.6.1: TCP with TLS and XTLS Vision, as 3x-ui serves it."""
    names.append("pnv-vt-vis")
    uuid = tls("pnv-vt-vis", "raw", port="8467", flow="xtls-rprx-vision")
    assert connect("pnv-vt-vis").returncode == 0
    assert "pnv stand: internet" in fetch("http://stand.test/")
    config = sh(f"cat /run/plasma-nm-vpn/{uuid}/config.json")
    assert '"flow" : "xtls-rprx-vision"' in config and '"security" : "tls"' in config


@pytest.mark.parametrize("how", ["mux", "multiplex"])
def test_multiplex_through_an_older_server(names, how):
    """0.6.2: Xray 26.12's settings.multiplex, from the legacy mux of a 0.6.1 profile (as what 26.11 did with it) or
    given itself (schema 8), through the bench's Xray 26.11 server: Mux.Cool is the same on the wire."""
    names.append("pnv-vt-mux")
    if how == "mux":
        uuid = tls("pnv-vt-mux", "raw", extra=json.dumps({"mux": {"enabled": True, "concurrency": 8}}))
    else:
        uuid = tls("pnv-vt-mux", "raw", schema="8",
                   extra=json.dumps({"settings": {"multiplex": {"maxInnerConns": 8}}}))
    since = cursor()
    assert connect("pnv-vt-mux").returncode == 0
    for _ in range(3):
        assert "pnv stand: internet" in fetch("http://stand.test/")
    proxy = next(o for o in json.loads(sh(f"cat /run/plasma-nm-vpn/{uuid}/config.json"))["outbounds"]
                 if o.get("tag") == "proxy")
    assert "mux" not in proxy and proxy["settings"]["multiplex"] == {"maxInnerConns": 128 if how == "mux" else 8}
    assert 'legacy "mux"' not in journal(since)


def test_tcp_tls_needs_schema_7(names):
    """0.6.1: a profile of TCP with TLS that claims an older schema is refused, as 0.6.0's daemon refuses it."""
    names.append("pnv-vt-s6")
    uuid = tls("pnv-vt-s6", "raw", schema="6")
    since = cursor()
    assert connect("pnv-vt-s6").returncode != 0
    assert "profile rejected (not-for-security)" in journal(since, "GLIB_DOMAIN=plasma-nm-vpn")
    assert not units(uuid)


def test_grpc_with_reality(names):
    names.append("pnv-vt-gr")
    uuid = vless("pnv-vt-gr", schema="4", transport="grpc", port="8464", grpc_service="pnv-grpc", xhttp_path="")
    assert connect("pnv-vt-gr").returncode == 0
    assert "pnv stand: internet" in fetch("http://stand.test/")
    assert '"realitySettings"' in sh(f"cat /run/plasma-nm-vpn/{uuid}/config.json")


def test_ipv6_server(names):
    names.append("pnv-vt-6")
    tls("pnv-vt-6", "ws", server="2001:db8:100::1")
    assert connect("pnv-vt-6").returncode == 0
    assert "pnv stand: internet" in fetch("http://stand.test/")


@pytest.mark.parametrize("pinned", ["", "vl"], ids=["self-signed", "another-pin"])
def test_certificate_refused(names, pinned):
    """The self-signed inbound, unpinned or pinned to the bench's other certificate. No way to skip the check: the
    core never reaches the server, so nothing goes through."""
    names.append("pnv-vt-cert")
    uuid = tls("pnv-vt-cert", "ws", port="8465", sni="srv.stand.test", tls_pin_sha256=pin() if pinned else "")
    since = cursor()
    connect("pnv-vt-cert")
    assert "pnv stand" not in fetch("http://203.0.113.1/", timeout=5)
    log = sh(f"journalctl --no-pager -o cat -u plasma-nm-vpn-core-{uuid}.service --since=-2min", check=False)
    assert "cert" in log, log
    assert not succeeded(since, uuid)


def test_nothing_leaks(names):
    names.append("pnv-vt-leak")
    tls("pnv-vt-leak", "ws")
    assert connect("pnv-vt-leak").returncode == 0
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


@pytest.mark.parametrize("items,code", [
    (["security=none"], "bad-enum"),
    (["transport=grpc"], "not-for-transport"),
    (["security=reality"], "not-for-security"),
    (["reality-pbk=Z84J2IelR9ch3k8VtlVhhs5ycBUlXA7wHBWcBrjqnAw"], "not-for-security"),
    (["tls-pin-sha256=9f86"], "bad-length"),
    (["grpc-service=pnv-grpc"], "not-for-transport"),
    (["ws-path=vl"], "bad-path"),
    (["ws-host=a_b!.example"], "bad-host"),
    (["schema=3"], "unknown-key"),
])
def test_rejected_via_nmcli(names, items, code):
    names.append("pnv-vt-reject")
    uuid = tls("pnv-vt-reject", "ws")
    for item in items:
        subprocess.run(["nmcli", "connection", "modify", "pnv-vt-reject", "+vpn.data", item], check=True,
                       capture_output=True)
    since = cursor()
    assert connect("pnv-vt-reject").returncode != 0
    assert f"profile rejected ({code})" in journal(since, "GLIB_DOMAIN=plasma-nm-vpn")
    assert not units(uuid)


@pytest.mark.test_build
@pytest.mark.usefixtures("form_available")
def test_link_imported_in_the_editor_connects(names):
    names.append("pnv-vt-link")
    out = form(VLESS, "new", "pnv-vt-link", f"importText={tls_link()}", "click=importButton", "dns=203.0.113.1",
               "uuid:option=all")
    assert out["valid"] and "error" not in out, out
    data = show("pnv-vt-link", "vpn.data")
    assert data["schema"] == "4" and data["transport"] == "ws" and data["security"] == "tls"
    assert data["ws-path"] == "/vl" and data["tls-pin-sha256"] == pin()
    assert not [k for k in data if k.startswith(("xhttp-", "reality-"))]
    assert up("pnv-vt-link").returncode == 0
    works("pnv-vt-link")
