# VLESS over TCP with Reality (9.10): the bench serves Vision on 8447 and a plain flow on 8448. A Vision link
# imported in the editor connects; traffic, leaks, a core crash and the daemon's crash with the kill switch, and the
# profiles the daemon refuses.
import subprocess
import time

import pytest

from conftest import sh
from editors import form, form_available, show, up, works  # noqa: F401
from helpers import core_pid, cursor, fetch, isolated, journal, no_traces, units, wait_for
from test_32_network import bench_secrets
from test_50_xray import ND_MLD, SERVER, connect, vless
from test_60_killswitch import daemon_of, kill_switch, names, succeeded  # noqa: F401

VLESS = "org.freedesktop.NetworkManager.pnv.vless"


def vision(name, port="8447", flow="xtls-rprx-vision", **override):
    """The bench's VLESS profile over TCP: schema 3, no XHTTP fields; flow=None for none."""
    fields = {"schema": "3", "transport": "raw", "xhttp_path": "", "port": port, **override}
    if flow:
        fields["flow"] = flow
    return vless(name, **fields)


def vision_link():
    s = bench_secrets()
    return (f"vless://{s['VLESS_UUID']}@198.51.100.1:8447?type=tcp&security=reality&encryption=none"
            f"&flow=xtls-rprx-vision&pbk={s['REALITY_PUBLIC']}&sid={s['VLESS_SHORT_ID']}&sni=www.stand.test"
            "&fp=chrome#bench")


@pytest.mark.parametrize("port,flow", [("8447", "xtls-rprx-vision"), ("8448", None)])
def test_tcp_through_the_tunnel(names, port, flow):
    names.append("pnv-vi-up")
    uuid = vision("pnv-vi-up", port=port, flow=flow)
    assert connect("pnv-vi-up").returncode == 0
    assert "pnv stand: internet" in fetch("http://stand.test/")
    assert "203.0.113.1" in sh("dig +short +tries=2 +time=3 @203.0.113.1 stand.test A")
    assert isolated(uuid, core_pid(uuid))
    config = sh(f"cat /run/plasma-nm-vpn/{uuid}/config.json")
    assert '"network" : "raw"' in config and "xhttpSettings" not in config
    assert ('"flow" : "xtls-rprx-vision"' in config) == bool(flow)


def test_ipv6_server(names):
    names.append("pnv-vi-6")
    vision("pnv-vi-6", server="2001:db8:100::1")
    assert connect("pnv-vi-6").returncode == 0
    assert "pnv stand: internet" in fetch("http://stand.test/")


def test_nothing_leaks(names):
    names.append("pnv-vi-leak")
    vision("pnv-vi-leak")
    assert connect("pnv-vi-leak").returncode == 0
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


def test_core_crash_with_the_kill_switch(names):
    names.append("pnv-vi-ks")
    uuid = vision("pnv-vi-ks", kill_switch="yes")
    since = cursor()
    assert connect("pnv-vi-ks").returncode == 0 and succeeded(since, uuid)
    since = cursor()
    sh(f"kill -9 {core_pid(uuid)}")
    assert wait_for(lambda: f"[{uuid}] reconnected" in journal(since, "GLIB_DOMAIN=plasma-nm-vpn"), timeout=60)
    assert "pnv stand: internet" in fetch("http://203.0.113.1/")
    # The daemon's crash leaves the block; clearing it leaves nothing.
    sh(f"kill -9 {daemon_of(uuid)}")
    assert wait_for(lambda: not units(uuid), timeout=20)
    assert kill_switch(uuid)
    assert "pnv stand" not in fetch("http://203.0.113.1/", timeout=3)
    sh(f"plasma-nm-vpn-guard --clear {uuid}")
    assert no_traces(uuid, server_ips=SERVER) == []


@pytest.mark.parametrize("items,code", [
    (["transport=tcp"], "bad-enum"),
    (["flow=xtls-rprx-direct"], "bad-enum"),
    (["xhttp-mode=packet-up"], "not-for-transport"),
    (["xhttp-host=cdn.stand.test"], "not-for-transport"),
    (["transport=xhttp"], "not-for-transport"),
    (["schema=2"], "unknown-key"),
])
def test_rejected_via_nmcli(names, items, code):
    names.append("pnv-vi-reject")
    uuid = vision("pnv-vi-reject")
    for item in items:
        subprocess.run(["nmcli", "connection", "modify", "pnv-vi-reject", "+vpn.data", item], check=True,
                       capture_output=True)
    since = cursor()
    assert connect("pnv-vi-reject").returncode != 0
    assert f"profile rejected ({code})" in journal(since, "GLIB_DOMAIN=plasma-nm-vpn")
    assert not units(uuid)


@pytest.mark.test_build
@pytest.mark.usefixtures("form_available")
def test_link_imported_in_the_editor_connects(names):
    names.append("pnv-vi-link")
    out = form(VLESS, "new", "pnv-vi-link", f"importText={vision_link()}", "click=importButton", "dns=203.0.113.1",
               "uuid:option=all")
    assert out["valid"] and "error" not in out, out
    data = show("pnv-vi-link", "vpn.data")
    assert data["schema"] == "3" and data["transport"] == "raw" and data["flow"] == "xtls-rprx-vision"
    assert not [k for k in data if k.startswith("xhttp-")]
    assert up("pnv-vi-link").returncode == 0
    works("pnv-vi-link")
    # Back to XHTTP in the form: schema 2 suffices again, flow goes.
    uuid = sh("nmcli -g connection.uuid connection show pnv-vi-link").strip()
    out = form(VLESS, "edit", uuid, "transport=xhttp", "port=443", f"path={bench_secrets()['VLESS_PATH']}")
    assert out["valid"], out
    data = show("pnv-vi-link", "vpn.data")
    assert "transport" not in data and "flow" not in data and data["schema"] in ("1", "2")
