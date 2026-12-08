# Applications forced through the VPN (11.9–11.13, design.md, "Decided for 0.5.0"): on a connection for one user in a
# split mode, a unit of a listed application, emulated as test_66_apps does, puts its cgroup into forced_<uuid>; its
# sockets get the forced mark and leave by the forced path alone (sing-box: a TUN of its own whose inbound's only
# route is the proxy), whatever the mode would send direct. The oracle is the uplink: nothing of the application's
# flows on it. A connection for all users, a never-default one and a core without the path refuse the profile.
import os
import subprocess

import pytest

from conftest import sh
from helpers import cursor, journal, lists_mirror, no_traces, ok, wait_for
from test_32_network import hy2
from test_50_xray import vless
from test_60_killswitch import SERVERS, connect, daemon_of, names  # noqa: F401
from test_61_routing import Uplink, routing_up
from test_66_apps import NEUTRAL, UNIT, USER, app_slice, run_in

pytestmark = [pytest.mark.routing, pytest.mark.test_build]


# A site the mode sends direct that the protocol's bench server reaches: the neutral one for sing-box in "only blocked
# sites"; a Russian one in "all except Russian sites" for xray, whose bench server reaches no neutral site.
CORES = {"hysteria2": ("blocked", NEUTRAL), "vless": ("except-ru", "http://5.255.255.77/")}
DIRECT_ANY = "you are 192.0.2.2"


def forced(name, mode="blocked", owner=True, protocol="hysteria2", **data):
    fields = {"schema": "5", "routing": mode, "proxied-apps": "pnv-probe", **data}
    uuid = hy2(name, data=fields) if protocol == "hysteria2" else vless(name, **fields)
    if owner:
        subprocess.run(["nmcli", "connection", "modify", name, "connection.permissions", f"user:{USER}"], check=True)
    return uuid


def forced_tun(uuid):
    return f"pnv-{uuid[:8]}f"


@pytest.mark.parametrize("protocol", list(CORES))
def test_a_forced_application_goes_through_the_proxy(names, protocol):
    path = app_slice()
    mode, site = CORES[protocol]
    names.append("pnv-f-sb")
    uuid = forced("pnv-f-sb", mode=mode, protocol=protocol)
    with lists_mirror():
        since = routing_up("pnv-f-sb", uuid, mode)
    # sing-box by a TUN of its own; xray by the main TUN with a source of its own (11.10).
    path_ = forced_tun(uuid) if protocol == "hysteria2" else f"pnv-{uuid[:8]} at 198.1"
    assert f"[{uuid}] applications through the VPN: 1, by {path_}" in journal(since, "GLIB_DOMAIN=plasma-nm-vpn")
    # The site is direct by the mode; the forced application reaches it from the server's side.
    assert DIRECT_ANY in sh(f"curl -s -m 5 {site}", check=False)
    cap = Uplink()
    out = run_in(os.path.join(path, UNIT), site)
    far, lines = cap.stop()
    assert "direct site" in out and DIRECT_ANY not in out, out
    assert not far, lines
    # The same name outside the owner's app.slice follows the mode.
    assert DIRECT_ANY in run_in(f"/sys/fs/cgroup/system.slice/{UNIT}", site)
    sh("nmcli connection down pnv-f-sb")
    assert wait_for(lambda: not ok(f"ip link show {forced_tun(uuid)}") and "0x52" not in sh("ip rule; ip -6 rule"),
                    timeout=20)
    assert no_traces(uuid, server_ips=SERVERS) == []


@pytest.mark.parametrize("why", ["all users", "never-default"])
def test_refused_where_it_cannot_hold(names, why):
    names.append("pnv-f-no")
    uuid = forced("pnv-f-no", owner=why != "all users")
    if why == "never-default":
        sh("nmcli connection modify pnv-f-no ipv4.never-default yes")
    since = cursor()
    assert connect("pnv-f-no").returncode != 0
    assert "applications through the VPN refused" in journal(since, "GLIB_DOMAIN=plasma-nm-vpn")
    assert not ok(f"ip link show {forced_tun(uuid)}")


def test_nothing_to_force_in_the_full_tunnel(names):
    names.append("pnv-f-full")
    uuid = hy2("pnv-f-full", data={"schema": "5", "proxied-apps": "pnv-probe"})
    subprocess.run(["nmcli", "connection", "modify", "pnv-f-full", "connection.permissions", f"user:{USER}"], check=True)
    since = cursor()
    assert connect("pnv-f-full").returncode == 0
    assert "the list changes nothing" in journal(since, "GLIB_DOMAIN=plasma-nm-vpn")
    assert not ok(f"ip link show {forced_tun(uuid)}")


def test_nothing_left_after_the_daemon_dies(names):
    """Without the kill switch a kill -9 of the daemon leaves nothing of the forced path (--daemon-gone)."""
    app_slice()
    names.append("pnv-f-kill")
    uuid = forced("pnv-f-kill", **{"kill-switch": "no"})
    with lists_mirror():
        routing_up("pnv-f-kill", uuid, "blocked")
    assert ok(f"ip link show {forced_tun(uuid)}")
    sh(f"kill -9 {daemon_of(uuid)}")
    assert wait_for(lambda: not ok(f"ip link show {forced_tun(uuid)}"), timeout=30)
    assert wait_for(lambda: "0x52" not in sh("ip rule; ip -6 rule"), timeout=10)
    assert f"forced_{uuid.replace('-', '_')}" not in sh("nft list sets inet plasma_nm_vpn", check=False)
