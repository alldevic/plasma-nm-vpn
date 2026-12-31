# nmvpn (0.9.0, design.md, "Decided for 0.9.0"): with run-apps, a program it starts goes through the VPN or, with
# --direct, past it, whatever the connection's mode. It starts nothing where the session cannot keep its word: the
# daemon's /run/plasma-nm-vpn/session-<uuid> says so, and it goes with the session.
import os
import subprocess

import pytest

from conftest import sh
from helpers import lists_mirror, no_traces, ok, wait_for
from test_32_network import hy2
from test_60_killswitch import SERVERS, connect, daemon_of, kill_switch, names  # noqa: F401
from test_61_routing import Uplink, routing_up
from test_66_apps import NEUTRAL, USER, app_slice
from test_66_forced import CORES, DIRECT_ANY, forced

pytestmark = pytest.mark.apps
YES = {"schema": "10", "run-apps": "yes"}
NOTHING = "nothing was started"


def nmvpn(*args):
    uid = sh(f"id -u {USER}").strip()
    return subprocess.run(["setpriv", f"--reuid={USER}", f"--regid={USER}", "--init-groups", "env",
                           f"XDG_RUNTIME_DIR=/run/user/{uid}", f"DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{uid}/bus",
                           "nmvpn", *args], capture_output=True, text=True, timeout=30)


def curl(site):
    return ["curl", "-s", "-m", "5", site]


def status(uuid):
    return f"/run/plasma-nm-vpn/session-{uuid}"


@pytest.mark.parametrize("protocol", list(CORES))
def test_both_ways_in_a_split_mode(names, protocol):
    app_slice()
    mode, site = CORES[protocol]
    names.append("pnv-n-split")
    uuid = forced("pnv-n-split", mode=mode, protocol=protocol, proxied_apps="", **YES)
    with lists_mirror():
        routing_up("pnv-n-split", uuid, mode)
    assert wait_for(lambda: os.path.exists(status(uuid)), timeout=10)
    # The site is direct by the mode, so only nmvpn takes it through the server.
    assert DIRECT_ANY in sh(f"curl -s -m 5 {site}", check=False)
    cap = Uplink()
    r = nmvpn(*curl(site))
    far, lines = cap.stop()
    assert "direct site" in r.stdout and DIRECT_ANY not in r.stdout, r
    assert not far, lines
    r = nmvpn("--direct", *curl(site))
    assert DIRECT_ANY in r.stdout, r
    sh("nmcli connection down pnv-n-split")
    assert wait_for(lambda: no_traces(uuid, server_ips=SERVERS) == [], timeout=20)
    assert not os.path.exists(status(uuid))


def test_the_full_tunnel(names):
    """Past a VPN that carries everything with the setting; without it only through."""
    app_slice()
    names += ["pnv-n-full", "pnv-n-plain"]
    forced("pnv-n-full", mode="", proxied_apps="", **YES)
    assert connect("pnv-n-full").returncode == 0
    r = nmvpn(*curl(NEUTRAL))
    assert "you are" in r.stdout and DIRECT_ANY not in r.stdout, r
    r = nmvpn("--direct", *curl(NEUTRAL))
    assert DIRECT_ANY in r.stdout, r
    sh("nmcli connection down pnv-n-full")
    forced("pnv-n-plain", mode="", proxied_apps="", schema="4")
    assert connect("pnv-n-plain").returncode == 0
    r = nmvpn(*curl(NEUTRAL))
    assert "you are" in r.stdout and DIRECT_ANY not in r.stdout, r
    r = nmvpn("--direct", *curl(NEUTRAL))
    assert r.returncode == 125 and NOTHING in r.stderr and not r.stdout, r


def test_nothing_starts_without_a_way(names):
    """No VPN; a split mode without the setting, turned on after Connect included; a connection for all users."""
    app_slice()
    r = nmvpn("echo", "ran")
    assert r.returncode == 125 and NOTHING in r.stderr and not r.stdout, r
    assert nmvpn("--direct", "echo", "ran").stdout == "ran\n"
    names += ["pnv-n-off", "pnv-n-all"]
    with lists_mirror():
        uuid = forced("pnv-n-off", mode="blocked", proxied_apps="", schema="4")
        routing_up("pnv-n-off", uuid, "blocked")
        sh("nmcli connection modify pnv-n-off +vpn.data 'schema=10, run-apps=yes'")
        for way in ([], ["--direct"]):
            r = nmvpn(*way, "echo", "ran")
            assert r.returncode == 125 and "pnv-n-off" in r.stderr and NOTHING in r.stderr and not r.stdout, r
        sh("nmcli connection down pnv-n-off")
        uuid = forced("pnv-n-all", mode="blocked", owner=False, proxied_apps="", **YES)
        routing_up("pnv-n-all", uuid, "blocked")
        assert nmvpn("echo", "ran").returncode == 125 and nmvpn("--direct", "echo", "ran").returncode == 125


def test_the_program_itself(names):
    """Its own exit code, arguments as given, its unit in the user's app.slice; none for root."""
    app_slice()
    r = nmvpn("--direct", "sh", "-c", 'cat /proc/self/cgroup; echo "$1"; exit 7', "x", "a  b")
    assert r.returncode == 7 and "/app.slice/app-nmvpn\\x2ddirect-" in r.stdout and r.stdout.endswith("a  b\n"), r
    assert nmvpn("--direct", "pnv-no-such-program").returncode == 127
    r = subprocess.run(["nmvpn", "--direct", "true"], capture_output=True, text=True)
    assert r.returncode == 125 and "not as root" in r.stderr, r


def test_status_and_check(names):
    """0.10.0: what is up, by its name and mode, and where an address goes, with the exit status for scripts; neither
    starts a program."""
    r = nmvpn("--status")
    assert r.returncode == 1 and r.stdout == "No VPN connection of plasma-nm-vpn is up.\n", r
    r = nmvpn("--check", "https://203.0.113.1/page")
    assert r.returncode == 1 and r.stdout.startswith("203.0.113.1 goes directly: no VPN"), r
    for site, why in (("two words", "not a site or an address"), ("none.stand.test", "not found (DNS)")):
        r = nmvpn("--check", site)
        assert r.returncode == 125 and why in r.stderr and not r.stdout, r
    r = nmvpn("--status", "echo", "ran")
    assert r.returncode == 125 and not r.stdout, r

    names.append("pnv-n-up")
    uuid = hy2("pnv-n-up", data={"kill-switch": "yes"})
    assert connect("pnv-n-up").returncode == 0
    r = nmvpn("--status")
    assert r.returncode == 0 and r.stdout == "“pnv-n-up” is up: Hysteria2, all traffic through the VPN; the kill switch is on.\n", r
    r = nmvpn("--check", "stand.test")
    assert r.returncode == 0 and r.stdout.endswith(") goes through the VPN “pnv-n-up”: all traffic goes there.\n"), r
    r = nmvpn("--check", "192.168.77.1")
    assert r.returncode == 1 and " goes past the VPN, through stand-cli: " in r.stdout, r
    r = nmvpn("--check", "2001:db8:113::1")
    assert r.returncode == 2 and " goes nowhere: the VPN carries no IPv6" in r.stdout, r

    sh(f"kill -9 {daemon_of(uuid)}")
    try:
        assert wait_for(lambda: nmvpn("--status").returncode == 2, timeout=30) and kill_switch(uuid)
        out = nmvpn("--status").stdout
        assert "The kill switch of “pnv-n-up”, which is not up, blocks the traffic: " in out, out
        r = nmvpn("--check", "203.0.113.1")
        assert r.returncode == 2 and "203.0.113.1 goes nowhere: the kill switch" in r.stdout, r
    finally:
        sh("plasma-nm-vpn-guard --clear", check=False)
    assert nmvpn("--status").returncode == 1


def test_the_status_goes_with_a_killed_daemon(names):
    names.append("pnv-n-kill")
    uuid = forced("pnv-n-kill", mode="", proxied_apps="", **YES)
    assert connect("pnv-n-kill").returncode == 0
    assert wait_for(lambda: os.path.exists(status(uuid)), timeout=10)
    assert ok(f"test $(stat -c %a {status(uuid)}) = 644")
    sh(f"kill -9 {daemon_of(uuid)}")
    assert wait_for(lambda: not os.path.exists(status(uuid)), timeout=30)
