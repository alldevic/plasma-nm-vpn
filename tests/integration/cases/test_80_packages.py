# Package removal (2.7): removing the package brings its connections down and leaves no trace and no table behind, and
# (9.21) no unit, no updater in a user's session, and after purge no rule lists. One package from 0.7.0. It is installed
# again afterwards.
import glob
import gzip
import os
import re
import subprocess

import pytest

from conftest import sh
from helpers import data_dir, no_traces, ok, units, wait_for
from test_32_network import connect
from test_60_killswitch import make

pytestmark = [pytest.mark.system, pytest.mark.packages]

DEBS = "/root/debs"
STORE = "/var/cache/plasma-nm-vpn"
APT = "apt-get -o DPkg::Lock::Timeout=300 -y -q"


@pytest.fixture
def reinstall():
    """The package again afterwards, as prepare installed it, with the rule lists that a purge takes."""
    sh(f"cp -a {STORE} /root/store-saved", check=False)
    yield
    sh(f"{APT} install {glob.glob(f'{DEBS}/plasma-nm-vpn_*.deb')[0]}", timeout=600)
    sh(f"rm -rf {STORE} && mv /root/store-saved {STORE}", check=False)
    for name in sh("nmcli -g NAME connection show").split():
        if name.startswith("pnv-p-remove"):
            sh(f"nmcli connection delete {name}", check=False)


def services(core):
    """The service types a core's daemon declares (its data file services, 8.12)."""
    return [l for l in open(f"{data_dir()}/{core}/services").read().splitlines() if l and not l.startswith("#")]


def test_nmvpn_is_documented():
    """0.10.0: the manual page and the completions are in the package and name every option of --help."""
    files = sh("dpkg -L plasma-nm-vpn").split()
    options = set(re.findall(r"--[a-z]+", sh("nmvpn --help"))) - {"--help"}
    assert options == {"--direct", "--status", "--check"}
    for path in ("/usr/share/man/man1/nmvpn.1.gz", "/usr/share/bash-completion/completions/nmvpn",
                 "/usr/share/zsh/vendor-completions/_nmvpn"):
        assert path in files, path
        if os.path.exists(path):  # an image may leave the manual pages out
            text = (gzip.open if path.endswith(".gz") else open)(path, "rt").read().replace("\\-", "-")
            assert not [o for o in options if o not in text], path


def test_remove(reinstall):
    """A connection of every service type of two cores is up; removing the package brings each down."""
    uuids = {}
    for i, service in enumerate(services("sb") + services("xray")):
        name = f"pnv-p-remove{i}"
        uuids[name] = make(service.rsplit(".", 1)[1], name, kill_switch="no")
        sh(f"nmcli connection modify {name} ipv4.never-default {'no' if i == 0 else 'yes'}")
        assert connect(name).returncode == 0
        assert units(uuids[name])
    sh("nft add table inet plasma_nm_vpn && nft add chain inet plasma_nm_vpn tst-left")
    sh("touch /run/plasma-nm-vpn/guard-status")
    out = sh(f"{APT} remove plasma-nm-vpn 2>&1", timeout=600)
    for name, uuid in uuids.items():
        assert uuid in out.split("brought down", 1)[1].split(",", 1)[0], out
        assert sh(f"nmcli -g GENERAL.STATE connection show {name}").strip() == ""
        assert no_traces(uuid) == []
    assert sh("nft list table inet plasma_nm_vpn 2>&1 || true").count("chain") == 0
    assert not wait_for(lambda: sh("test -e /run/plasma-nm-vpn/guard-status && echo yes || true").strip(), timeout=1)


def test_purge_of_the_old_names(reinstall):
    """0.8.0: purging a package of a release before 0.7.0 runs this for the units that are now this package's; they
    start at the next boot all the same."""
    sockets = [f"plasma-nm-vpn-{s}.socket" for s in ("fetch", "probe-sb", "probe-xray")]
    try:
        sh(f"DPKG_MAINTSCRIPT_PACKAGE=plasma-nm-vpn-common deb-systemd-helper purge {' '.join(sockets)} "
           "plasma-nm-vpn-lists.timer && systemctl daemon-reload")
        assert not glob.glob("/etc/systemd/system/*.wants/plasma-nm-vpn-*")
        wanted = sh("systemctl show -p Wants --value sockets.target timers.target").split()
        assert set(sockets + ["plasma-nm-vpn-lists.timer"]) <= set(wanted), wanted
    finally:
        sh(f"systemctl enable {' '.join(sockets)} plasma-nm-vpn-lists.timer")


def test_purge_with_the_resolver_up(reinstall):
    """10.23: an AmneziaWG routing session runs its resolver; purging the package brings it down and leaves no unit,
    set or address of the resolver, and none of its mount points in /run."""
    from helpers import lists_mirror
    from test_61_routing import routing_up
    from test_63_routing_awg import routed
    with lists_mirror():
        uuid = routed("pnv-p-remove-awg", "except-ru")
        routing_up("pnv-p-remove-awg", uuid, "except-ru")
    assert wait_for(lambda: [u for u in units(uuid) if "resolver" in u], timeout=20)
    sh(f"{APT} purge plasma-nm-vpn", timeout=600)
    assert no_traces(uuid, server_ips=("198.51.100.1",)) == []
    assert uuid.replace("-", "_") not in sh("nft list sets inet plasma_nm_vpn 2>/dev/null || true")
    assert not ok("test -e /run/plasma-nm-vpn-resolver")


UNITS = ["plasma-nm-vpn-lists.timer", "plasma-nm-vpn-fetch.socket",
         # Each proxy core's probe socket (11.18).
         "plasma-nm-vpn-probe-sb.socket", "plasma-nm-vpn-probe-xray.socket"]

def test_purge(reinstall):
    """The timer and the sockets run from installation; purge stops the updater of another user's session and leaves
    no unit and no rule lists."""
    for unit in UNITS:
        assert sh(f"systemctl is-enabled {unit}").strip() == "enabled", unit
        assert sh(f"systemctl is-active {unit}").strip() == "active", unit
    updater = subprocess.Popen(["sudo", "-u", "pnv", "env", "PNV_UPDATER_DELAY=3600", "dbus-run-session", "--",
                                "/usr/lib/plasma-nm-vpn/plasma-nm-vpn-updater"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        assert wait_for(lambda: sh("pgrep -u pnv -x plasma-nm-vpn-u || true").strip())
        sh(f"{APT} purge plasma-nm-vpn", timeout=600)
        assert wait_for(lambda: updater.poll() is not None, timeout=10)
        # The bench's own amneziawg-go keeps its socket in /run/amneziawg: another AmneziaWG on the machine (10.2).
        assert ok("test -S /run/amneziawg/awg-srv.sock") and ok("ip netns exec stand ip link show awg-srv")
        assert sh("systemctl list-unit-files 'plasma-nm-vpn*' --no-legend || true").strip() == ""
        assert sh("systemctl list-units 'plasma-nm-vpn*' --all --no-legend || true").strip() == ""
        assert sh(f"ls -d {STORE} /var/lib/private/plasma-nm-vpn-lists /var/lib/plasma-nm-vpn-lists "
                  "/run/plasma-nm-vpn-fetch.sock /run/plasma-nm-vpn-probe-sb.sock /run/plasma-nm-vpn-probe-xray.sock "
                  "/usr/share/dbus-1/services/io.github.alldevic.PlasmaNmVpn.service "
                  "2>/dev/null || true").strip() == ""
    finally:
        if updater.poll() is None:
            updater.kill()
