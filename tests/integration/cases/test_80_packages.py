# Package removal (2.7): removing the core package brings its connections down and leaves no trace; removing
# plasma-nm-vpn-common leaves no table behind. The packages are installed again afterwards.
import glob

import pytest

from conftest import sh
from helpers import data_dir, no_traces, units, wait_for
from test_32_network import connect
from test_60_killswitch import make

pytestmark = pytest.mark.packages

DEBS = "/root/debs"


@pytest.fixture
def reinstall():
    yield
    # Removing common takes every core package with it: all of them come back, as prepare installed them.
    debs = [glob.glob(f"{DEBS}/plasma-nm-vpn-{p}_*.deb")[0] for p in ("common", "sb", "amneziawg", "xray")]
    sh(f"apt-get -o DPkg::Lock::Timeout=300 install -y -q {' '.join(debs)}", timeout=600)
    for name in sh("nmcli -g NAME connection show").split():
        if name.startswith("pnv-p-remove"):
            sh(f"nmcli connection delete {name}", check=False)


def services(core):
    """The service types the core package declares (its data file services, 8.12)."""
    return [l for l in open(f"{data_dir()}/{core}/services").read().splitlines() if l and not l.startswith("#")]


def test_remove_the_core_package_then_common(reinstall):
    """A connection of every service type of plasma-nm-vpn-sb is up; removing the package brings each down."""
    uuids = {}
    for i, service in enumerate(services("sb")):
        name = f"pnv-p-remove{i}"
        uuids[name] = make(service.rsplit(".", 1)[1], name, kill_switch="no")
        sh(f"nmcli connection modify {name} ipv4.never-default {'no' if i == 0 else 'yes'}")
        assert connect(name).returncode == 0
        assert units(uuids[name])
    out = sh("apt-get -o DPkg::Lock::Timeout=300 remove -y -q plasma-nm-vpn-sb 2>&1", timeout=600)
    for name, uuid in uuids.items():
        assert uuid in out.split("brought down", 1)[1].split(",", 1)[0], out
        assert sh(f"nmcli -g GENERAL.STATE connection show {name}").strip() == ""
        assert no_traces(uuid) == []
    sh("nft add table inet plasma_nm_vpn && nft add chain inet plasma_nm_vpn tst-left")
    sh("touch /run/plasma-nm-vpn/guard-status")
    sh("apt-get -o DPkg::Lock::Timeout=300 remove -y -q plasma-nm-vpn-common", timeout=600)
    assert sh("nft list table inet plasma_nm_vpn 2>&1 || true").count("chain") == 0
    assert not wait_for(lambda: sh("test -e /run/plasma-nm-vpn/guard-status && echo yes || true").strip(), timeout=1)
