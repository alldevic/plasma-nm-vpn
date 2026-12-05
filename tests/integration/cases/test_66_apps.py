# Applications that go directly (10.19): the watcher of the owner's app.slice. On a connection for one user, a unit
# named as a listed application's, emulated here by creating its cgroup, puts its cgroup's id into the session's
# apps_ set, and leaves it when the cgroup goes; a lookalike and another application do not. A connection for all
# users ignores the list and says so in its banner. The marking that uses the set comes with 10.20.
import os
import subprocess

import pytest

from conftest import sh
from helpers import journal, wait_for
from test_32_network import hy2
from test_60_killswitch import names  # noqa: F401
from test_61_routing import banner, up

pytestmark = pytest.mark.routing

USER = "pnv"
SHARED = "Applications in your lists are ignored: this connection is for all users."


def app_slice():
    uid = int(sh(f"id -u {USER}").strip())
    path = f"/sys/fs/cgroup/user.slice/user-{uid}.slice/user@{uid}.service/app.slice"
    if not os.path.isdir(path):
        pytest.skip(f"no session of {USER}")
    return path


def elements(uuid):
    return sh(f"nft list set inet plasma_nm_vpn apps_{uuid.replace('-', '_')}", check=False)


def profile(name, owner=True):
    uuid = hy2(name, data={"schema": "4", "direct-apps": "pnv-probe, org.kde.dolphin"})
    if owner:
        subprocess.run(["nmcli", "connection", "modify", name, "connection.permissions", f"user:{USER}"], check=True)
    return uuid


def test_the_watcher_follows_listed_units(names):
    path = app_slice()
    names.append("pnv-p-apps")
    uuid = profile("pnv-p-apps")
    since = up("pnv-p-apps", uuid)
    assert wait_for(lambda: "applications: following 2" in journal(since, "GLIB_DOMAIN=plasma-nm-vpn"), timeout=10)
    units = {"app-pnv\\x2dprobe@pnvtest1.service": True, "app-pnv\\x2dprobe-4711.scope": True,
             "app-pnv-probe@pnvtest2.service": False, "app-org.kde.konsole@pnvtest3.service": False}
    try:
        for unit in units:
            os.mkdir(os.path.join(path, unit))
        # The set takes ids; nft lists them as the cgroups' paths.
        for unit, listed in units.items():
            if listed:
                assert wait_for(lambda: f"app.slice/{unit}\"" in elements(uuid), timeout=5), (unit, elements(uuid))
            else:
                assert f"app.slice/{unit}\"" not in elements(uuid), unit
        gone = "app-pnv\\x2dprobe@pnvtest1.service"
        os.rmdir(os.path.join(path, gone))
        assert wait_for(lambda: f"app.slice/{gone}\"" not in elements(uuid), timeout=5)
    finally:
        for unit in units:
            if os.path.isdir(os.path.join(path, unit)):
                os.rmdir(os.path.join(path, unit))
    sh("nmcli connection down pnv-p-apps")
    assert wait_for(lambda: f"apps_{uuid.replace('-', '_')}" not in sh("nft list sets inet plasma_nm_vpn"), timeout=10)


def test_a_connection_for_all_users_ignores_them(names):
    app_slice()
    names.append("pnv-p-shared")
    uuid = profile("pnv-p-shared", owner=False)
    since = up("pnv-p-shared", uuid)
    assert "applications: ignored" in journal(since, "GLIB_DOMAIN=plasma-nm-vpn")
    assert SHARED in banner("pnv-p-shared")
    assert f"apps_{uuid.replace('-', '_')}" not in sh("nft list sets inet plasma_nm_vpn")
