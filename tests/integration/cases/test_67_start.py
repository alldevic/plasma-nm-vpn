# The VPN at system start (0.6.1): the updater puts the chosen connection into the secondaries of the bench's wired and
# Wi-Fi connections, keeping the user's own secondaries and the networks' secrets, and NetworkManager brings it up with
# the network; a VPN that fails to start fails the network too; "Do not connect" takes out only what the updater put.
# pnv gets what Debian's polkit rule gives an active local user of sudo (settings.modify.system).
import json
import os
import shlex

import pytest

from conftest import sh
from helpers import wait_for
from test_67_subscription_merge import SIGNATURES, URL, connections, link, merge_env, serve, session  # noqa: F401

pytestmark = pytest.mark.apps

RULE = "/etc/polkit-1/rules.d/90-pnv-test-system.rules"
USERS = "0c3b9b41-7c5e-4b57-9a40-5d6c1b2e7f10"  # a secondary the user set in plasma-nm
SIGNATURES["SetStart"] = "ss"


def bases():
    return [n for n in ("stand", "stand-wifi") if sh(f"nmcli -g connection.id connection show {n}", check=False).strip()]


def secondaries(name):
    return sh(f"nmcli -g connection.secondaries connection show {name}").strip()


def state(name):
    return sh(f"nmcli -g GENERAL.STATE connection show {shlex.quote(name)}", check=False).strip()


def all_bases():
    """Every wired and Wi-Fi connection's secondaries: the updater sets them on all, the VM's own NIC's included."""
    out = {}
    for line in sh("nmcli -g UUID,TYPE connection show").splitlines():
        uuid, kind = line.split(":", 1)
        if kind in ("802-3-ethernet", "802-11-wireless"):
            out[uuid] = sh(f"nmcli -g connection.secondaries connection show {uuid}").strip()
    return out


@pytest.fixture
def system_rule():
    with open(RULE, "w") as f:
        f.write('polkit.addRule(function(action, subject) {\n'
                '  if (subject.user == "pnv" && action.id == "org.freedesktop.NetworkManager.settings.modify.system")\n'
                '    return polkit.Result.YES;\n});\n')
    psk = sh("nmcli -s -g 802-11-wireless-security.psk connection show stand-wifi", check=False).strip()
    before = all_bases()
    sh(f"nmcli connection modify stand connection.secondaries {USERS}")
    yield {"psk": psk, "before": before}
    os.remove(RULE)
    for uuid, secondaries in before.items():
        sh(f"nmcli connection modify {uuid} connection.secondaries '{secondaries}'", check=False)
    sh("nmcli -w 30 connection up stand", check=False)


def started(state_dir, sid, server):
    r = session(state_dir, [["SetStart", sid, server], ["wait", 5], ["List"]])
    return json.loads(r[-1]["out"])[0]


def test_the_vpn_at_start(merge_env, system_rule):
    serve([link(443, "S0"), link(4999, "S1")])
    r = session(merge_env, [["Add", URL, "false"], ["wait", 4], ["Servers", "@0"]])
    sid = r[0]["out"]
    ids = {s["remark"]: s["identity"] for s in json.loads(r[-1]["out"])["servers"]}
    good, bad = connections()["Стенд – S0"]["uuid"], connections()["Стенд – S1"]["uuid"]

    s = started(merge_env, sid, ids["S0"])
    assert s["start"] == ids["S0"] and s["start-refused"] == [], s
    assert secondaries("stand") == f"{USERS},{good}"
    for name in bases()[1:]:
        assert secondaries(name) == good
    assert sh("nmcli -s -g 802-11-wireless-security.psk connection show stand-wifi", check=False).strip() == system_rule["psk"]

    # The made-up secondary names no connection, which would fail the network: ours alone comes up with it.
    sh("nmcli connection modify stand connection.secondaries ''")
    started(merge_env, sid, ids["S0"])
    sh("nmcli -w 30 connection down stand")
    sh("nmcli -w 90 connection up stand")
    assert wait_for(lambda: state("Стенд – S0") == "activated", timeout=60), state("Стенд – S0")
    sh(f"nmcli -w 30 connection down {good}")

    # A VPN that fails to start fails the network too, as the help button says: S1's profile refused at Connect.
    started(merge_env, sid, ids["S1"])
    assert secondaries("stand") == bad
    sh(f"nmcli connection modify {bad} +vpn.data pnv-no-such-key=1")
    sh("nmcli -w 30 connection down stand")
    sh("nmcli -w 60 connection up stand", check=False)
    assert wait_for(lambda: state("stand") != "activating", timeout=60)
    assert state("stand") != "activated" and state("Стенд – S1") != "activated"

    sh(f"nmcli connection modify stand connection.secondaries {USERS},{bad}")
    s = started(merge_env, sid, "")
    assert s["start"] == "" and secondaries("stand") == USERS, s
    stand = sh("nmcli -g connection.uuid connection show stand").strip()
    assert all_bases() == {**system_rule["before"], stand: USERS}

