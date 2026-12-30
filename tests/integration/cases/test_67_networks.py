# The networks and the VPN (0.9.0): a connection of the user's own comes up with the networks; in one "without the VPN" a
# VPN that came up by itself goes and one the user connected stays; a new network, and one NetworkManager did not let the
# updater change, get it from the updater itself. The moves are profiles on the bench's wired link.
import json
import os
import subprocess
import time

import pytest

from conftest import sh
from editors import driver, user_driver
from test_67_start import all_bases, secondaries, state, system_rule  # noqa: F401
from test_67_subscription_merge import SIGNATURES, link, merge_env, session  # noqa: F401
from test_69_notifications import control, shown  # noqa: F401

pytestmark = pytest.mark.apps

SIGNATURES.update({"SetStart": "ss", "Networks": "", "SetNetwork": "sb", "ImportLink": "sss"})
NOTE = "/run/user/1000/plasma-nm-vpn-by-itself"
RELEASE = "/etc/polkit-1/rules.d/90-pnv-test-release.rules"
OFFICE = "pnv-office"
UP = ["sh", "nmcli -g NAME,STATE connection show --active"]


def uuid_of(name):
    return sh(f"nmcli -g connection.uuid connection show {name}").strip()


@pytest.fixture
def office(merge_env, system_rule, control):
    if os.path.exists(NOTE):
        os.remove(NOTE)
    # The made-up secondary of test_67_start would fail the network.
    sh("nmcli connection modify stand connection.secondaries ''")
    sh(f"nmcli connection clone stand {OFFICE} && nmcli connection modify {OFFICE} connection.autoconnect no")
    r = session(merge_env, [["ImportLink", link(443, "Own"), "", json.dumps({"dns": "203.0.113.1"})]])
    yield merge_env, json.loads(r[0]["out"])["uuid"]
    # No secondary left to come up, and to leave its block, with the moves after this.
    sh("nmcli connection modify stand connection.secondaries ''; nmcli -w 30 connection up stand; plasma-nm-vpn-guard --clear", check=False)
    sh(f"nmcli connection delete {OFFICE}", check=False)
    if os.path.exists(RELEASE):
        os.remove(RELEASE)


def desktop(folder, steps):
    """With a notification server where there is one: without it each popup waits a minute for Plasma's."""
    path = os.path.join(folder, "notes")
    sink = [user_driver("pnv-notify-sink"), path] if driver("pnv-notify-sink") else ()
    return session(folder, steps, sink=sink), [n["body"] for n in shown(path)] if sink else None


def without_all_but(*names):
    keep = [uuid_of(n) for n in names]
    return [["SetNetwork", uuid, "true"] for uuid in all_bases() if uuid not in keep]


def move(name):
    return [["sh", f"nmcli -w 90 connection up {name}"], ["wait", 6], UP]


def ups(r):
    return [s["out"] for s in r if s["out"] and "stand" in s["out"] and s["out"].count("\n") > 1]


def test_a_network_without_the_vpn(office):
    folder, own = office
    r = session(folder, [["SetStart", "", own], *without_all_but("stand"), ["wait", 4], ["Networks"]])
    n = json.loads(r[-1]["out"])
    assert n["start"] == {"id": "", "server": own}, n
    assert [c["login"] for c in n["connections"] if c["uuid"] == own] == [False], n
    nets = {x["name"]: x for x in n["networks"]}
    assert not nets["stand"]["without"] and nets["stand"]["active"] and nets[OFFICE]["without"], n
    assert secondaries("stand") == own and secondaries(OFFICE) == ""

    # By itself: gone in the office; back at home.
    r = session(folder, [*move("stand"), *move(OFFICE), *move("stand")])
    home, out, back = ups(r)
    assert "Own:activated" in home and "Own" not in out and "Own:activated" in back, (home, out, back)

    # The updater started again in the same login still knows.
    out = ups(session(folder, move(OFFICE)))[0]
    assert "Own" not in out, out


def test_a_vpn_the_user_connected(office):
    folder, own = office
    r = session(folder, [["SetStart", "", own], *without_all_but("stand"), ["wait", 4],
                         ["sh", f"nmcli -w 60 connection up {own}"], *move(OFFICE)])
    assert "Own:activated" in ups(r)[-1], r


def test_the_kill_switch_in_a_network_without_the_vpn(office):
    """NetworkManager takes a secondary down with its network, and the kill switch stays: the owner releases it without a
    password there, and only that block."""
    folder, own = office
    sh(f"nmcli connection modify {own} +vpn.data kill-switch=yes")
    # What an active session has.
    with open(RELEASE, "w") as f:
        f.write('polkit.addRule(function(action, subject) {\n'
                '  if (subject.user == "pnv" && action.id == "io.github.alldevic.plasma-nm-vpn.guard.release")\n'
                '    return polkit.Result.YES;\n});\n')
    r, notes = desktop(folder, [["SetStart", "", own], *without_all_but("stand"), ["wait", 4], *move("stand"), *move(OFFICE)])
    assert "Own:activated" in ups(r)[0] and "Own" not in ups(r)[1], r
    assert notes is None or len(notes) == 1 and OFFICE in notes[0] and "“Own” had connected by itself" in notes[0], notes
    assert own not in sh("cat /run/plasma-nm-vpn/guard-status", check=False) and own not in sh("nft list ruleset")

    # Not ours, not from a change of network: refused.
    status = "/run/plasma-nm-vpn/guard-status"
    with open(status, "a") as f:
        f.write(f"[{own}]\nversion=1\nstate=blocked\nreason=gave-up\nsince=1\n")
    assert subprocess.run(["plasma-nm-vpn-guard", "--release", own]).returncode == 1
    # polkit decides by the first argument: nothing else gets in with it.
    for more in (["--clear"], [f"--clear={own}"], ["--daemon-gone", own], ["--release", own]):
        r = subprocess.run(["sudo", "-u", "pnv", "sh", "-c", 'pkexec "$@"; exit $?', "sh", "/usr/bin/plasma-nm-vpn-guard", "--release", own, *more],
                           capture_output=True, text=True)
        assert r.returncode == 2 and "nothing else" in r.stderr, (more, r)
        assert own in open(status).read(), more
    sh(f"sed -i s/gave-up/network-change/ {status}; nmcli connection modify {own} connection.permissions user:root")
    assert subprocess.run(["env", "PKEXEC_UID=1000", "plasma-nm-vpn-guard", "--release", own]).returncode == 1
    sh(f"plasma-nm-vpn-guard --clear {own}")


def test_a_new_network(office):
    folder, own = office
    r = session(folder, [["SetStart", "", own], ["wait", 4],
                         ["sh", "nmcli connection clone stand pnv-new && nmcli connection modify pnv-new connection.secondaries '' && "
                                "nmcli -w 60 connection up pnv-new"], ["wait", 15], UP])
    try:
        assert "Own:activated" in r[-1]["out"], r
        assert secondaries("pnv-new") == own
    finally:
        sh("nmcli connection delete pnv-new", check=False)


def test_networks_not_ours_to_change(office):
    """Without the right to change system connections the updater brings the VPN up itself, once in each network."""
    folder, own = office
    rule = "/etc/polkit-1/rules.d/10-pnv-test-refused.rules"
    with open(rule, "w") as f:
        f.write('polkit.addRule(function(action, subject) {\n'
                '  if (subject.user == "pnv" && action.id == "org.freedesktop.NetworkManager.settings.modify.system")\n'
                '    return polkit.Result.NO;\n});\n')
    time.sleep(1)
    try:
        r = session(folder, [["SetStart", "", own], ["wait", 4], ["Networks"], *move(OFFICE), *move(OFFICE)])
        nets = {x["name"]: x for x in json.loads(r[1]["out"])["networks"]}
        assert nets["stand"]["refused"] and secondaries("stand") == "", nets
        assert "Own:activated" in ups(r)[0], r
    finally:
        os.remove(rule)
