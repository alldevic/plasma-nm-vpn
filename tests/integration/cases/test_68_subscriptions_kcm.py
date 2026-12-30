# The subscriptions module (9.20): the installed System Settings module, driven offscreen as the ordinary user pnv in
# a session bus of its own. Nothing starts the updater: D-Bus starts it for the module, as on a desktop.
import json
import subprocess

import pytest

from conftest import sh
from editors import driver, form, user_driver
from test_67_start import USERS, all_bases, secondaries, system_rule  # noqa: F401
from test_67_subscription_merge import SIGNATURES, URL, connections, link, merge_env, serve, session  # noqa: F401
from test_69_notifications import control, state_of  # noqa: F401

pytestmark = pytest.mark.apps


def kcm(state, steps, env=()):
    # The updater D-Bus started holds the session's output open: it goes when the module does.
    r = subprocess.run(["sudo", "-u", "pnv", "env", f"XDG_STATE_HOME={state}", "PNV_UPDATER_DELAY=3600", *env,
                        "QT_QPA_PLATFORM=offscreen", "dbus-run-session", "--", "sh", "-c",
                        '"$0" "$1"; r=$?; pkill -x plasma-nm-vpn-u; exit $r', user_driver("pnv-kcm-form"), json.dumps(steps)],
                       capture_output=True, text=True, timeout=300)
    assert r.returncode == 0, r.stderr
    return [json.loads(line) for line in r.stdout.splitlines() if line.startswith("{")]


@pytest.fixture
def kcm_env(merge_env):
    if not driver("pnv-kcm-form"):
        pytest.skip("no module test driver (test build with the editors)")
    yield merge_env


def test_added_in_the_module(kcm_env):
    state = kcm_env
    serve([link(20000 + i, f"S{i}") for i in range(12)] + ["vmess://e30="])
    first, chosen = kcm(state, [["add", URL], ["wait", 6], ["state"],
                                ["check", ["S0", "S1", "S11"]], ["wait", 3],
                                ["defaults", {"routing": "except-ru", "kill-switch": True, "dns": "203.0.113.1"}],
                                ["wait", 3], ["state"]])
    assert first["subscriptions"] == 1 and first["selected"] == "Стенд", first
    assert "Работы 10.12" in first["announce"] and "t.me" in first["links"], first
    assert "elsewhere.example" in first["otherUrls"], first
    assert first["usable"].startswith("12 of 13") or first["usable"].startswith("12 из 13"), first
    rows = {row[0]: row for row in first["servers"]}
    assert sum(1 for row in first["servers"] if row[3]) == 10, first["servers"]
    assert any(not row[3] and row[2].startswith(("Skipped", "Пропущен")) for row in first["servers"]), first["servers"]
    assert rows["S0"][1] == "Hysteria2", rows

    conns = connections()
    assert sorted(conns) == ["Стенд – S0", "Стенд – S1", "Стенд – S11"], sorted(conns)
    s0 = conns["Стенд – S0"]["data"]
    assert s0["routing"] == "except-ru" and s0["kill-switch"] == "yes" and s0["dns"] == "203.0.113.1", s0
    assert [row[0] for row in chosen["servers"] if row[3]] == ["S0", "S1", "S11"], chosen["servers"]

    (gone,) = kcm(state, [["wait", 2], ["remove", True], ["wait", 2], ["state"]])
    assert gone["subscriptions"] == 0, gone
    assert connections() == {}


def test_shared_settings(kcm_env):
    """0.8.1: the settings hold for every connection of the subscription, "(auto)" too; edits outlive an update in the
    background; a connection with its own value is named and can be brought back."""
    state = kcm_env
    serve([link(443, "S0"), link(4999, "S1")])
    first, edited, applied = kcm(state, [
        ["add", URL], ["wait", 6], ["auto"], ["wait", 3], ["state"],
        ["set", "privateDirect", True], ["set", "hwid", True], ["wait", 2], ["state"],
        ["apply"], ["wait", 2], ["state"]])
    assert not first["unsaved"] and not first["shared"]["private-direct"], first
    assert edited["unsaved"] and edited["shared"]["private-direct"], edited
    assert not applied["unsaved"] and "3" in applied["applied"], applied
    conns = connections()
    assert len(conns) == 3 and all(c["data"].get("private-direct") == "yes" for c in conns.values()), conns

    sh(f"nmcli connection modify {conns['Стенд – S1']['uuid']} -vpn.data private-direct +vpn.data kill-switch=no")
    before, after = kcm(state, [["wait", 2], ["state"], ["click", "follow-private-direct"], ["wait", 2], ["state"]])
    assert "S1" in before["override-private-direct"] and "override-kill-switch" not in before, before
    assert "override-private-direct" not in after, after
    assert all(c["data"].get("private-direct") == "yes" for c in connections().values())


def test_networks(kcm_env, system_rule):
    """0.9.0: the page's choice and ticks are the updater's at once; a connection of the user's own is offered too, one whose
    password waits for the login is said to connect after it."""
    serve([link(443, "S0")])
    SIGNATURES["ImportLink"] = "sss"
    r = session(kcm_env, [["Add", URL, "false"], ["wait", 4], ["ImportLink", link(4999, "Own", insecure=False), "Own", ""]])
    own = json.loads(r[-1]["out"])
    own = own["uuid"] if not own["exists"] else pytest.fail(str(own))
    first, chosen = kcm(kcm_env, [["wait", 1], ["state"], ["start", "Own"], ["network", "stand", False], ["wait", 5], ["state"]])
    assert set(first["networks"]["choices"][1:]) == {"Own", "Стенд – S0"} and len(first["networks"]["choices"]) == 3, first
    rows = {row[0]: row for row in first["networks"]["networks"]}
    assert rows["stand"][2] and rows["stand"][3], rows
    rows = {row[0]: row for row in chosen["networks"]["networks"]}
    assert chosen["networks"]["start"] == "Own" and not chosen["networks"]["login"] and not rows["stand"][3], chosen
    others = {u: s for u, s in all_bases().items() if u != sh("nmcli -g connection.uuid connection show stand").strip()}
    assert own not in secondaries("stand") and set(others.values()) == {own}, all_bases()
    assert sh(f"nmcli -g vpn.persistent connection show {own}").strip() == "no"

    sh(f"nmcli connection modify {own} +vpn.data password-flags=1")
    (login,) = kcm(kcm_env, [["wait", 5], ["state"]])
    assert login["networks"]["login"] and set(all_bases().values()) <= {"", USERS}, (login, all_bases())
    (off,) = kcm(kcm_env, [["wait", 1], ["start", first["networks"]["choices"][0]], ["wait", 4], ["state"]])
    assert not off["networks"]["login"] and sh(f"nmcli -g vpn.persistent connection show {own}").strip() == "yes", off


def test_outdated_connection(merge_env, control):
    """0.8.1: a connection that is up is named after a change of its settings, until it is connected again."""
    serve([link(443, "S0"), link(4999, "S1")])
    sid = session(merge_env, [["Add", URL, "false"], ["wait", 4]])[0]["out"]
    session(merge_env, [["SetDefaults", sid, json.dumps({"dns": "203.0.113.1"})], ["wait", 2]])
    uuid = connections()["Стенд – S0"]["uuid"]
    sh(f"nmcli --wait 60 connection up {uuid}")
    settings = json.dumps({"dns": "203.0.113.1", "private-direct": True})
    r = session(merge_env, [["Servers", sid], ["SetDefaults", sid, settings], ["Servers", sid],
                            ["Reconnect", sid], ["wait", 15], ["Servers", sid]])
    outdated = [json.loads(r[i]["out"])["outdated"] for i in (0, 2, 4)]
    assert outdated == [[], ["Стенд – S0"], []], r
    assert json.loads(r[1]["out"]) == {"connections": 2, "refused": []}, r
    assert not r[3]["err"] and state_of(uuid) == "activated", r
    assert "to 192.168.0.0/16" in sh("ip rule"), sh("ip rule")


def test_editor_points_to_the_module(kcm_env):
    r = form("org.freedesktop.NetworkManager.pnv.hysteria2", "new", "pnv-i-sub", f"importText={URL}", "click=importButton")
    assert "System Settings → VPN" in r.get("import", ""), r
    assert not r["valid"] and "pnv-i-sub" not in sh("nmcli -g NAME connection show"), r


def test_happ_link_refused(kcm_env):
    (shown,) = kcm(kcm_env, [["add", "happ://crypt4/abc"], ["state"]])
    assert shown["subscriptions"] == 0 and "Happ" in shown["problem"], shown


def test_older_updater_asks_to_log_out(kcm_env):
    """10.1: the session still runs the previous release's updater after an upgrade; the module calls nothing of it
    and asks to log in again."""
    (shown,) = kcm(kcm_env, [["add", URL], ["wait", 2], ["state"]], env=["PNV_KCM_OLDER_UPDATER=1"])
    assert shown["subscriptions"] == 0 and "Log out and back in" in shown["problem"], shown


def test_the_automatic_choice_in_the_module(kcm_env):
    """11.17: turned on, the module shows the "(auto)" connection's server and, with no connection of the user's
    up, why the choice waits."""
    serve([link(443, "S0"), link(4999, "S1")])
    (shown,) = kcm(kcm_env, [["add", URL], ["wait", 6], ["auto"], ["wait", 3], ["state"]])
    note = shown.get("autoNote", "")
    assert shown["auto"] and ("waits for a connection of yours" in note or "ждёт вашего подключения" in note), shown
    rows = {row[0]: row for row in shown["servers"]}
    assert rows["S0"][2].startswith(("Automatic choice", "Автоматический выбор")), rows
    assert any(name.endswith(("(auto)", "(авто)")) for name in connections()), connections()
