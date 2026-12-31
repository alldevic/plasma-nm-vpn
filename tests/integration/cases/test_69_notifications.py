# The notifications (9.18, 10.2): the updater's popups, read back from a notification server of the session's own
# (pnv-notify-sink) as a desktop's would show them: a degraded connection and a subscription whose updates fail.
import json
import os
import subprocess
import threading
import time

import pytest

from conftest import sh
from editors import driver, user_driver
from test_60_killswitch import connect, names  # noqa: F401
from test_61_routing import BANNER, STORE, routed
from test_67_subscription_merge import merge_env, session  # noqa: F401

pytestmark = pytest.mark.apps


@pytest.fixture
def notes(merge_env):
    if not driver("pnv-notify-sink"):
        pytest.skip("no notification sink (test build)")
    path = os.path.join(merge_env, "notes")
    yield merge_env, [user_driver("pnv-notify-sink"), path], path


def shown(path):
    return [json.loads(line) for line in open(path)] if os.path.exists(path) else []


def test_degraded_connection(names, notes):
    """No list yet: the connection runs as the full tunnel, its banner says so, and the session's updater shows it."""
    state, sink, path = notes
    names.append("pnv-n-degraded")
    sh(f"rm -rf {STORE}")
    routed("pnv-n-degraded", "except-ru")

    def up():
        time.sleep(3)
        connect("pnv-n-degraded")
    t = threading.Thread(target=up)
    t.start()
    session(state, [["wait", 15]], sink=sink)
    t.join()
    # The app name a server gets is the notifyrc's Comment.
    assert {"app": "VPN connections of plasma-nm-vpn", "summary": "pnv-n-degraded", "body": BANNER} in shown(path), \
        shown(path)


def test_failing_subscription(notes):
    """The third failed fetch in a row, as the module's "Update Now" brings them; not the first two."""
    state, sink, path = notes
    url = "https://panel.stand.test/none"
    r = session(state, [["Add", url, "false"], ["wait", 4], ["Update", "@0"], ["wait", 4],
                        ["sh", f"cat {path} 2>/dev/null"], ["Update", "@0"], ["wait", 4]], sink=sink)
    assert "Subscription not updated" not in r[2]["out"], r[2]
    notes_ = shown(path)
    failing = [n for n in notes_ if n["summary"] == "Subscription not updated"]
    assert len(failing) == 1 and failing[0]["body"].startswith("panel.stand.test: "), notes_


def test_traffic_and_expiry(notes):
    """0.10.0: 80% and 95% of the traffic, once each, and again in a new period; a renewed subscription's next end too."""
    from test_67_subscription_merge import URL, link, serve
    state, sink, path = notes
    gb, soon, later = 2 ** 30, int(time.time()) + 86400, int(time.time()) + 90 * 86400

    def told(used, expire=later):
        serve([link(443, "one")], expire=expire, used=used * gb, total=100 * gb)
        before = len(shown(path))
        session(state, [["Update", sid], ["wait", 3]], sink=sink)
        return [(n["summary"], n["body"]) for n in shown(path)[before:]]
    traffic, expiry = "Subscription's traffic is running out", "Subscription expiring"
    serve([link(443, "one")], used=79 * gb, total=100 * gb)
    sid = session(state, [["Add", URL, "false"], ["wait", 3]], sink=sink)[0]["out"]
    assert not shown(path), shown(path)
    (title, text), = told(81)
    assert title == traffic and text.startswith("Стенд: 81") and " of 100" in text, text
    assert told(90) == []
    assert [t for t, _ in told(96)] == [traffic]
    assert told(97) == []
    assert told(1) == []
    assert [t for t, _ in told(85)] == [traffic]
    assert [t for t, _ in told(85, soon)] == [expiry]
    assert told(85, soon) == []
    assert told(85) == []
    assert [t for t, _ in told(85, soon)] == [expiry]


@pytest.mark.test_build
def test_a_failed_server_brings_the_offer(notes):
    """11.16: a subscription's connection that fails brings, once, the offer of its next chosen server, named in
    the text; the offer connects nothing by itself."""
    from helpers import daemon_timers
    from test_67_subscription_merge import URL, connections, link, serve
    state, sink, path = notes
    serve([link(443, "good"), link(4999, "dead")])
    r = session(state, [["Add", URL, "false"], ["wait", 4], ["List"]])
    sid = r[0]["out"]
    session(state, [["SetDefaults", sid, json.dumps({"dns": "203.0.113.1"})], ["wait", 2]])
    conns = connections()
    dead, good = conns["Стенд – dead"]["uuid"], conns["Стенд – good"]["uuid"]
    try:
        def up():
            time.sleep(4)
            subprocess.run(["nmcli", "--wait", "30", "connection", "up", dead], capture_output=True)
        t = threading.Thread(target=up)
        t.start()
        with daemon_timers(liveness_timeout=5, cycle_timeout=10):
            session(state, [["wait", 45]], sink=sink)
        t.join()
        offers = [n for n in shown(path) if n["summary"] == "Connection failed"]
        assert len(offers) == 1 and "“good”" in offers[0]["body"], shown(path)
        assert "activated" not in sh(f"nmcli -g GENERAL.STATE connection show {good}", check=False)
    finally:
        for uuid in (dead, good):
            sh(f"nmcli connection delete {uuid}", check=False)


@pytest.mark.test_build
def test_a_failed_auto_brings_the_offer(notes):
    """11.17: "(auto)" failing brings the offer of the next candidate of its protocol, which its action rewrites it
    to; nothing is rewritten before the press."""
    from helpers import daemon_timers
    from test_67_auto import automatic
    from test_67_subscription_merge import URL, link, serve
    state, sink, path = notes
    serve([link(4999, "dead"), link(443, "good")])
    r = session(state, [["Add", URL, "false"], ["wait", 4], ["List"]])
    sid = r[0]["out"]
    session(state, [["SetDefaults", sid, json.dumps({"dns": "203.0.113.1"})], ["wait", 2], ["SetAuto", sid, "true"]])
    a = automatic()
    assert a["data"]["ports"] == "4999", a

    def up():
        time.sleep(4)
        subprocess.run(["nmcli", "--wait", "30", "connection", "up", a["uuid"]], capture_output=True)
    t = threading.Thread(target=up)
    t.start()
    with daemon_timers(liveness_timeout=5, cycle_timeout=10):
        session(state, [["wait", 45]], sink=sink)
    t.join()
    offers = [n for n in shown(path) if n["summary"] == "Connection failed"]
    assert len(offers) == 1 and "“good”" in offers[0]["body"], shown(path)
    assert automatic()["data"]["ports"] == "4999"


@pytest.fixture
def control():
    """The user's right to activate connections, which a desktop session has."""
    from test_67_auto import CONTROL
    with open(CONTROL, "w") as f:
        f.write('polkit.addRule(function(action, subject) {\n'
                '  if (subject.user == "pnv" && action.id == "org.freedesktop.NetworkManager.network-control")\n'
                '    return polkit.Result.YES;\n});\n')
    time.sleep(1)
    yield
    os.remove(CONTROL)
    sh("plasma-nm-vpn-guard --clear", check=False)


def state_of(uuid):
    return sh(f"nmcli -g GENERAL.STATE connection show {uuid}", check=False).strip()


@pytest.mark.test_build
def test_a_failed_server_is_switched(notes, control):
    """0.8.0: with the switch on, the chosen servers are tried one after another without asking, each once."""
    from helpers import daemon_timers
    from test_67_subscription_merge import URL, connections, link, serve
    state, sink, path = notes
    serve([link(4999, "dead"), link(4998, "dead too"), link(443, "good")])
    sid = session(state, [["Add", URL, "false"], ["wait", 4]])[0]["out"]
    r = session(state, [["SetDefaults", sid, json.dumps({"dns": "203.0.113.1", "kill-switch": True})], ["wait", 2],
                        ["SetSwitch", sid, "true"], ["List"]])
    assert json.loads(r[-1]["out"])[0]["switch"] is True, r
    conns = connections()
    dead, good = conns["Стенд – dead"]["uuid"], conns["Стенд – good"]["uuid"]

    def up():
        time.sleep(4)
        subprocess.run(["nmcli", "--wait", "30", "connection", "up", dead], capture_output=True)
    t = threading.Thread(target=up)
    t.start()
    with daemon_timers(liveness_timeout=5, cycle_timeout=10):
        session(state, [["wait", 75]], sink=sink)
    t.join()
    assert state_of(good) == "activated", shown(path)
    switched = [n["body"] for n in shown(path) if n["summary"] == "Another server"]
    assert len(switched) == 2 and "“dead too”" in switched[0] and "“good”" in switched[1], shown(path)
    assert not [n for n in shown(path) if n["summary"] == "Connection failed"], shown(path)


@pytest.mark.test_build
def test_a_failed_auto_is_switched_under_the_block(notes, control):
    """0.8.0: "(auto)" goes to its next server while its own kill switch still blocks, and nothing is cleared; with no
    server left the user is told."""
    from helpers import daemon_timers
    from test_60_killswitch import daemon_of, kill_switch
    from test_67_auto import automatic, second
    from test_67_subscription_merge import URL, link, serve
    state, sink, path = notes
    serve([link(443, "one"), second(443, "two")])
    sid = session(state, [["Add", URL, "false"], ["wait", 4]])[0]["out"]
    session(state, [["SetDefaults", sid, json.dumps({"dns": "203.0.113.1", "kill-switch": True})], ["wait", 2],
                    ["SetAuto", sid, "true"], ["wait", 1], ["SetSwitch", sid, "true"]])
    uuid = automatic()["uuid"]
    assert automatic()["data"]["server"] == "198.51.100.1"
    seen = []

    def fail():
        time.sleep(4)
        subprocess.run(["nmcli", "--wait", "30", "connection", "up", uuid], capture_output=True)
        for _ in range(2):
            time.sleep(4)
            sh(f"kill -9 {daemon_of(uuid)}")
            for _ in range(24):
                seen.append(kill_switch(uuid))
                time.sleep(0.5)
    t = threading.Thread(target=fail)
    t.start()
    with daemon_timers(liveness_timeout=5, cycle_timeout=10):
        session(state, [["wait", 50]], sink=sink)
    t.join()
    assert automatic()["data"]["server"] == "198.51.100.2", shown(path)
    assert seen and all(seen)
    assert ["“two”" in n["body"] for n in shown(path) if n["summary"] == "Another server"] == [True], shown(path)
    assert len([n for n in shown(path) if n["summary"] == "Connection failed"]) == 1, shown(path)
    assert state_of(uuid) != "activated"
