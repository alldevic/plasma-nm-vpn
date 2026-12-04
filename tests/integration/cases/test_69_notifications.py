# The notifications (9.18, 10.2): the updater's popups, read back from a notification server of the session's own
# (pnv-notify-sink) as a desktop's would show them: a degraded connection and a subscription whose updates fail.
import json
import os
import threading
import time

import pytest

from conftest import sh
from editors import driver, user_driver
from test_60_killswitch import connect, names  # noqa: F401
from test_61_routing import BANNER, STORE, routed
from test_67_subscription_merge import merge_env, session  # noqa: F401

pytestmark = pytest.mark.routing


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
    r = session(state, [["Add", url, "plasma-nm-vpn", "false"], ["wait", 4], ["Update", "@0"], ["wait", 4],
                        ["sh", f"cat {path} 2>/dev/null"], ["Update", "@0"], ["wait", 4]], sink=sink)
    assert "Subscription not updated" not in r[2]["out"], r[2]
    notes_ = shown(path)
    failing = [n for n in notes_ if n["summary"] == "Subscription not updated"]
    assert len(failing) == 1 and failing[0]["body"].startswith("panel.stand.test: "), notes_
