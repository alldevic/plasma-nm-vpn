# The status line's resends (12.18's open question, 0.6.1): a listed application's units coming and going change the
# connection's details, and the daemon sends NetworkManager its whole config again. That must stay a change of the
# banner only: no address, route or link event on the TUN, the same DNS for the session, and under systemd-resolved
# no flushed cache. In both DNS modes, unlike the apps job's cases, so it is no case of the apps marker.
import os
import re
import subprocess
import time

import pytest

from conftest import DNS_MODE, sh
from helpers import tun, wait_for
from test_60_killswitch import names  # noqa: F401
from test_61_routing import banner
from test_66_apps import UNIT, app_slice
from test_67_move import forced_up

pytestmark = [pytest.mark.test_build]

STATUS = "Applications: "


def dns_state(dev):
    if DNS_MODE == "resolvconf":
        return open("/etc/resolv.conf").read()
    return "\n".join(sh(f"resolvectl {what} {dev}", check=False) for what in ("dns", "domain", "default-route"))


def cache_size():
    m = re.search(r"Current Cache Size:\s*(\d+)", sh("resolvectl statistics", check=False))
    return int(m.group(1)) if m else 0


def test_resends_change_nothing_but_the_banner(names):
    path = app_slice()
    names.append("pnv-a-rs")
    uuid, _ = forced_up("pnv-a-rs", proxied_apps="pnv-probe")
    dev = tun(uuid)
    line = lambda: next((x for x in banner("pnv-a-rs").replace("\\n", "\n").split("\n") if x.startswith(STATUS)), "")
    assert wait_for(lambda: "pnv-probe: not running" in line(), timeout=10), banner("pnv-a-rs")
    if DNS_MODE == "resolved":
        sh("resolvectl query www.stand.test", check=False)
    before, cached = dns_state(dev), cache_size()
    monitor = subprocess.Popen(["ip", "-o", "monitor", "address", "route", "link"], stdout=subprocess.PIPE, text=True)
    time.sleep(1)
    unit = os.path.join(path, UNIT)
    os.mkdir(unit)
    try:
        assert wait_for(lambda: "pnv-probe: followed (1)" in line(), timeout=10), line()
    finally:
        os.rmdir(unit)
    assert wait_for(lambda: "pnv-probe: not running" in line(), timeout=10), line()
    time.sleep(2)
    monitor.terminate()
    events = [e for e in monitor.communicate()[0].splitlines() if dev in e or " default " in f" {e} "]
    assert events == [], events
    assert dns_state(dev) == before
    if DNS_MODE == "resolved" and cached:
        assert cache_size() >= cached, (cached, cache_size())
