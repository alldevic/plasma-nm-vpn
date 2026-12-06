# Latency on demand (10.22): a server measured by its protocol's daemon in --probe mode, as the user, through a
# short-lived core with the server as its only outbound. The time follows the bench's delay; an unreachable server and
# one at a private address give an error; with no VPN up the probe reaches nothing but the server (10.7's capture).
# Through the updater, Measure fills each server's latency for the module.
import json
import subprocess

import pytest

from conftest import sh
from test_32_network import BASE, bench_secrets
from test_61_routing import Uplink
from test_67_subscription_merge import URL, link, merge_env, serve, session  # noqa: F401

pytestmark = pytest.mark.routing

SB = "/usr/lib/plasma-nm-vpn/plasma-nm-vpn-service-sb"
XRAY = "/usr/lib/plasma-nm-vpn/plasma-nm-vpn-service-xray"


def probe(program, service, data, secrets):
    r = subprocess.run(["sudo", "-u", "pnv", "env", "XDG_RUNTIME_DIR=/run/user/1000", program, "--probe"],
                       input=json.dumps({"service": service, "data": data, "secrets": secrets}), capture_output=True,
                       text=True, timeout=30)
    return json.loads(r.stdout.strip().splitlines()[-1])


def hy2(**data):
    s = bench_secrets()
    return probe(SB, "org.freedesktop.NetworkManager.pnv.hysteria2",
                 {"server": "198.51.100.1", **BASE, "dns": "203.0.113.1", **data},
                 {"password": s["HY2_PASSWORD"], "obfs-password": s["HY2_OBFS"]})


def vless():
    s = bench_secrets()
    return probe(XRAY, "org.freedesktop.NetworkManager.pnv.vless",
                 {"server": "198.51.100.1", "port": "443", "reality-pbk": s["REALITY_PUBLIC"],
                  "reality-sid": s["VLESS_SHORT_ID"], "tls-sni": "www.stand.test", "xhttp-path": s["VLESS_PATH"],
                  "dns": "203.0.113.1"},
                 {"uuid": s["VLESS_UUID"]})


def test_each_core_measures():
    cap = Uplink()
    results = [hy2(), vless()]
    far, lines = cap.stop()
    assert all("ms" in r and r["ms"] < 1000 for r in results), results
    # Nothing but the server, DNS included: the query went through it.
    assert far <= {"198.51.100.1"}, lines


def test_the_time_follows_the_delay():
    sh("ip netns exec stand tc qdisc add dev stand-srv root netem delay 150ms")
    try:
        slow = hy2()
    finally:
        sh("ip netns exec stand tc qdisc del dev stand-srv root", check=False)
    assert "ms" in slow and slow["ms"] >= 300, slow
    assert hy2()["ms"] < slow["ms"]


@pytest.mark.parametrize("data,why", [({"ports": "4999"}, "unreachable"), ({"server": "10.1.2.3"}, "private")])
def test_no_answer(data, why):
    r = hy2(**data)
    assert "error" in r, r
    if why == "private":
        assert "not an address on the internet" in r["error"]


def test_measured_through_the_updater(merge_env):
    serve([link(443, "good"), link(4999, "dead")])
    r = session(merge_env, [["Add", URL, "plasma-nm-vpn", "false"], ["wait", 4], ["Measure", "@0"], ["wait", 15],
                            ["Servers", "@0"]])
    servers = {s["remark"]: s.get("latency", {}) for s in json.loads(r[2]["out"])["servers"]}
    assert "ms" in servers["good"] and "error" in servers["dead"], servers
