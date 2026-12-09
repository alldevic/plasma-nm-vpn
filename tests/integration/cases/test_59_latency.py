# Latency on demand (10.22): a server measured by its protocol's daemon in --probe mode, as the user, through a
# short-lived core with the server as its only outbound. The time follows the bench's delay; an unreachable server and
# one at a private address give an error; with no VPN up the probe reaches nothing but the server (10.7's capture).
# Through the updater, Measure fills each server's latency for the module, and refuses while a connection of ours routes
# by a mode, whose session would send the probes past the tunnel (0.4.1).
import json
import subprocess

import pytest

from conftest import sh
from test_32_network import BASE, bench_secrets, hy2 as hy2_profile
from test_60_killswitch import names  # noqa: F401
from test_61_routing import Uplink, routed, up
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


@pytest.mark.parametrize("mode", ["blocked", None])
def test_refused_while_a_split_session_is_up(merge_env, names, mode):
    names.append("pnv-l-split")
    uuid = routed("pnv-l-split", mode) if mode else hy2_profile("pnv-l-split")
    up("pnv-l-split", uuid)
    serve([link(443, "good")])
    r = session(merge_env, [["Add", URL, "plasma-nm-vpn", "false"], ["wait", 4], ["Measure", "@0"], ["wait", 15],
                            ["Servers", "@0"]])
    latency = json.loads(r[2]["out"])["servers"][0].get("latency", {})
    if mode:
        assert "pnv-l-split" in r[1]["err"] and "past the VPN" in r[1]["err"], r[1]
        assert not latency, latency
    else:
        assert not r[1]["err"] and "ms" in latency, (r[1], latency)


@pytest.mark.parametrize("core", ["hysteria2", "vless"])
def test_measured_through_a_session_of_the_user_s(merge_env, names, core):
    """11.15: with a proxy core's session of the user's up in "only blocked sites", Measure goes through its fetch
    inbound, by the fetch service: the server, at the bench's second address, measured, and nothing of the probe on
    the uplink."""
    from helpers import cursor, journal, lists_mirror
    from test_61_routing import routing_up
    from test_62_routing_xray import routed as xray_routed
    names.append("pnv-l-via")
    uuid = routed("pnv-l-via", "blocked") if core == "hysteria2" else xray_routed("pnv-l-via", "blocked")
    subprocess.run(["nmcli", "connection", "modify", "pnv-l-via", "connection.permissions", "user:pnv"], check=True)
    with lists_mirror():
        routing_up("pnv-l-via", uuid, "blocked")
    # A candidate of the session's own core; through xray's inbound, which takes no UDP (11.18), a QUIC one is refused.
    from test_97_import import vless_link
    same = link(443, "second") if core == "hysteria2" else vless_link().replace("#bench", "#second")
    serve([same.replace("198.51.100.1", "198.51.100.2")] + ([] if core == "hysteria2" else [link(443, "quic")]))
    since = cursor()
    cap = Uplink()
    r = session(merge_env, [["Add", URL, "plasma-nm-vpn", "false"], ["wait", 4], ["Measure", "@0"], ["wait", 15],
                            ["Servers", "@0"]])
    far, lines = cap.stop()
    latency = {o["remark"]: o.get("latency", {}) for o in json.loads(r[2]["out"])["servers"]}
    assert not r[1]["err"] and "ms" in latency["second"], (r[1], latency)
    if core == "vless":
        assert "QUIC" in latency["quic"].get("error", ""), latency
    assert "198.51.100.2" not in far, lines
    assert "measured through its session" in journal(since, "-u 'plasma-nm-vpn-fetch@*'")
