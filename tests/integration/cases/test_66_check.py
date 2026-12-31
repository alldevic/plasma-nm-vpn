# System Settings → VPN → Check (0.9.0), offscreen as the ordinary user: what it says of the connection that is up, and which
# way an address goes, against the way the address really goes (9.4's oracle) with each core.

import pytest

from conftest import sh
from editors import driver
from helpers import fetch, lists_mirror
from test_32_network import hy2
from test_60_killswitch import kill_switch, names  # noqa: F401
from test_61_routing import DIRECT, Uplink, routed, routing_up, up
from test_62_routing_xray import routed as routed_xray
from test_63_routing_awg import routed as routed_awg
from test_66_nmvpn import nmvpn
from test_67_subscription_merge import merge_env  # noqa: F401
from test_68_subscriptions_kcm import kcm

pytestmark = pytest.mark.apps

SITES = ("ya.ru", "mail.ru", "xn--d1acpjx3f.xn--p1ai", "direct.stand.test", "other.stand.test", "stand.test", "blocked.stand.test",
         "203.0.113.1", "5.255.255.77")


@pytest.fixture(autouse=True)
def mirror():
    if not driver("pnv-kcm-form"):
        pytest.skip("no module test driver (test build with the editors)")
    with lists_mirror():
        yield


def check(folder, steps, wait=8):
    """The Check section's state after each address of steps, or after the button named so."""
    expanded = []
    for kind, *args in steps:
        expanded += [[kind, *args], ["wait", wait if kind == "click" else 3], ["state"]]
    return [s["check"] for s in kcm(folder, expanded)]


@pytest.mark.parametrize("core", ["sing-box", "xray", "amneziawg"])
@pytest.mark.parametrize("mode", ["except-ru", "blocked"])
def test_the_way_it_says_is_the_way_it_goes(merge_env, names, core, mode):
    name = f"pnv-c-{core[:2]}-{mode[:2]}"
    names.append(name)
    make = {"sing-box": routed, "xray": routed_xray, "amneziawg": routed_awg}[core]
    uuid = make(name, mode, schema="4", direct_domains="direct.stand.test")
    routing_up(name, uuid, mode)
    # The names' addresses reach AmneziaWG's sets with the answers.
    real = {}
    for site in SITES:
        page = fetch(f"http://{site}/", timeout=5)
        assert page, site
        real[site] = "past" if DIRECT in page else "through"
    said = {site: s["way"] for site, s in zip(SITES, check(merge_env, [["line", "address", f"http://{site}/"] for site in SITES]))}
    wrong = {site: (real[site], said[site]) for site in SITES if f" goes {real[site]} the VPN “{name}”" not in said[site]}
    assert not wrong, wrong
    console = {site: nmvpn("--check", site) for site in SITES}
    wrong = {site: (real[site], str(r)) for site, r in console.items() if r.returncode != {"through": 0, "past": 1}[real[site]]}
    assert not wrong, wrong
    assert "past" in real.values() and "through" in real.values(), real


def test_a_connection_that_works(merge_env, names):
    names.append("pnv-c-secret")
    uuid = routed("pnv-c-secret", "except-ru", kill_switch="yes")
    routing_up("pnv-c-secret", uuid, "except-ru")
    s, = check(merge_env, [["click", "check"]])
    text = "\n".join(t for _, t in s["lines"])
    for part in ("“pnv-c-secret” is up: Hysteria2, All except Russian sites.", "The server answers through the tunnel:", "Names are found (DNS):",
                 "The list for this mode is of ", "The kill switch is on"):
        assert part in text, text
    assert not [t for level, t in s["lines"] if level == 2], text
    # For an issue: what is on, never whose.
    report = s["report"]
    assert "connection: Hysteria2; routing=except-ru kill-switch=yes" in report and "tunnel: " in report, report
    for private in ("pnv-c-secret", "198.51.100.1", "2001:db8", "203.0.113", uuid):
        assert private not in report, report


def test_a_server_that_does_not_answer(merge_env, names):
    names.append("pnv-c-dead")
    up("pnv-c-dead", hy2("pnv-c-dead", data={}))
    sh("nft add table inet pnv-c-dead && nft add chain inet pnv-c-dead out '{ type filter hook output priority 300; }' && "
       "nft add rule inet pnv-c-dead out ip daddr 198.51.100.1 drop")
    try:
        s, = check(merge_env, [["click", "check"]])
    finally:
        sh("nft delete table inet pnv-c-dead")
    assert [t for level, t in s["lines"] if level == 2 and t.startswith("Nothing answers through the tunnel.")], s["lines"]
    assert "tunnel: no answer in 6 s" in s["report"], s["report"]


def test_without_a_connection(merge_env):
    cap = Uplink()
    checked, way, external = check(merge_env, [["click", "check"], ["line", "address", "https://203.0.113.1/page"], ["click", "external"]])
    far, lines = cap.stop()
    assert "No VPN connection of plasma-nm-vpn is up" in checked["lines"][0][1], checked["lines"]
    assert way["way"].startswith("203.0.113.1 goes directly: no VPN"), way["way"]
    assert external["external"].startswith("Not asked:"), external["external"]
    assert "1.1.1.1" not in far, lines


def test_the_external_address_is_asked_through_the_vpn(merge_env, names):
    names.append("pnv-c-ext")
    up("pnv-c-ext", hy2("pnv-c-ext", data={"kill-switch": "yes"}))
    cap = Uplink()
    # The bench has no Cloudflare: the question goes through the tunnel and gets no answer.
    s, = check(merge_env, [["click", "external"]], wait=14)
    far, lines = cap.stop()
    assert s["external"].startswith("No answer:"), s["external"]
    assert "1.1.1.1" not in far, lines
