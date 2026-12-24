# ImportLink (0.6.2): a link, a .conf or a vpn:// pasted on a device without the editors (PLTV) becomes a connection of
# the user's, its secrets stored, that comes up with no secrets agent; a repeat names the one made; what is broken or
# needs a package that is missing is refused. The updater runs as pnv in a session bus of its own (test_67's).
import glob
import json
import os
import re

import pytest

from conftest import sh
from editors import show, up, works
from helpers import cursor, journal, wait_for
from test_32_network import bench_secrets
from test_40_awg import CLIENT, handshake
from test_67_subscription_merge import SIGNATURES, merge_env, session  # noqa: F401
from test_97_import import AWG, HY2, VLESS, bench_vpn_link, hy2_link, vless_link

pytestmark = pytest.mark.apps

SIGNATURES["ImportLink"] = "sss"
XRAY_SHARE = glob.glob("/usr/share/plasma-nm-vpn/*/xray")[0]


def imported(state, text, name="", defaults=""):
    r = session(state, [["ImportLink", text, name, defaults]])
    return json.loads(r[0]["out"])


def conf():
    return open(CLIENT).read().replace("[Interface]", "[Interface]\nAddress = 100.64.0.2/24\nDNS = 203.0.113.1", 1)


@pytest.mark.parametrize("protocol", ["hysteria2", "vless"])
def test_a_link_connects_without_an_agent(merge_env, protocol):
    since = cursor()
    service, link = (HY2, hy2_link()) if protocol == "hysteria2" else (VLESS, vless_link())
    out = imported(merge_env, link)
    assert "error" not in out and out["service"] == service and out["name"] == "bench", out
    assert out["exists"] is False and isinstance(out["warnings"], list), out
    assert sh(f"nmcli -g connection.permissions connection show {out['uuid']}").strip().replace("\\:", ":") == "user:pnv"
    assert up(out["uuid"]).returncode == 0
    works(out["uuid"])
    s = bench_secrets()
    secrets = (s["HY2_PASSWORD"], s["HY2_OBFS"]) if protocol == "hysteria2" else (s["VLESS_UUID"],)
    assert not any(secret in json.dumps(out) or secret in journal(since) for secret in secrets)

    again = imported(merge_env, link, "Another name")
    assert again["exists"] is True and again["uuid"] == out["uuid"] and again["name"] == "bench", again


def test_a_conf_with_newlines_connects(merge_env):
    out = imported(merge_env, conf(), "Office")
    assert "error" not in out and out["service"] == AWG and out["name"] == "Office", out
    assert show(out["uuid"], "vpn.data")["dns"] == "203.0.113.1"
    assert up(out["uuid"]).returncode == 0
    assert wait_for(lambda: handshake(out["uuid"]) > 0, timeout=20)
    works(out["uuid"])


def test_a_vpn_link_names_its_service(merge_env):
    out = imported(merge_env, bench_vpn_link())
    assert "error" not in out and out["service"] == AWG, out
    assert up(out["uuid"]).returncode == 0
    assert wait_for(lambda: handshake(out["uuid"]) > 0, timeout=20)
    works(out["uuid"])


def test_the_defaults_are_applied(merge_env):
    out = imported(merge_env, hy2_link(), "", json.dumps({"routing": "blocked", "kill-switch": True, "dns": "9.9.9.9"}))
    assert "error" not in out, out
    data = show(out["uuid"], "vpn.data")
    assert data["routing"] == "blocked" and data["kill-switch"] == "yes" and data["dns"] == "9.9.9.9", data
    assert imported(merge_env, vless_link(), "", "[1]")["error"] == "bad-defaults"


def test_refusals_make_nothing(merge_env):
    before = sh("nmcli -g UUID connection show")
    broken = imported(merge_env, "hy2://x@h.example:443?obfs=gecko")
    assert broken["error"] and "gecko" in broken["detail"], broken
    assert imported(merge_env, "hello")["error"] == "import-format"
    os.rename(XRAY_SHARE, XRAY_SHARE + ".away")
    try:
        missing = imported(merge_env, vless_link())
    finally:
        os.rename(XRAY_SHARE + ".away", XRAY_SHARE)
    assert missing["error"] == "not-installed" and "reinstall the package plasma-nm-vpn" in missing["detail"], missing
    assert not re.search(bench_secrets()["VLESS_UUID"], json.dumps(missing))
    assert sh("nmcli -g UUID connection show") == before
