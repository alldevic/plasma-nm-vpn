# The rule lists (9.11): fetched only through a tunnel of ours from the bench's mirror (lists.stand.test), checked
# and compiled in their sandboxed units, copied into the store by root. A corrupted, truncated, hostile, shrunk,
# rolled-back or stale list is never used: the store keeps the last good one.
import json
import re

import pytest

from conftest import sh
from helpers import cursor, journal
from test_40_awg import awg
from test_50_xray import connect, vless
from test_60_killswitch import names, succeeded  # noqa: F401

STORE = "/var/cache/plasma-nm-vpn/lists"
CONF = "/etc/plasma-nm-vpn/plasma-nm-vpn.conf"
LISTS = "/usr/lib/plasma-nm-vpn/plasma-nm-vpn-lists"


@pytest.fixture(autouse=True)
def mirror():
    """The bench's mirror as the lists' source; the store emptied before and the mirror reset after."""
    sh(f"cp {CONF} /tmp/pnv-lists-conf.bak 2>/dev/null || true")
    sh(f"printf '[lists]\\napi=https://lists.stand.test\\ndownload=https://lists.stand.test\\n"
       f"ca-file=/run/pnv-stand/lists.crt\\n' >> {CONF}")
    sh(f"rm -rf {STORE}")
    yield
    serve("good")
    sh(f"cp /tmp/pnv-lists-conf.bak {CONF} 2>/dev/null || true")


def serve(mode):
    sh(f"echo {mode} > /run/pnv-stand/lists-mode")


def update(*lists):
    since = cursor()
    out = sh(f"{LISTS} update {' '.join(lists)}", check=False)
    return out + journal(since, "-u plasma-nm-vpn-lists-fetch -u plasma-nm-vpn-lists-check")


def manifest():
    return json.loads(sh(f"cat {STORE}/manifest.json"))


def test_no_tunnel_no_fetch(names):
    out = update("ru")
    assert "no tunnel of ours is up" in out
    assert sh(f"ls {STORE} 2>/dev/null || true").strip() == ""


@pytest.mark.parametrize("protocol", ["vless", "amneziawg"])
def test_lists_through_the_tunnel(names, protocol):
    names.append("pnv-l-up")
    uuid = vless("pnv-l-up") if protocol == "vless" else awg("pnv-l-up", allowed_ips="0.0.0.0/0")
    since = cursor()
    # A session that has succeeded: its state says so, which the update looks for.
    assert connect("pnv-l-up").returncode == 0 and succeeded(since, uuid)
    # The mirror sits on the bench's internet, which only a tunnel reaches.
    out = update("ru", "blocked")
    assert "ru: installed" in out and "blocked: installed" in out, out
    m = manifest()["lists"]
    assert m["ru"]["counts"][1] > 6000 and m["blocked"]["counts"][0] > 600000
    files = set(m["ru"]["files"]) | set(m["blocked"]["files"])
    assert {"ru.cidr", "ru-ip.dat", "blocked-site.dat", "blocked-ip.dat", "blocked.cidr"} <= files
    assert ("ru.1.srs" in files) == bool(sh("test -x /usr/lib/plasma-nm-vpn/bin/sing-box && echo y", check=False))
    # The blocked domains in chunks of 200,000 (700,002 on the bench): four rule-sets.
    assert {f for f in files if f.startswith("blocked.") and f.endswith(".srs")} == {f"blocked.{k}.srs" for k in range(1, 5)}
    # Every file as the manifest says, and nothing but root's in the store.
    for name, entry in {**m["ru"]["files"], **m["blocked"]["files"]}.items():
        sha, size = entry.split(":")
        assert sh(f"sha256sum {STORE}/{name}").split()[0] == sha
        assert sh(f"stat -c '%s %U %a' {STORE}/{name}").split() == [size, "root", "644"]
    # The same publication again: nothing to do.
    assert "unchanged" in update("ru")


@pytest.mark.parametrize("mode,affected,reason", [
    ("corrupt", ["blocked"], "does not match its sha256"),
    ("truncated", ["blocked"], "domains, outside"),
    ("broad", ["ru"], "broader than"),
    # 0.0.0.0/0 holds every other prefix: one is left.
    ("default", ["ru"], "broader than|outside"),
    ("private", ["ru"], "not in the global unicast space|broader than"),
    ("shrunk", ["blocked"], "outside"),
    ("rollback", ["ru", "blocked"], "rollback"),
    ("old", ["ru", "blocked"], "older than 30 days"),
])
def test_bad_list_is_never_used(names, mode, affected, reason):
    """The bad list keeps its last good version, files and manifest entry alike; the other one may be renewed."""
    names.append("pnv-l-bad")
    vless("pnv-l-bad")
    assert connect("pnv-l-bad").returncode == 0
    assert "installed" in update("ru", "blocked")
    before = manifest()["lists"]
    files = {name: store_file(name) for list_ in affected for name in before[list_]["files"]}
    serve(mode)
    out = update("ru", "blocked")
    assert "refused" in out and re.search(reason, out), out
    after = manifest()["lists"]
    for list_ in affected:
        assert after[list_] == before[list_], list_
    assert {name: store_file(name) for name in files} == files


def store_file(name):
    return sh(f"sha256sum {STORE}/{name}").split()[0]
