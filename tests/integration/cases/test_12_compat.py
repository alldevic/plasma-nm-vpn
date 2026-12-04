# Upgrade compatibility (8.1, 10.1): a daemon of an earlier release running through an upgrade loads the installed nft
# templates with its own substitution, and chains a 0.1.0 daemon left (a block) must let this release's cores out.
import json
import os
import subprocess

import pytest

from conftest import sh
from helpers import core_pid, cursor, data_dir, journal, wait_for
from test_32_network import hy2
from test_60_killswitch import connect, make, names, succeeded  # noqa: F401

OLD = "00000000-0000-4000-8000-000000000010"
MARK = "pnv-cores-2"
DATA_010 = os.path.join(os.path.dirname(__file__), "..", "data", "0.1.0")


def lan_010(chain):
    """0.1.0's rules for allow-lan (common/daemon/nft.c at v0.1.0)."""
    return (f"add rule inet plasma_nm_vpn {chain} ip daddr {{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, "
            f"169.254.0.0/16 }} return\nadd rule inet plasma_nm_vpn {chain} ip6 daddr fe80::/10 return")


def substitute_010(template, uuid, prefix=None, allow_lan=True):
    """What 0.1.0 feeds to nft -f: @UUID@; for kill switch chains, the ks-/tb- prefix and the @LAN@ lines."""
    if prefix is None:
        return template.replace("@UUID@", uuid)
    lines = []
    for line in template.split("\n"):
        line = line.replace("@UUID@", uuid).replace("ks-out-", prefix + "out-").replace("ks-fwd-", prefix + "fwd-")
        if line.startswith("@LAN@"):
            if allow_lan:
                lines.append(lan_010(line[len("@LAN@"):]))
            continue
        lines.append(line)
    return "\n".join(lines) + "\n"


def lan_020(chain):
    """0.2.0's and 0.3.0's rules for allow-lan (common/daemon/nft.c)."""
    return (f"add rule inet plasma_nm_vpn {chain} ip daddr {{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, "
            f"169.254.0.0/16 }} return\nadd rule inet plasma_nm_vpn {chain} ip6 daddr {{ fe80::/10, fc00::/7 }} return")


def own_030(chain, uuid, server):
    """0.3.0's split for the session's own core ("# @OWN@ <chain>", 9.12), with an IPv4 server and no IPv6."""
    s = f"cores_{uuid.replace('-', '_')}"
    m = f"add rule inet plasma_nm_vpn {chain} socket cgroupv2 level 2 @{s}"
    return "\n".join([f'{m} ip daddr {server} return comment "pnv-own-server"',
                      f'{m} udp dport {{ 53, 853 }} counter reject comment "pnv-own-dns"',
                      f'{m} tcp dport {{ 53, 853 }} counter reject with tcp reset comment "pnv-own-dns"',
                      f'{m} meta nfproto ipv6 counter reject comment "pnv-own-ipv6"',
                      f'{m} return comment "pnv-own"'])


def substitute(release, template, uuid, prefix=None, allow_lan=True, own=None):
    """What a daemon of 0.2.0 or 0.3.0 feeds to nft -f: @UUID@; for kill switch chains the ks-/tb- prefix; @LAN@ lines
    (0.2.0 only in blocks); 0.3.0 adds the session's own set and expands "# @OWN@ <chain>", which 0.2.0 passes as a
    comment."""
    out = [f"add table inet plasma_nm_vpn\nadd set inet plasma_nm_vpn cores_{uuid.replace('-', '_')} "
           "{ type cgroupsv2; }"] if release == "0.3.0" else []
    for line in template.split("\n"):
        line = line.replace("@UUID@", uuid)
        if prefix:
            line = line.replace("ks-out-", prefix + "out-").replace("ks-fwd-", prefix + "fwd-")
        if line.startswith("@LAN@") and (prefix or release == "0.3.0"):
            if allow_lan and prefix:
                out.append(lan_020(line[len("@LAN@"):]))
            continue
        if line.startswith("# @OWN@ ") and release == "0.3.0":
            if own:
                out.append(own_030(line[len("# @OWN@ "):], uuid, own))
            continue
        out.append(line)
    return "\n".join(out) + "\n"


# The cores set as this release's daemon leaves it with a core running (8.10), for the run over a filled set.
FILLED_SET = ("add table inet plasma_nm_vpn\nadd set inet plasma_nm_vpn cores { type cgroupsv2; }\n"
              'add element inet plasma_nm_vpn cores { "system.slice/systemd-journald.service" }\n')


@pytest.mark.parametrize("filled", [False, True], ids=["empty", "filled-set"])
@pytest.mark.parametrize("kind", ["guard", "ks", "tb", "ks-no-lan"])
@pytest.mark.parametrize("release", ["0.2.0", "0.3.0", "0.3.0-own"])
def test_installed_templates_load_as_older_releases_do(release, kind, filled, tmp_path):
    """In an empty network namespace: no table yet, as right after the upgrade; or this release's cores set with a
    core in it, which the templates' own set line must leave alone. 0.1.0 runs no daemon through an upgrade (10.1)."""
    file, prefix, lan = {"guard": ("guard.nft", None, True), "ks": ("killswitch.nft", "ks-", True),
                         "tb": ("killswitch.nft", "tb-", True), "ks-no-lan": ("killswitch.nft", "ks-", False)}[kind]
    own = "198.51.100.1" if release.endswith("-own") else None
    script = substitute(release.removesuffix("-own"), open(f"/usr/share/plasma-nm-vpn/{file}").read(), OLD, prefix,
                        lan, own)
    (tmp_path / "set.nft").write_text(FILLED_SET)
    check = f"nft -f {tmp_path / 'set.nft'} && nft -c -f -" if filled else "nft -c -f -"
    r = subprocess.run(["unshare", "-n", "sh", "-c", check], input=script, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


def first_rule(chain):
    out = json.loads(sh(f"nft -j list chain inet plasma_nm_vpn {chain}"))["nftables"]
    return next(i["rule"] for i in out if "rule" in i)


@pytest.fixture
def old_chains():
    """Chains of a 0.1.0 profile, as 0.1.0 installed them: its guard, its kill switch and a temporary block."""
    for file, prefix in (("guard.nft", None), ("killswitch.nft", "ks-"), ("killswitch.nft", "tb-")):
        script = substitute_010(open(f"{DATA_010}/{file}").read(), OLD, prefix)
        subprocess.run(["nft", "-f", "-"], input=script, check=True, text=True)
    yield [f"guard-out-{OLD}", f"ks-out-{OLD}", f"tb-out-{OLD}"]
    for chain in ("guard-out", "guard-fwd", "ks-out", "ks-fwd", "tb-out", "tb-fwd"):
        sh(f"nft delete chain inet plasma_nm_vpn {chain}-{OLD}", check=False)


def test_old_chains_get_this_releases_exemption(names, old_chains):
    for chain in old_chains:
        assert first_rule(chain).get("comment") != MARK
    names.append("pnv-compat")
    hy2("pnv-compat", server="198.51.100.1")
    since = cursor()
    r = connect("pnv-compat")
    assert r.returncode == 0, r.stderr
    uuid = sh("nmcli -g connection.uuid connection show pnv-compat").strip()
    assert succeeded(since, uuid)
    for chain in old_chains:
        assert first_rule(chain).get("comment") == MARK, chain


@pytest.fixture
def broken_data():
    """The data files this session reads replaced under it, as an upgrade does; restored afterwards."""
    paths = [f"{data_dir()}/sb/hysteria2.json", "/usr/share/plasma-nm-vpn/killswitch.nft"]
    saved = {p: open(p).read() for p in paths}
    yield lambda: [open(p, "w").write("not what the session started with\n") for p in paths]
    for p, text in saved.items():
        open(p, "w").write(text)


def test_session_keeps_the_data_it_started_with(names, broken_data):
    """The reconnect cycle after a core crash uses the template and the block template loaded at Connect."""
    names.append("pnv-compat-data")
    make("hysteria2", "pnv-compat-data")
    since = cursor()
    assert connect("pnv-compat-data").returncode == 0
    uuid = sh("nmcli -g connection.uuid connection show pnv-compat-data").strip()
    assert succeeded(since, uuid)
    broken_data()
    since = cursor()
    sh(f"kill -9 {core_pid(uuid)}")
    assert wait_for(lambda: f"[{uuid}] reconnected" in journal(since, "GLIB_DOMAIN=plasma-nm-vpn"), timeout=30)


def test_editors_need_this_releases_widget_library():
    """A new soname each release (design.md, "Packages"): no editor can load another release's library."""
    version = sh("dpkg-query -W -f='${Version}' plasma-nm-vpn-common").split("~")[0]
    lib = sh("ls /usr/lib/*/plasma-nm-vpn/").split()
    assert lib == [f"libpnv-widgets.so.{version}"], lib
    for editor in sh("ls /usr/lib/*/qt6/plugins/plasma/network/vpn/plasmanetworkmanagement_pnv_*.so").split():
        assert f"libpnv-widgets.so.{version}".encode() in open(editor, "rb").read(), editor
