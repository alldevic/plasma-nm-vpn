# Per-core isolation (8.10, 8.11): with two profiles up, one core cannot reach the other. The probe runs as core A,
# in its mount namespace with its user, groups and capabilities (design.md, "Open questions and risks", item
# "Per-core isolation").
import json
import subprocess

import pytest

from conftest import sh
from helpers import core_pid, fetch, isolated, wait_for
from test_32_network import hy2
from test_40_awg import CLIENT6, awg, handshake
from test_50_xray import names, vless  # noqa: F401
from test_60_killswitch import connect

PROBE = r'''
import ctypes, fcntl, json, os, socket, struct, sys
pid, unit, tun = int(sys.argv[1]), sys.argv[2], sys.argv[3]
libc = ctypes.CDLL(None, use_errno=True)
out = {}
def attempt(name, fn):
    try:
        fn()
        out[name] = "ok"
    except OSError as e:
        out[name] = e.strerror
def ptrace():
    if libc.ptrace(16, pid, None, None) != 0:
        raise OSError(ctypes.get_errno(), os.strerror(ctypes.get_errno()))
    os.waitpid(pid, 0)
    libc.ptrace(17, pid, None, None)
def mem():
    start = int(open(f"/proc/{pid}/maps").readline().split("-")[0], 16)
    with open(f"/proc/{pid}/mem", "rb") as f:
        f.seek(start)
        f.read(16)
def attach():
    fd = os.open("/dev/net/tun", os.O_RDWR)
    try:
        fcntl.ioctl(fd, 0x400454ca, struct.pack("16sH", tun.encode(), 0x1001))
    finally:
        os.close(fd)
def uapi():
    s = socket.socket(socket.AF_UNIX)
    try:
        s.connect(f"/run/amneziawg/{tun}.sock")
    finally:
        s.close()
attempt("credentials", lambda: open(f"/run/credentials/{unit}/config.json", "rb").read(1))
attempt("environ", lambda: open(f"/proc/{pid}/environ", "rb").read(1))
attempt("signal", lambda: os.kill(pid, 0))
attempt("ptrace", ptrace)
attempt("mem", mem)
attempt("tun", attach)
if os.path.exists(f"/run/amneziawg/{tun}.sock"):
    attempt("uapi", uapi)
    attempt("uapi-unlink", lambda: os.unlink(f"/run/amneziawg/{tun}.sock"))
print(json.dumps(out))
'''


def probe(a, b):
    """What core A can do to core B (profile UUIDs)."""
    pa, pb = core_pid(a), core_pid(b)
    status = dict(line.split(":", 1) for line in open(f"/proc/{pa}/status").read().splitlines() if ":" in line)
    uid, gid = status["Uid"].split()[0], status["Gid"].split()[0]
    groups = ",".join(status["Groups"].split())
    caps = "-all,+net_admin" if (int(status["CapEff"], 16) >> 12) & 1 else "-all"
    group_args = ["--groups", groups] if groups else ["--clear-groups"]
    r = subprocess.run(["nsenter", "-t", pa, "-m", "--", "setpriv", "--reuid", uid, "--regid", gid, *group_args,
                        "--inh-caps", caps, "--ambient-caps", caps, "--bounding-set", caps, "python3", "-I", "-c", PROBE,
                        pb, f"plasma-nm-vpn-core-{b}.service", f"pnv-{b[:8]}"], capture_output=True, text=True,
                       timeout=30)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


DENIED = ("Permission denied", "Operation not permitted", "No such file or directory")


def up_two(names, first, second):
    names += ["pnv-iso-a", "pnv-iso-b"]
    a, b = first("pnv-iso-a"), second("pnv-iso-b")
    sh("nmcli connection modify pnv-iso-b ipv4.never-default yes")
    for name in ("pnv-iso-a", "pnv-iso-b"):
        assert connect(name).returncode == 0
    return a, b


@pytest.mark.parametrize("pair", ["sing-box,xray", "xray,sing-box"])
def test_cores_cannot_reach_each_other(names, pair):
    makers = {"sing-box": lambda n: hy2(n, server="198.51.100.1"), "xray": vless}
    first, second = pair.split(",")
    a, b = up_two(names, makers[first], makers[second])
    assert isolated(a, core_pid(a)) and isolated(b, core_pid(b))
    assert core_pid(a) != core_pid(b) and sh(f"stat -c %u /proc/{core_pid(a)}") != sh(f"stat -c %u /proc/{core_pid(b)}")
    got = probe(a, b)
    for access in ("credentials", "environ", "signal", "ptrace", "mem"):
        assert got[access] in DENIED, (access, got)
    # A busy TUN refuses every core; a free one only a core without CAP_NET_ADMIN, which xray is.
    assert got["tun"] == ("Operation not permitted" if first == "xray" else "Device or resource busy"), got
    assert "pnv stand: internet" in fetch("http://203.0.113.1/")


def test_amneziawg_cores_keep_their_uapi_sockets(names):
    """Both AmneziaWG cores share /run/amneziawg through the group plasma-nm-vpn; neither can talk to the other's
    UAPI socket or remove it, while the daemon's awg (root) configures both."""
    a, b = up_two(names, awg, lambda n: awg(n, client=CLIENT6, server="2001:db8:100::1", address="100.64.0.3/24",
                                           allowed_ips="100.64.0.0/24"))
    assert wait_for(lambda: handshake(a) > 0 and handshake(b) > 0, timeout=20)
    got = probe(a, b)
    assert got["uapi"] in DENIED and got["uapi-unlink"] in DENIED, got
    assert got["environ"] in DENIED and got["signal"] in DENIED, got
    assert sh("stat -c '%a %U %G' /run/amneziawg").strip() == "1770 root plasma-nm-vpn"
