# The subscriptions' direct fetch in both DNS modes (12.16): the fetch service resolves the panel's name with
# systemd-resolved too, whose stub resolv.conf and io.systemd.Resolve are under /run/systemd, which its sandbox
# otherwise hides (11.18). In the main suite, since the DNS mode changes it.
import subprocess

import pytest

from conftest import sh
from test_65_subscription_fetch import SOCKET, ask


@pytest.fixture(autouse=True, scope="module")
def socket_unit():
    sh("systemctl daemon-reload && systemctl start plasma-nm-vpn-fetch.socket")


def test_directly_by_name():
    a = ask("https://panel.stand.test/sub/good")
    assert a.get("status") == 200 and a["path"] == "direct", a


SANDBOX = r"""
read -r request
ls -A /run | tr '\n' ' '; echo
for p in /run/udev /run/dbus /run/systemd/private /run/systemd/resolve/io.systemd.Resolve.Monitor; do
  test -e $p && echo "reached $p"
done
echo "init $(cat /proc/1/comm)"
getent hosts panel.stand.test >/dev/null && echo resolved
"""


def test_the_sandbox_holds_only_what_the_fetch_uses():
    """12.18: the real unit's sandbox, its ExecStart replaced by a drop-in: /run holds only the sessions' state, the
    probe sockets and the resolver (no udev, bus or systemd socket, no Resolve.Monitor), its PID 1 is itself,
    and names resolve in this DNS mode."""
    drop, script = "/run/systemd/system/plasma-nm-vpn-fetch@.service.d", "/usr/local/libexec/pnv-sandbox-check"
    sh(f"mkdir -p {drop} /usr/local/libexec")
    with open(script, "w") as f:
        f.write(SANDBOX)
    sh(f"printf '[Service]\\nExecStart=\\nExecStart=/bin/sh {script}\\n' > {drop}/test.conf && systemctl daemon-reload")
    try:
        r = subprocess.run(["python3", "-I", "-c", "import socket,sys; s=socket.socket(socket.AF_UNIX); "
                            "s.connect(sys.argv[1]); s.sendall(b'{}\\n'); d=b''\n"
                            "while (c := s.recv(4096)): d += c\nprint(d.decode())", SOCKET],
                           capture_output=True, text=True, timeout=30)
    finally:
        sh(f"rm -rf {drop} {script} && systemctl daemon-reload")
    out = r.stdout
    entries = set(out.splitlines()[0].split())
    assert entries <= {"plasma-nm-vpn", "plasma-nm-vpn-probe-sb.sock", "plasma-nm-vpn-probe-xray.sock", "systemd",
                       "NetworkManager", "resolvconf"}, out
    assert "reached" not in out and "resolved" in out, out
    assert "init sh" in out, out  # its own PID namespace: PID 1 is the service itself
