# The server's IPv6 egress (9.9): with ipv6 on, the daemon asks an IPv6 resolver through the core's fetch inbound.
# Without an answer the session is IPv4-only, with the reason in the journal and the Config's banner; a fresh
# result of the profile decides at once; a negative probe on a reconnect rejects the session's IPv6.
import contextlib
import datetime

import pytest

from conftest import sh
from helpers import core_pid, cursor, fetch, journal, no_traces, wait_for
from test_50_xray import names  # noqa: F401
from test_55_ipv6 import default6, make, up, works6

PROTOCOLS = ["hysteria2", "vless"]
BANNER = "IPv6 is off for this connection: the VPN server does not reach IPv6."


@contextlib.contextmanager
def no_egress6():
    """The bench servers lose IPv6 to the internet (the probe's targets included); IPv4 stays."""
    sh("ip netns exec stand nft -f - <<'EOF'\n"
       "table inet pnv-noegress6 {\n"
       "  chain out {\n"
       "    type filter hook output priority 0;\n"
       "    ip6 daddr { 2001:db8:113::/48, 2606:4700:4700::1111, 2620:fe::fe } drop\n"
       "  }\n"
       "}\nEOF")
    try:
        yield
    finally:
        sh("ip netns exec stand nft delete table inet pnv-noegress6", check=False)


def banner(name):
    """VpnConnection.Banner of the active connection (nmcli does not print it)."""
    path = sh(f"nmcli -g GENERAL.DBUS-PATH connection show {name}", check=False).strip()
    if not path:
        return ""
    out = sh(f"busctl get-property org.freedesktop.NetworkManager {path} org.freedesktop.NetworkManager.VPN.Connection "
             "Banner", check=False).strip()
    return out.removeprefix("s ").strip('"')


def config_delay(log):
    """Seconds from the core attaching to the Config, from the journal's timestamps."""
    times = {}
    for line in log.splitlines():
        stamp, _, text = line.partition(" ")
        if "attached to pnv-" in text and "attached" not in times:
            times["attached"] = stamp
        if "Config" in text and "sent" in text and "config" not in times:
            times["config"] = stamp
    return (datetime.datetime.fromisoformat(times["config"]) -
            datetime.datetime.fromisoformat(times["attached"])).total_seconds()


@pytest.mark.parametrize("protocol", PROTOCOLS)
def test_egress_found(names, protocol):
    names.append("pnv-p6-yes")
    uuid = make(protocol, "pnv-p6-yes")
    since = cursor()
    up("pnv-p6-yes")
    log = journal(since, "GLIB_DOMAIN=plasma-nm-vpn", "-o short-iso-precise")
    assert "IPv6 probe: 2001:db8:113::1 answered over IPv6" in log
    assert "Config, Ip4Config and Ip6Config sent" in log
    assert wait_for(lambda: default6(uuid), timeout=10) and works6()
    assert banner("pnv-p6-yes") == ""
    # No result yet, so the Config waited for the probe: under 1 s on the bench.
    assert config_delay(log) < 1, log
    assert "egress=true" in sh(f"cat /var/lib/plasma-nm-vpn/{uuid}")


@pytest.mark.parametrize("protocol", PROTOCOLS)
def test_no_egress_ipv4_only(names, protocol):
    names.append("pnv-p6-no")
    uuid = make(protocol, "pnv-p6-no")
    with no_egress6():
        log = up("pnv-p6-no")
        assert "IPv6 probe: no answer over IPv6" in log
        assert "IPv6 off for this session: the server has no IPv6 egress" in log
        assert "Config and Ip4Config sent" in log and "Ip6Config sent" not in log
        assert not default6(uuid) and not works6()
        assert banner("pnv-p6-no") == BANNER
        assert "pnv stand: internet" in fetch("http://203.0.113.1/")
        assert "egress=false" in sh(f"cat /var/lib/plasma-nm-vpn/{uuid}")
        # Reconnected while the result is fresh: IPv4-only at once, and probed again.
        sh("nmcli connection down pnv-p6-no")
        since = cursor()
        up("pnv-p6-no")
        log = journal(since, "GLIB_DOMAIN=plasma-nm-vpn", "-o short-iso-precise")
        assert "found no IPv6 egress on the server; probing again" in log
        assert config_delay(log) < 1, log
        assert banner("pnv-p6-no") == BANNER and not default6(uuid)
    sh("nmcli connection down pnv-p6-no")
    assert no_traces(uuid) == []


@pytest.mark.parametrize("protocol", PROTOCOLS)
def test_egress_lost_on_reconnect(names, protocol):
    names.append("pnv-p6-lost")
    uuid = make(protocol, "pnv-p6-lost")
    up("pnv-p6-lost")
    assert wait_for(lambda: default6(uuid), timeout=10) and works6()
    with no_egress6():
        since = cursor()
        sh(f"kill -9 {core_pid(uuid)}")
        assert wait_for(lambda: "its IPv6 is rejected" in journal(since, "GLIB_DOMAIN=plasma-nm-vpn"), timeout=40)
        assert sh(f"nft list chain inet plasma_nm_vpn ip6off-out-{uuid}", check=False)
        assert wait_for(lambda: banner("pnv-p6-lost") == BANNER, timeout=10)
        # Rejected, not dropped: an IPv6 attempt fails at once.
        assert "curl: (7)" in sh(f"curl -sS -m 5 -o /dev/null 'http://[2001:db8:113::1]/' 2>&1 || true")
        assert "pnv stand: internet" in fetch("http://203.0.113.1/")
    sh("nmcli connection down pnv-p6-lost")
    assert no_traces(uuid) == []


def test_fetch_inbound_needs_its_credentials(names):
    names.append("pnv-p6-in")
    uuid = make("hysteria2", "pnv-p6-in")
    up("pnv-p6-in")
    state = sh(f"cat /run/plasma-nm-vpn/{uuid}/state")
    port = next(l.split("=", 1)[1] for l in state.splitlines() if l.startswith("fetch-port="))
    password = next(l.split("=", 1)[1] for l in state.splitlines() if l.startswith("fetch-password="))
    assert sh(f"stat -c %a /run/plasma-nm-vpn/{uuid}/state").strip() == "600"
    url = "http://203.0.113.1/"
    assert "pnv stand: internet" in sh(f"curl -s -m 5 --socks5-hostname pnv:{password}@127.0.0.1:{port} {url}")
    assert "97" in sh(f"curl -s -m 5 --socks5-hostname 127.0.0.1:{port} {url}; echo $?", check=False)
    assert "97" in sh(f"curl -s -m 5 --socks5-hostname pnv:wrong@127.0.0.1:{port} {url}; echo $?", check=False)
