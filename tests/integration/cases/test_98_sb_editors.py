# The TUIC, AnyTLS and ShadowTLS editors (8.16) without a desktop, through the test driver (editors.py): a profile
# typed into each form is saved as plasma-nm saves it (schema 2, secrets stored for all users here) and connects to
# the bench, IPv6 included where the form turns it on.
import pytest

from editors import form, form_available, persistent, show, up, works, works6  # noqa: F401
from helpers import cursor, wait_for, journal
from test_32_network import bench_secrets
from test_60_killswitch import names  # noqa: F401

pytestmark = [pytest.mark.test_build, pytest.mark.once, pytest.mark.usefixtures("form_available")]

PNV = "org.freedesktop.NetworkManager.pnv."


def new(protocol, name, **fields):
    s = bench_secrets()
    values = {
        "tuic": {"server": "198.51.100.1", "port": "8443", "sni": "srv.stand.test", "insecure": "yes",
                 "uuid": s["TUIC_UUID"], "uuid:option": "all", "password": s["TUIC_PASSWORD"], "password:option": "all"},
        "anytls": {"server": "198.51.100.1", "port": "8444", "sni": "srv.stand.test", "insecure": "yes",
                   "fingerprint": "firefox", "password": s["ANYTLS_PASSWORD"], "password:option": "all"},
        "shadowtls": {"server": "198.51.100.1", "port": "8445", "sni": "www.stand.test", "insecure": "yes",
                      "password": s["SHADOWTLS_PASSWORD"], "password:option": "all",
                      "ss-password": s["SS_PASSWORD"], "ss-password:option": "all"},
        "shadowsocks": {"server": "198.51.100.1", "port": "8453", "ssMethod": "2022-blake3-aes-128-gcm",
                        "password": s["SS_PASSWORD"], "password:option": "all"},
        "trojan": {"server": "198.51.100.1", "port": "8450", "transport": "ws", "wsPath": "/trojan",
                   "sni": "srv.stand.test", "insecure": "yes", "password": s["TROJAN_PASSWORD"], "password:option": "all"},
    }[protocol]
    values = {**values, "dns": "203.0.113.1", **fields}
    return form(PNV + protocol, "new", name, *(f"{k}={v}" for k, v in values.items() if v is not None))


@pytest.mark.parametrize("protocol", ["tuic", "anytls", "shadowtls"])
def test_profile_from_the_form_connects(names, protocol):
    names.append("pnv-e-new")
    out = new(protocol, "pnv-e-new")
    assert out["valid"] and "error" not in out, out
    data = show("pnv-e-new", "vpn.data")
    assert data["schema"] == "2" and persistent("pnv-e-new") == "yes"
    assert not {"password", "uuid", "ss-password"} & set(data)
    since = cursor()
    assert up("pnv-e-new").returncode == 0
    assert wait_for(lambda: f"[{out['uuid']}] session succeeded" in journal(since, "GLIB_DOMAIN=plasma-nm-vpn"),
                    timeout=30)
    works("pnv-e-new")


def test_tuic_choices_and_ipv6_from_the_form(names):
    names.append("pnv-e-tuic6")
    out = new("tuic", "pnv-e-tuic6", congestionControl="bbr", udpRelayMode="quic", ipv6="yes",
              dns="203.0.113.1, 2001:db8:113::1")
    assert out["valid"], out
    data = show("pnv-e-tuic6", "vpn.data")
    assert data["congestion-control"] == "bbr" and data["udp-relay-mode"] == "quic" and data["ipv6"] == "yes"
    assert up("pnv-e-tuic6").returncode == 0
    works6("pnv-e-tuic6")


def test_shadowtls_key_of_the_wrong_length_is_refused(names):
    names.append("pnv-e-sskey")
    out = new("shadowtls", "pnv-e-sskey", **{"ss-password": "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="})
    assert not out["valid"], out


@pytest.mark.parametrize("transport,fields", [
    ("ws", {}),
    ("grpc", {"port": "8451", "transport": "grpc", "wsPath": None, "grpcService": "pnv-grpc"}),
    ("reality", {"port": "8452", "transport": "tcp", "wsPath": None, "sni": "www.stand.test", "insecure": None}),
])
def test_trojan_from_the_form_connects(names, transport, fields):
    """Trojan (9.16a): the transport's keys only, schema 3; Reality from its key."""
    names.append("pnv-e-trojan")
    if transport == "reality":
        s = bench_secrets()
        fields = {**fields, "pbk": s["REALITY_PUBLIC"], "sid": s["VLESS_SHORT_ID"]}
    out = new("trojan", "pnv-e-trojan", **fields)
    assert out["valid"] and "error" not in out, out
    data = show("pnv-e-trojan", "vpn.data")
    assert data["schema"] == "3"
    assert ("ws-path" in data) == (transport == "ws") and ("grpc-service" in data) == (transport == "grpc")
    assert ("reality-pbk" in data) == (transport == "reality")
    assert up("pnv-e-trojan").returncode == 0
    works("pnv-e-trojan")


@pytest.mark.parametrize("method,port,secret", [("2022-blake3-aes-128-gcm", "8453", "SS_PASSWORD"),
                                                 ("chacha20-ietf-poly1305", "8454", "SS_AEAD_PASSWORD")])
def test_shadowsocks_from_the_form_connects(names, method, port, secret):
    """Shadowsocks (9.16b): schema 3, the method from the package's list; a 2022 key of the wrong length refused."""
    names.append("pnv-e-ss")
    out = new("shadowsocks", "pnv-e-ss", ssMethod=method, port=port, password=bench_secrets()[secret])
    assert out["valid"] and "error" not in out, out
    data = show("pnv-e-ss", "vpn.data")
    assert data["schema"] == "3" and data["ss-method"] == method and "password" not in data
    assert up("pnv-e-ss").returncode == 0
    works("pnv-e-ss")
    bad = new("shadowsocks", "pnv-e-ss2", ssMethod="2022-blake3-aes-256-gcm", password=bench_secrets()["SS_PASSWORD"])
    assert not bad["valid"], bad
