# Import in the editors (6.7) without a desktop, through the test driver (editors.py): the bench's links pasted
# into the form and its AmneziaWG .conf opened as a file, then connected; the messages for what is dropped or
# refused. The confirmation before replacing a filled-in form is a unit test (it is a dialog).
import os
import re
import sys

import pytest

from conftest import sh
from editors import works6, form, form_available, show, up, works  # noqa: F401
import json

from helpers import cursor, journal, wait_for
from test_32_network import bench_secrets
from test_40_awg import CLIENT, handshake
from test_60_killswitch import names  # noqa: F401

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "tools"))
import amnezia_link  # noqa: E402

pytestmark = [pytest.mark.test_build, pytest.mark.once, pytest.mark.usefixtures("form_available")]

HY2 = "org.freedesktop.NetworkManager.pnv.hysteria2"
VLESS = "org.freedesktop.NetworkManager.pnv.vless"
AWG = "org.freedesktop.NetworkManager.pnv.amneziawg"


def hy2_link():
    s = bench_secrets()
    return (f"hysteria2://{s['HY2_PASSWORD']}@srv.stand.test:443/?obfs=salamander&obfs-password={s['HY2_OBFS']}"
            "&sni=srv.stand.test&insecure=1&alpn=h3#bench")


def vless_link():
    s = bench_secrets()
    path = s["VLESS_PATH"].replace("/", "%2F")
    return (f"vless://{s['VLESS_UUID']}@198.51.100.1:443?type=xhttp&security=reality&encryption=none"
            f"&pbk={s['REALITY_PUBLIC']}&sid={s['VLESS_SHORT_ID']}&sni=www.stand.test&path={path}&fp=chrome#bench")


def imported(service, name, how, *after):
    """A new form, the import, then fields set by hand (DNS, storage) and saved."""
    return form(service, "new", name, *how, *after)


@pytest.mark.parametrize("protocol", ["hysteria2", "vless"])
def test_pasted_link_connects(names, protocol):
    names.append("pnv-i-link")
    service, link = (HY2, hy2_link()) if protocol == "hysteria2" else (VLESS, vless_link())
    secrets = ["password", "obfs-password"] if protocol == "hysteria2" else ["uuid"]
    # The import keeps the fields' default storage (the user's keychain), which needs an agent: stored for all here.
    out = imported(service, "pnv-i-link", [f"importText={link}", "click=importButton"], "dns=203.0.113.1",
                   *(f"{k}:option=all" for k in secrets))
    assert out["valid"] and "error" not in out, out
    assert "Imported" in out.get("import", ""), out
    assert set(show("pnv-i-link", "vpn.secrets")) == set(secrets)
    assert up("pnv-i-link").returncode == 0
    assert "203.0.113.1" in sh("dig +short +tries=2 +time=3 @203.0.113.1 stand.test A")
    works("pnv-i-link")


def test_failed_import_saves_nothing(names):
    names.append("pnv-i-bad")
    out = imported(HY2, "pnv-i-bad", ["importText=hy2://x@h.example:443?obfs=gecko", "click=importButton"])
    assert not out["valid"] and "gecko is not supported" in out.get("import", ""), out
    assert sh("nmcli -g NAME connection show", check=False).count("pnv-i-bad") == 0


@pytest.fixture
def conf(tmp_path):
    def write(text):
        path = tmp_path / "import.conf"
        path.write_text(text)
        os.chmod(tmp_path, 0o755)
        return str(path)
    return write


def test_conf_file_connects_with_default_dns(names, conf):
    """The bench's client .conf has no DNS: the field stays empty and the daemon gives the defaults. It has no
    Address either (the AmneziaWG tests set it): added here, as a provider's .conf would have it."""
    names.append("pnv-i-conf")
    text = open(CLIENT).read().replace("[Interface]", "[Interface]\nAddress = 100.64.0.2/24", 1)
    assert not re.search(r"^\s*DNS\s*=", text, re.M | re.I)
    out = imported(AWG, "pnv-i-conf", [f"importFile={conf(text)}"], "private-key:option=all",
                   "awg-headerprotectionkey:option=all", "allowedIps=0.0.0.0/0")
    assert out["valid"] and "error" not in out, out
    uuid = out["uuid"]
    assert "dns" not in show("pnv-i-conf", "vpn.data")
    assert up("pnv-i-conf").returncode == 0
    assert wait_for(lambda: handshake(uuid) > 0, timeout=20)
    dns = sh("nmcli -g IP4.DNS connection show pnv-i-conf")
    assert "1.1.1.1" in dns and "9.9.9.9" in dns, dns
    sh("nmcli connection down pnv-i-conf")


def test_conf_warnings_are_listed(names, conf):
    names.append("pnv-i-warn")
    text = open(CLIENT).read().replace("[Interface]", "[Interface]\nPostUp = touch /tmp/x\nTable = off\n"
                                       "Address = fd00::2/64, 10.8.0.2/24, 10.8.0.3/24", 1)
    out = imported(AWG, "pnv-i-warn", [f"importFile={conf(text)}"])
    message = out.get("import", "")
    for dropped in ("PostUp is a wg-quick setting", "Table is a wg-quick setting", "Address: entry 3 was dropped"):
        assert dropped in message, message
    # The IPv6 address is kept since 0.2.0 (8.8).
    assert "IPv6" not in message, message


def bench_vpn_link():
    """The bench's AmneziaWG client as AmneziaVPN would export it (8.18): the fields in last_config, DNS in dns1."""
    kv = dict(re.findall(r"^(\w+)\s*=\s*(.+?)\s*$", open(CLIENT).read(), re.M))
    host, port = kv["Endpoint"].rsplit(":", 1)
    params = {k: v for k, v in kv.items() if k in amnezia_link.ORDER}
    container = amnezia_link.awg_container("3.1", host=host, port=int(port), client_ip="100.64.0.2",
                                           private=kv["PrivateKey"], server=kv["PublicKey"],
                                           psk=kv.get("PresharedKey", ""), params=params,
                                           keepalive=kv["PersistentKeepalive"])
    return amnezia_link.vpn_link(amnezia_link.server(container, host=host, dns=("203.0.113.1", None)))


def test_vpn_link_connects(names):
    names.append("pnv-i-vpn")
    out = imported(AWG, "pnv-i-vpn", [f"importText={bench_vpn_link()}", "click=importButton"],
                   "private-key:option=all", "awg-headerprotectionkey:option=all")
    assert out["valid"] and "error" not in out, out
    data = show("pnv-i-vpn", "vpn.data")
    assert data["address"] == "100.64.0.2/32" and data["dns"] == "203.0.113.1", data
    assert data["allowed-ips"] == "0.0.0.0/0, ::/0" and data["schema"] == "2", data
    assert up("pnv-i-vpn").returncode == 0
    assert wait_for(lambda: handshake(out["uuid"]) > 0, timeout=20)
    works("pnv-i-vpn")


def test_vpn_link_in_another_editor_names_the_type(names):
    names.append("pnv-i-vpn2")
    out = imported(HY2, "pnv-i-vpn2", [f"importText={bench_vpn_link()}", "click=importButton"])
    assert "add it as “AmneziaWG”" in out.get("import", ""), out
    assert not out["valid"]


def bench_xray_link():
    """The bench's VLESS XHTTP Reality server as an AmneziaVPN Xray container would carry it (8.19)."""
    s = bench_secrets()
    container = amnezia_link.xray_container(host="198.51.100.1", port=443, uuid=s["VLESS_UUID"],
                                            pbk=s["REALITY_PUBLIC"], sid=s["VLESS_SHORT_ID"], sni="www.stand.test",
                                            path=s["VLESS_PATH"], fingerprint="chrome")
    return amnezia_link.vpn_link(amnezia_link.server(container, host="198.51.100.1", dns=("203.0.113.1", None)))


def test_vpn_xray_link_connects(names):
    names.append("pnv-i-vpnx")
    out = imported(VLESS, "pnv-i-vpnx", [f"importText={bench_xray_link()}", "click=importButton"], "uuid:option=all")
    assert out["valid"] and "error" not in out, out
    data = show("pnv-i-vpnx", "vpn.data")
    assert data["xhttp-path"] == bench_secrets()["VLESS_PATH"] and "xPaddingBytes" in data["xhttp-extra"], data
    assert set(show("pnv-i-vpnx", "vpn.secrets")) == {"uuid"}
    assert up("pnv-i-vpnx").returncode == 0
    works("pnv-i-vpnx")


def test_full_access_link_is_refused_and_not_logged(names):
    names.append("pnv-i-full")
    since = cursor()
    link = amnezia_link.vpn_link(amnezia_link.server(*amnezia_link.full_access(), userName="root",
                                                     password="pnv-made-up-ssh-password", port=22))
    out = imported(AWG, "pnv-i-full", [f"importText={link}", "click=importButton"])
    assert "full access" in out.get("import", ""), out
    assert not out["valid"]
    assert "pnv-made-up-ssh-password" not in json.dumps(out)
    assert "pnv-made-up-ssh-password" not in journal(since)
    assert sh("nmcli -g NAME connection show", check=False).count("pnv-i-full") == 0


PNV = "org.freedesktop.NetworkManager.pnv."


def client_json(protocol):
    """A client config for the bench (8.20), as a user would paste it: sing-box with a TUN inbound, a direct
    outbound and route.final, or xray with a socks inbound and a freedom outbound."""
    s = bench_secrets()
    tls = {"enabled": True, "server_name": "srv.stand.test", "insecure": True}
    outbound = {
        "hysteria2": {"type": "hysteria2", "server": "srv.stand.test", "server_port": 443, "password": s["HY2_PASSWORD"],
                      "obfs": {"type": "salamander", "password": s["HY2_OBFS"]}, "tls": {**tls, "alpn": ["h3"]}},
        "tuic": {"type": "tuic", "server": "198.51.100.1", "server_port": 8443, "uuid": s["TUIC_UUID"],
                 "password": s["TUIC_PASSWORD"], "congestion_control": "bbr", "tls": {**tls, "alpn": ["h3"]}},
        "anytls": {"type": "anytls", "server": "198.51.100.1", "server_port": 8444, "password": s["ANYTLS_PASSWORD"],
                   "tls": {**tls, "utls": {"enabled": True, "fingerprint": "firefox"}}},
        "shadowtls": {"type": "shadowsocks", "method": "2022-blake3-aes-128-gcm", "password": s["SS_PASSWORD"],
                      "detour": "stls"},
    }.get(protocol)
    if protocol == "vless":
        container = amnezia_link.xray_container(host="198.51.100.1", port=443, uuid=s["VLESS_UUID"],
                                                pbk=s["REALITY_PUBLIC"], sid=s["VLESS_SHORT_ID"], sni="www.stand.test",
                                                path=s["VLESS_PATH"], fingerprint="chrome")
        config = json.loads(container["xray"]["last_config"])
        config["outbounds"].append({"tag": "direct", "protocol": "freedom"})
        config["dns"] = {"servers": ["203.0.113.1"]}
        return json.dumps(config, indent=2)
    outbounds = [{**outbound, "tag": "proxy"}, {"type": "direct", "tag": "direct"}]
    if protocol == "shadowtls":
        outbounds.append({"type": "shadowtls", "tag": "stls", "server": "198.51.100.1", "server_port": 8445, "version": 3,
                          "password": s["SHADOWTLS_PASSWORD"], "tls": {**tls, "server_name": "www.stand.test"}})
    return json.dumps({"dns": {"servers": [{"type": "udp", "tag": "bench", "server": "203.0.113.1"}]},
                       "inbounds": [{"type": "tun", "tag": "tun-in", "address": ["172.19.0.1/30"], "auto_route": True}],
                       "outbounds": outbounds, "route": {"final": "proxy"}}, indent=2)


@pytest.mark.parametrize("protocol", ["vless", "hysteria2", "tuic", "anytls", "shadowtls"])
def test_client_json_connects(names, protocol):
    names.append("pnv-i-json")
    secrets = {"vless": ["uuid"], "hysteria2": ["password", "obfs-password"], "tuic": ["uuid", "password"],
               "anytls": ["password"], "shadowtls": ["password", "ss-password"]}[protocol]
    out = imported(PNV + protocol, "pnv-i-json", [f"importText={client_json(protocol)}", "click=importButton"],
                   *(f"{k}:option=all" for k in secrets))
    assert out["valid"] and "error" not in out, out
    assert show("pnv-i-json", "vpn.data")["dns"] == "203.0.113.1"
    assert set(show("pnv-i-json", "vpn.secrets")) == set(secrets)
    assert up("pnv-i-json").returncode == 0
    works("pnv-i-json")


def test_client_json_in_another_editor_names_the_type(names):
    names.append("pnv-i-json2")
    out = imported(PNV + "anytls", "pnv-i-json2", [f"importText={client_json('tuic')}", "click=importButton"])
    assert "add it as “TUIC”" in out.get("import", ""), out
    assert not out["valid"]


@pytest.mark.parametrize("case", ["peers", "gecko", "other-protocol"])
def test_refused_imports_leave_the_form(names, conf, case):
    names.append("pnv-i-ref")
    if case == "peers":
        text = open(CLIENT).read()
        peer = text[text.index("[Peer]"):]
        out = imported(AWG, "pnv-i-ref", [f"importFile={conf(text + chr(10) + peer)}"])
        expected = "more than one [Peer]"
    elif case == "gecko":
        out = imported(HY2, "pnv-i-ref", ["importText=hy2://x@h.example:443?obfs=gecko", "click=importButton"])
        expected = "gecko is not supported"
    else:
        out = imported(HY2, "pnv-i-ref", [f"importText={vless_link()}", "click=importButton"])
        expected = "as “VLESS” in"
    assert expected in out.get("import", ""), out
    assert not out["valid"]
    assert sh("nmcli -g NAME connection show", check=False).count("pnv-i-ref") == 0


# Export (6.8), through the same driver: what an editor's "Export…" writes to a file.
def exported(service, uuid, tmp_path, secrets):
    path = tmp_path / ("secrets.txt" if secrets else "plain.txt")
    os.chmod(tmp_path, 0o755)
    out = form(service, "edit", uuid, f"{'exportSecretsFile' if secrets else 'exportFile'}={path}")
    assert "error" not in out, out
    return path


def test_mlkem_survives_import_export_import(names, tmp_path):
    names += ["pnv-i-mlkem", "pnv-i-mlkem2"]
    golden = open(f"{os.path.dirname(__file__)}/../../golden/xray-26.12.22/mlkem.json").read()
    value = golden[golden.index("mlkem768x25519plus."):]
    value = value[:value.index('"')]
    link = vless_link().replace("encryption=none", f"encryption={value}")
    out = imported(VLESS, "pnv-i-mlkem", [f"importText={link}", "click=importButton"], "uuid:option=all")
    assert out["valid"] and "error" not in out, out
    assert show("pnv-i-mlkem", "vpn.data")["encryption"] == value
    path = exported(VLESS, out["uuid"], tmp_path, secrets=True)
    text = path.read_text()
    assert f"encryption={value}" in text
    again = imported(VLESS, "pnv-i-mlkem2", [f"importText={text}", "click=importButton"], "uuid:option=all")
    assert again["valid"] and show("pnv-i-mlkem2", "vpn.data")["encryption"] == value


@pytest.mark.parametrize("protocol", ["hysteria2", "vless", "amneziawg"])
def test_export_secrets_and_modes(names, conf, tmp_path, protocol):
    names.append("pnv-i-exp")
    if protocol == "amneziawg":
        text = open(CLIENT).read().replace("[Interface]", "[Interface]\nAddress = 100.64.0.2/24", 1)
        out = imported(AWG, "pnv-i-exp", [f"importFile={conf(text)}"], "private-key:option=all",
                       "awg-headerprotectionkey:option=all")
        service, secrets = AWG, ("PrivateKey", "HeaderProtectionKey", "PresharedKey")
    else:
        service, link = (HY2, hy2_link()) if protocol == "hysteria2" else (VLESS, vless_link())
        names_ = ["password", "obfs-password"] if protocol == "hysteria2" else ["uuid"]
        out = imported(service, "pnv-i-exp", [f"importText={link}", "click=importButton"],
                       *(f"{k}:option=all" for k in names_))
        s = bench_secrets()
        secrets = (s["HY2_PASSWORD"], s["HY2_OBFS"]) if protocol == "hysteria2" else (s["VLESS_UUID"],)
    assert out["valid"], out
    plain = exported(service, out["uuid"], tmp_path, secrets=False)
    assert not any(secret in plain.read_text() for secret in secrets)
    assert os.stat(plain).st_mode & 0o777 == 0o644
    with_secrets = exported(service, out["uuid"], tmp_path, secrets=True)
    assert os.stat(with_secrets).st_mode & 0o777 == 0o600
    if protocol != "amneziawg":
        assert all(secret in with_secrets.read_text() for secret in secrets)


def test_conf_with_ipv6_connects(names, conf):
    """A provider's .conf with IPv6 entries (8.8): imported as they are, no warnings, saved as schema 2, connected,
    and IPv6 goes through the tunnel."""
    names.append("pnv-i-six")
    text = open(CLIENT).read().replace("[Interface]", "[Interface]\nAddress = 100.64.0.2/24, 2001:db8:64::2/128\n"
                                       "DNS = 203.0.113.1, 2001:db8:113::1", 1)
    text = re.sub(r"^AllowedIPs\s*=.*$", "AllowedIPs = 0.0.0.0/1, 128.0.0.0/1, ::/1, 8000::/1", text, flags=re.M)
    out = imported(AWG, "pnv-i-six", [f"importFile={conf(text)}"], "private-key:option=all",
                   "awg-headerprotectionkey:option=all")
    assert out["valid"] and "error" not in out, out
    assert "Imported." in out.get("import", ""), out
    data = show("pnv-i-six", "vpn.data")
    assert data["address"] == "100.64.0.2/24, 2001:db8:64::2/128" and data["allowed-ips"] == "0.0.0.0/0, ::/0"
    assert data["dns"] == "203.0.113.1, 2001:db8:113::1" and data["schema"] == "2"
    assert up("pnv-i-six").returncode == 0
    assert wait_for(lambda: handshake(out["uuid"]) > 0, timeout=20)
    works6("pnv-i-six")
