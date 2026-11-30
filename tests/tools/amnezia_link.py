# AmneziaVPN vpn:// links built the way amnezia-client (dev, 2026-11) exports a connection: exportController.cpp
# generateConnectionConfig() and generateVpnUrl(), the AmneziaWG client config of awgProtocolConfig.cpp
# (AwgClientConfig::toJson) filled from server_scripts/awg{,_legacy}/template.conf. They follow the client's code;
# none was made by a running client against a real server, since the bench has no AmneziaVPN server (8.18).
#
# python3 tests/tools/amnezia_link.py <dir>  writes the unit test fixtures (tests/unit/data/import/amnezia).
# Standard library only: the integration cases import it in the test VM.
import base64
import hashlib
import json
import struct
import sys
import zlib
from pathlib import Path


def key(label):
    """A made-up X25519 key: 32 bytes in base64."""
    return base64.b64encode(hashlib.sha256(label.encode()).digest()).decode()


def qcompress(data, level=8):
    """Qt's qCompress(): the uncompressed length, big-endian, then a zlib stream."""
    return struct.pack(">I", len(data)) + zlib.compress(data, level)


def to_json(obj):
    """QJsonDocument::toJson(): indented by 4, keys sorted (QJsonObject keeps them so)."""
    return json.dumps(obj, indent=4, sort_keys=True, ensure_ascii=False).encode()


def vpn_link(obj, compressed=True):
    data = qcompress(to_json(obj)) if compressed else to_json(obj)
    return "vpn://" + base64.urlsafe_b64encode(data).decode().rstrip("=")


# The AmneziaWG parameters by version (awgVersionOf(), awgInstaller.cpp's defaults for 3.1).
PARAMS = {
    "1.5": {"Jc": "4", "Jmin": "10", "Jmax": "50", "S1": "52", "S2": "37", "H1": "1180224171", "H2": "2081460574",
            "H3": "1546382315", "H4": "1873923482", "I1": "<b 0xf6ab3267fa><c><b 0xf6ab><t><r 10><wt 10>"},
    "2": {"Jc": "5", "Jmin": "10", "Jmax": "50", "S1": "15", "S2": "18", "S3": "20", "S4": "23",
          "H1": "100000-100100", "H2": "200000-200100", "H3": "300000-300100", "H4": "400000-400100"},
    "3.1": {"Jc": "5", "Jmin": "10", "Jmax": "50", "S1": "12", "S2": "12", "S3": "12", "S4": "12", "H1": "1",
            "H2": "2", "H3": "3", "H4": "4", "HeaderProtectionKey": key("hpk"), "RekeyAfterTime": "100-120",
            "RekeyTimeout": "3-7", "RejectAfterTime": "150-180", "KeepaliveTimeout": "5-15",
            "MaxHandshakeAttempts": "15-20", "RandomTrailers": "on", "DisableCookies": "on"},
}
ORDER = ["Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4", "H1", "H2", "H3", "H4", "I1", "I2", "I3", "I4", "I5",
         "HeaderProtectionKey", "ContentPaddingAddition", "RekeyAfterTime", "RekeyTimeout", "RejectAfterTime",
         "KeepaliveTimeout", "MaxHandshakeAttempts", "RandomTrailers", "DisableCookies"]


def awg_container(version="3.1", host="203.0.113.10", port=41234, client_ip="10.8.1.2", private=None, public=None,
                  server=None, psk=None, params=None, keepalive=None, mtu="1376"):
    params = dict(PARAMS[version] if params is None else params)
    """psk "": none."""
    private, public = private or key("client"), public or key("client-public")
    server, psk = server or key("server"), key("psk") if psk is None else psk
    keepalive = keepalive or ("25-35" if version == "3.1" else "25")
    lines = [f"Address = {client_ip}/32", "DNS = $PRIMARY_DNS, $SECONDARY_DNS", f"PrivateKey = {private}"]
    peer = [f"PublicKey = {server}", *([f"PresharedKey = {psk}"] if psk else [])]
    lines += [f"{k} = {params[k]}" for k in ORDER if params.get(k)]
    endpoint = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    config = "\n".join(["[Interface]", *lines, "", "[Peer]", *peer, "AllowedIPs = 0.0.0.0/0, ::/0", f"Endpoint = {endpoint}",
                        f"PersistentKeepalive = {keepalive}", ""])
    client = {"config": config, "hostName": host, "port": port, "client_ip": client_ip, "client_priv_key": private,
              "client_pub_key": public, "clientId": public, "server_pub_key": server, **({"psk_key": psk} if psk else {}),
              "allowed_ips": ["0.0.0.0/0", "::/0"], "persistent_keep_alive": keepalive, "mtu": mtu,
              **{k: v for k, v in params.items() if v}}
    server_side = {"port": str(port), "protocol_version": version, "subnet_address": "10.8.1.0",
                   "transport_proto": "udp", **params, **{f"I{n}": params.get(f"I{n}", "") for n in range(1, 6)},
                   "last_config": json.dumps(client, separators=(",", ":"), sort_keys=True)}
    return {"container": "amnezia-awg" if version == "1.5" else "amnezia-awg2", "awg": server_side}


def xray_container(host="203.0.113.10"):
    """Enough of an Xray container for the choice of containers; its mapping is 8.19's."""
    client = {"outbounds": [{"protocol": "vless", "settings": {"vnext": [{"address": host, "port": 443, "users": [
        {"encryption": "none", "id": "2dd61d93-75d8-4da4-ac0e-6aece7eac365"}]}]}, "streamSettings": {
        "network": "xhttp", "security": "reality"}}]}
    return {"container": "amnezia-xray", "xray": {"port": "443", "xray_settings_version": 2,
                                                  "last_config": json.dumps(client, separators=(",", ":"))}}


def server(*containers, default=None, host="203.0.113.10", dns=("1.1.1.1", "1.0.0.1"), **top):
    """generateConnectionConfig(): no userName, password or port; dns1/dns2 from getDnsPair()."""
    obj = {"format_version": 1, "description": "Fixture server", "hostName": host, "containers": list(containers),
           "defaultContainer": default or containers[0]["container"], "dns1": dns[0], "dns2": dns[1], **top}
    return {k: v for k, v in obj.items() if v is not None}


def fixtures():
    deep = server(awg_container())
    deep["nested"] = json.loads("[" * 20 + "]" * 20)
    deep_client = awg_container()
    deep_client["awg"]["last_config"] = deep_client["awg"]["last_config"][:-1] + ',"x":' + "[" * 20 + "]" * 20 + "}"
    bomb = qcompress(b'{"containers": [], "x": "' + b"a" * (2 * 64 * 1024) + b'"}', 9)
    return {
        "awg-1.5.txt": vpn_link(server(awg_container("1.5"))),
        "awg-2.txt": vpn_link(server(awg_container("2"))),
        "awg-3.1.txt": vpn_link(server(awg_container("3.1"))),
        "awg-uncompressed.txt": "vpn://" + base64.b64encode(to_json(server(awg_container("2")))).decode(),
        "awg-json.txt": to_json(server(awg_container("1.5"))).decode(),
        "awg-ipv6.txt": vpn_link(server(awg_container("2", host="2001:db8::10"), host="2001:db8::10",
                                        dns=("2001:db8::53", "1.1.1.1"))),
        "awg-and-xray.txt": vpn_link(server(xray_container(), awg_container("3.1"), default="amnezia-xray")),
        "xray-only.txt": vpn_link(server(xray_container())),
        "unsupported.txt": vpn_link(server({"container": "amnezia-openvpn", "openvpn": {"last_config": "{}"}},
                                           {"container": "amnezia-wireguard", "wireguard": {"last_config": "{}"}})),
        "format-version-2.txt": vpn_link(server(awg_container(), format_version=2)),
        "bomb.txt": "vpn://" + base64.urlsafe_b64encode(bomb).decode().rstrip("="),
        "truncated.txt": vpn_link(server(awg_container()))[:-40],
        "deep.txt": vpn_link(deep),
        "deep-last-config.txt": vpn_link(server(deep_client)),
    }


if __name__ == "__main__":
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    for name, text in fixtures().items():
        (out / name).write_text(text + ("" if text.endswith("\n") else "\n"))
