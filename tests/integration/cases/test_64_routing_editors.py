# The routing group in the editors (9.15), through the test driver (editors.py): a profile made in its form routes as
# its mode and the user's lists say, and a list's change reaches the profiles that use it.
import json

import pytest

from conftest import sh
from editors import form, form_available, show  # noqa: F401
from helpers import fetch, journal, lists_mirror, wait_for
from test_60_killswitch import names  # noqa: F401
from test_61_routing import DIRECT, routing_up
from test_94_hysteria2_editor import new as new_hy2
from test_96_awg_editor import new as new_awg

pytestmark = [pytest.mark.routing, pytest.mark.test_build, pytest.mark.usefixtures("form_available")]

HY2 = "org.freedesktop.NetworkManager.pnv.hysteria2"


@pytest.fixture(autouse=True)
def mirror():
    with lists_mirror():
        yield


@pytest.fixture
def user_lists(tmp_path, monkeypatch):
    """The user's lists file, in a configuration directory of the test's own."""
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    path = tmp_path / "plasma-nm-vpn" / "routing-lists.json"
    path.parent.mkdir()

    def write(*lists, apps=None):
        entries = [{"name": n, "purpose": p, "domains": d, "subnets": s} for n, p, d, s in lists]
        if apps:
            entries[0]["apps"] = apps
        version = (3 if entries[0]["purpose"] == "proxied" else 2) if apps else 1
        path.write_text(json.dumps({"version": version, "lists": entries}))
    return write


def uuid_of(name):
    return sh(f"nmcli -g connection.uuid connection show {name}").strip()


def test_hysteria2_form_routes_by_its_lists(names, user_lists):
    """“Only blocked sites” with a list through the VPN: ya.ru, direct otherwise, goes through the server."""
    names.append("pnv-f-hy2")
    user_lists(("Через VPN", "proxied", ["ya.ru"], []), ("Банки", "direct", ["bank.example"], ["192.0.2.0/24"]))
    out = new_hy2("pnv-f-hy2", routing="blocked", **{"routing-lists": "Через VPN"})
    assert out["valid"] and "error" not in out, out
    data = show("pnv-f-hy2", "vpn.data")
    assert data["schema"] == "3" and data["routing"] == "blocked" and data["routing-lists"] == "Через VPN"
    assert data["proxied-domains"] == "ya.ru" and "direct-domains" not in data
    routing_up("pnv-f-hy2", uuid_of("pnv-f-hy2"), "blocked")
    assert "you are 192.0.2.2" not in fetch("http://ya.ru/", timeout=5)
    assert DIRECT in fetch("http://other.stand.test/", timeout=5)


def test_a_list_change_reaches_the_profile(names, user_lists):
    """What the dialog does after a save: the profiles naming the list get its new entries, secrets and all."""
    names.append("pnv-f-upd")
    user_lists(("Через VPN", "proxied", ["ya.ru"], []))
    assert new_hy2("pnv-f-upd", routing="blocked", **{"routing-lists": "Через VPN"})["valid"]
    user_lists(("Через VPN", "proxied", ["ya.ru", "other.stand.test"], []))
    result = form(HY2, "update-lists", "Через VPN")
    assert result["updated"] == ["pnv-f-upd"] and result["skipped"] == [], result
    assert show("pnv-f-upd", "vpn.data")["proxied-domains"] == "ya.ru, other.stand.test"
    assert set(show("pnv-f-upd", "vpn.secrets")) == {"password", "obfs-password"}
    routing_up("pnv-f-upd", uuid_of("pnv-f-upd"), "blocked")
    assert "you are 192.0.2.2" not in fetch("http://other.stand.test/", timeout=5)


def test_amneziawg_form_routes_by_subnets(names, user_lists):
    """AmneziaWG takes a list's subnets: the Russian site goes through the tunnel."""
    names.append("pnv-f-awg")
    user_lists(("Через VPN", "proxied", [], ["5.255.255.77/32"]))
    out = new_awg("pnv-f-awg", routing="except-ru", **{"routing-lists": "Через VPN"})
    assert out["valid"] and "error" not in out, out
    data = show("pnv-f-awg", "vpn.data")
    assert data["proxied-subnets"] == "5.255.255.77/32" and "proxied-domains" not in data
    routing_up("pnv-f-awg", uuid_of("pnv-f-awg"), "except-ru")
    assert wait_for(lambda: "direct site" in fetch("http://5.255.255.77/", timeout=5), timeout=10)
    assert "you are 192.0.2.2" not in fetch("http://5.255.255.77/", timeout=5)


def test_amneziawg_form_routes_by_domains(names, user_lists):
    """10.18: a list's domains in the AmneziaWG form, schema 4: the session's resolver sends the direct name
    direct, at an address the lists send through the tunnel."""
    names.append("pnv-f-awgd")
    user_lists(("Мои", "direct", ["mine.stand.test"], []))
    out = new_awg("pnv-f-awgd", routing="except-ru", **{"routing-lists": "Мои"})
    assert out["valid"] and "error" not in out, out
    data = show("pnv-f-awgd", "vpn.data")
    assert data["direct-domains"] == "mine.stand.test" and data["schema"] == "4"
    since = routing_up("pnv-f-awgd", uuid_of("pnv-f-awgd"), "except-ru")
    assert wait_for(lambda: "resolver: " in journal(since, "GLIB_DOMAIN=plasma-nm-vpn"), timeout=20)
    assert "you are 192.0.2.2" not in fetch("http://198.51.100.77/", timeout=5)
    assert "you are 192.0.2.2" in fetch("http://mine.stand.test/", timeout=5)


def test_form_routes_an_application_directly(names, user_lists):
    """10.21: a list's application through the Hysteria2 form gives direct-apps, schema 4; on a connection for pnv
    alone the application goes directly while the rest goes through the tunnel."""
    from test_66_apps import NEUTRAL, UNIT, USER, app_slice, run_in
    path = app_slice()
    names.append("pnv-f-app")
    user_lists(("Мои приложения", "direct", [], []), apps=["pnv-probe"])
    out = new_hy2("pnv-f-app", **{"routing-lists": "Мои приложения"})
    assert out["valid"] and "error" not in out, out
    data = show("pnv-f-app", "vpn.data")
    assert data["direct-apps"] == "pnv-probe" and data["schema"] == "4"
    sh(f"nmcli connection modify pnv-f-app connection.permissions user:{USER}")
    sh("nmcli connection up pnv-f-app")
    assert DIRECT in run_in(f"{path}/{UNIT}", NEUTRAL)
    assert DIRECT not in fetch(NEUTRAL, timeout=10)


def test_form_forces_an_application_through_the_vpn(names, user_lists):
    """11.14: a list through the VPN with an application, through the Hysteria2 form in "only blocked sites", gives
    proxied-apps, schema 5; on a connection for pnv alone the application reaches a site the mode sends direct only
    through the tunnel."""
    from test_66_apps import NEUTRAL, UNIT, USER, app_slice
    from test_66_forced import DIRECT_ANY, run_in
    path = app_slice()
    names.append("pnv-f-frc")
    user_lists(("Через VPN", "proxied", [], []), apps=["pnv-probe"])
    out = new_hy2("pnv-f-frc", **{"routing-lists": "Через VPN", "routing": "blocked"})
    assert out["valid"] and "error" not in out, out
    data = show("pnv-f-frc", "vpn.data")
    assert data["proxied-apps"] == "pnv-probe" and data["schema"] == "5"
    sh(f"nmcli connection modify pnv-f-frc connection.permissions user:{USER}")
    with lists_mirror():
        routing_up("pnv-f-frc", uuid_of("pnv-f-frc"), "blocked")
    out = run_in(f"{path}/{UNIT}", NEUTRAL)
    assert "direct site" in out and DIRECT_ANY not in out, out
