# The subscriptions' direct fetch in both DNS modes (12.16): the fetch service resolves the panel's name with
# systemd-resolved too, whose stub resolv.conf and io.systemd.Resolve are under /run/systemd, which its sandbox
# otherwise hides (11.18). In the main suite, since the DNS mode changes it.
import pytest

from conftest import sh
from test_65_subscription_fetch import ask


@pytest.fixture(autouse=True, scope="module")
def socket_unit():
    sh("systemctl daemon-reload && systemctl start plasma-nm-vpn-fetch.socket")


def test_directly_by_name():
    a = ask("https://panel.stand.test/sub/good")
    assert a.get("status") == 200 and a["path"] == "direct", a
