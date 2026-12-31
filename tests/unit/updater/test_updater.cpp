// SPDX-License-Identifier: MIT
// The updater's core (9.18): its state file, the HWID, what a fetch's failure says, and a response into a state.
#include <QFile>
#include <QJsonArray>
#include <QJsonObject>
#include <QDir>
#include <QTemporaryDir>
#include <QTest>

#include "explain.h"
#include "importlink.h"
#include "messages.h"
#include "pnv-banners.h"
#include "pnv-profile.h"
#include "parse.h"
#include "startvpn.h"
#include "store.h"

class TestUpdater : public QObject
{
    Q_OBJECT

    QTemporaryDir dir;

private Q_SLOTS:
    void initTestCase()
    {
        QVERIFY(dir.isValid());
        qputenv("XDG_STATE_HOME", dir.path().toUtf8());
    }

    void stateIsTheUsersOwn()
    {
        PnvSubscriptionStore store;
        QVERIFY(store.load());
        PnvSubscriptionState &s = store.add(QStringLiteral("https://panel.example/sub/secret"));
        const QString id = s.id, hwid = s.hwidId;
        QCOMPARE(hwid.size(), 32);
        QVERIFY(store.save());
        QFile file(PnvSubscriptionStore::path());
        QCOMPARE(file.permissions() & (QFileDevice::ReadGroup | QFileDevice::ReadOther), QFileDevice::Permissions());
        PnvSubscriptionStore again;
        QVERIFY(again.load());
        QCOMPARE(again.find(id)->url, QStringLiteral("https://panel.example/sub/secret"));
        // The HWID stays until it is reset.
        QCOMPARE(again.find(id)->hwidId, hwid);
        QVERIFY(PnvSubscriptionStore::newHwid() != hwid);
    }

    void toldOnce()
    {
        constexpr qint64 now = 1800000000, day = 86400;
        PnvSubscriptionState s;
        QVERIFY(!pnvExpiryDue(s, now) && !pnvTrafficDue(s));
        s.expire = now + 4 * day;
        QVERIFY(!pnvExpiryDue(s, now));
        QVERIFY(pnvExpiryDue(s, now + 2 * day));
        QVERIFY(!pnvExpiryDue(s, now + 3 * day));
        s.expire += 30 * day;
        QVERIFY(!pnvExpiryDue(s, now + 3 * day));
        QVERIFY(pnvExpiryDue(s, now + 32 * day));

        s.total = 100;
        s.download = 79;
        QCOMPARE(pnvTrafficDue(s), 0);
        s.upload = 1;
        QCOMPARE(pnvTrafficDue(s), 80);
        QCOMPARE(pnvTrafficDue(s), 0);
        s.total = 0; // an answer without the header
        QCOMPARE(pnvTrafficDue(s), 0);
        s.total = 100;
        QCOMPARE(pnvTrafficDue(s), 0);
        s.download = 200;
        QCOMPARE(pnvTrafficDue(s), 95);
        s.download = 1; // a new period
        QCOMPARE(pnvTrafficDue(s), 0);
        s.download = 99;
        QCOMPARE(pnvTrafficDue(s), 95);
    }

    void refusedUrls()
    {
        QVERIFY(pnvRefuseUrl(QStringLiteral("https://panel.example/sub/x")).isEmpty());
        QVERIFY(!pnvRefuseUrl(QStringLiteral("http://panel.example/sub/x")).isEmpty());
        QVERIFY(pnvRefuseUrl(QStringLiteral("happ://crypt2/AAAA")).contains(QLatin1String("Happ")));
        QVERIFY(!pnvRefuseUrl(QStringLiteral("panel.example")).isEmpty());
    }

    void explained()
    {
        PnvSubscriptionState s;
        PnvFetchAnswer a;
        a.status = 404;
        a.headers.insert(QStringLiteral("x-hwid-active"), QStringLiteral("true"));
        QVERIFY(pnvExplainFetch(a, s, false).contains(QLatin1String("HWID")));
        s.hwid = true;
        QVERIFY(!pnvExplainFetch(a, s, false).contains(QLatin1String("HWID")));
        PnvFetchAnswer blocked;
        blocked.reason = QStringLiteral("blocked");
        QVERIFY(pnvExplainFetch(blocked, s, false).contains(QLatin1String("kill switch")));
        PnvFetchAnswer direct;
        direct.reason = QStringLiteral("transport");
        direct.path = QStringLiteral("direct");
        direct.error = QStringLiteral("Couldn't resolve host name"); // curl_easy_strerror: no host, no URL
        QVERIFY(pnvExplainFetch(direct, s, true).contains(QLatin1String("Connect a VPN")));
        QVERIFY(pnvExplainFetch(direct, s, true).contains(direct.error));
        PnvFetchAnswer ok;
        ok.status = 200;
        QVERIFY(pnvExplainFetch(ok, s, false).isEmpty());
    }

    void bannersNamingApplications()
    {
        // 12.13: the ids after the fixed text stay as they are.
        QCOMPARE(pnvBannerText(QStringLiteral(PNV_BANNER_UNFOLLOWED "org.telegram.desktop, opera")),
                 QStringLiteral("Not followed, so they follow the routing mode: org.telegram.desktop, opera"));
        QVERIFY(pnvBannerText(QStringLiteral(PNV_BANNER_NEWLY_DIRECT "opera")).endsWith(QLatin1String(": opera")));
        // 12.13b: each application's status.
        QCOMPARE(pnvBannerText(QStringLiteral(PNV_BANNER_STATUS "firefox-esr: followed (2); flatpak:im.riot.Riot: not "
                                                                "running; org.telegram.desktop: cannot be followed")),
                 QStringLiteral("Applications: firefox-esr: followed (2 units); flatpak:im.riot.Riot: not running; "
                                "org.telegram.desktop: cannot be followed"));
    }

    void responseIntoState()
    {
        QFile f(QStringLiteral(PNV_SOURCE_DIR "/tests/unit/data/subscriptions/marzban.txt"));
        QVERIFY(f.open(QIODevice::ReadOnly));
        PnvSubscriptionState s;
        QString error;
        const QMap<QString, QString> headers{{QStringLiteral("profile-title"), QStringLiteral("base64:TWFyemJhbg==")},
                                             {QStringLiteral("profile-update-url"), QStringLiteral("https://new.example/sub")},
                                             {QStringLiteral("profile-update-interval"), QStringLiteral("400")}};
        QVERIFY2(pnvApplyResponse(s, f.readAll(), headers, &error, QStringLiteral(PNV_SOURCE_DIR "/tests/unit/data/share")),
                 qPrintable(error));
        QCOMPARE(s.title, QStringLiteral("Marzban"));
        QCOMPARE(s.updateHours, 168);
        QCOMPARE(s.otherUrls, QStringList{QStringLiteral("https://new.example/sub")});
        QCOMPARE(s.servers.size() + s.skipped.size(), 6);
        // A refused response leaves the servers as they were.
        const auto before = s.servers;
        QVERIFY(!pnvApplyResponse(s, "hello", {}, &error));
        QCOMPARE(s.servers, before);
    }

    void formatsCombined()
    {
        const auto server = [](const QString &identity, const QString &remark) {
            return QJsonObject{{QStringLiteral("identity"), identity}, {QStringLiteral("remark"), remark}};
        };
        const auto skip = [](const QString &what, const QString &remark) {
            return QJsonObject{{QStringLiteral("reason"), QStringLiteral("unsupported")}, {QStringLiteral("what"), what},
                               {QStringLiteral("remark"), remark}};
        };
        PnvSubscriptionState links, singBox, s;
        links.title = QStringLiteral("Links");
        links.servers = {server(QStringLiteral("a"), QStringLiteral("One")), server(QStringLiteral("b"), QStringLiteral("Two"))};
        links.skipped = {skip(QStringLiteral("x"), QStringLiteral("Three")), skip(QStringLiteral("y"), QString())};
        links.otherUrls = {QStringLiteral("https://one.example/")};
        singBox.title = QStringLiteral("sing-box");
        singBox.routingIgnored = true;
        singBox.servers = {server(QStringLiteral("b"), QStringLiteral("Two")), server(QStringLiteral("c"), QStringLiteral("Three"))};
        singBox.skipped = {skip(QStringLiteral("y"), QString())};
        singBox.otherUrls = {QStringLiteral("https://one.example/"), QStringLiteral("https://two.example/")};
        pnvCombine(s, {links, singBox});
        QCOMPARE(s.title, QStringLiteral("Links"));
        QVERIFY(!s.routingIgnored);
        QStringList identities;
        for (const QJsonValue &v : std::as_const(s.servers))
            identities << v[QStringLiteral("identity")].toString();
        QCOMPARE(identities, (QStringList{QStringLiteral("a"), QStringLiteral("b"), QStringLiteral("c")}));
        QCOMPARE(s.skipped, QJsonArray{skip(QStringLiteral("y"), QString())});
        QCOMPARE(s.otherUrls, (QStringList{QStringLiteral("https://one.example/"), QStringLiteral("https://two.example/")}));

        PnvSubscriptionState many;
        for (int i = 0; i <= PNV_SUB_MAX_SERVERS; i++)
            many.servers.append(server(QString::number(i), QStringLiteral("S%1").arg(i)));
        pnvCombine(s, {many, many});
        QCOMPARE(s.servers.size(), PNV_SUB_MAX_SERVERS);
        QCOMPARE(s.skipped.size(), 1);
        QCOMPARE(s.skipped[0][QStringLiteral("reason")].toString(), QStringLiteral("limit"));
    }

    void startSecondaries()
    {
        const auto base = [](const QString &type, const QStringList &secondaries, const QVariantMap &extra = {}) {
            NMVariantMapMap m{{QStringLiteral("connection"), QVariantMap{{QStringLiteral("type"), type},
                                                                         {QStringLiteral("secondaries"), secondaries}}}};
            for (auto it = extra.cbegin(); it != extra.cend(); ++it)
                m[QStringLiteral("connection")].insert(it.key(), it.value());
            return m;
        };
        const QString wifi = QStringLiteral("802-11-wireless"), user = QStringLiteral("user-made"), old = QStringLiteral("old");
        // The user's own secondary stays; the one placed before goes; the new one comes last, once.
        QCOMPARE(pnvStartSecondaries(base(wifi, {user, old}), QStringLiteral("new"), {old}),
                 (QStringList{user, QStringLiteral("new")}));
        QCOMPARE(pnvStartSecondaries(base(QStringLiteral("802-3-ethernet"), {old, user}), old, {old}), (QStringList{old, user}));
        QCOMPARE(pnvStartSecondaries(base(QStringLiteral("gsm"), {old}), QString(), {old}), QStringList());
        QVERIFY(!pnvStartSecondaries(base(QStringLiteral("bridge"), {}), old, {}));
        QVERIFY(!pnvStartSecondaries(base(QStringLiteral("vpn"), {}), old, {}));
        QVERIFY(!pnvStartSecondaries(base(QStringLiteral("802-3-ethernet"), {}, {{QStringLiteral("master"), QStringLiteral("bond0")}}), old, {}));
        NMVariantMapMap hotspot = base(wifi, {});
        hotspot.insert(QStringLiteral("802-11-wireless"), QVariantMap{{QStringLiteral("mode"), QStringLiteral("ap")}});
        QVERIFY(!pnvStartSecondaries(hotspot, old, {}));
    }

    // The networks without the VPN (0.9.0).
    void leftWithoutVpn()
    {
        const QString vpn = QStringLiteral("vpn"), home = QStringLiteral("home"), office = QStringLiteral("office");
        QVERIFY(!pnvLeftWithoutVpn({}, {office}, vpn));
        QVERIFY(pnvLeftWithoutVpn({{office, {}, true}}, {office}, vpn));
        QVERIFY(!pnvLeftWithoutVpn({{home, {vpn}, true}}, {office}, vpn));
        // One of two with the VPN keeps it; one that leads nowhere counts for nothing.
        QVERIFY(!pnvLeftWithoutVpn({{office, {}, true}, {home, {vpn}, true}}, {office}, vpn));
        QVERIFY(pnvLeftWithoutVpn({{office, {}, true}, {home, {vpn}, false}}, {office}, vpn));
        QVERIFY(!pnvLeftWithoutVpn({{office, {}, false}}, {office}, vpn));
        // Set by the user in the network's own settings.
        QVERIFY(!pnvLeftWithoutVpn({{office, {vpn}, true}}, {office}, vpn));

        QVERIFY(!pnvNeedsLogin({{QStringLiteral("password-flags"), QStringLiteral("0")}, {QStringLiteral("server"), QStringLiteral("1")}}));
        QVERIFY(pnvNeedsLogin({{QStringLiteral("password-flags"), QStringLiteral("1")}}));
        QVERIFY(pnvNeedsLogin({{QStringLiteral("obfs-password-flags"), QStringLiteral("2")}}));
        QVERIFY(!pnvNeedsLogin({{QStringLiteral("obfs-password-flags"), QStringLiteral("4")}}));
    }

    // ImportLink (0.6.2): the editors' import with the installed package's lists, the defaults, the name, the refusals.
    void importLink()
    {
        const QString share = QStringLiteral(PNV_SOURCE_DIR "/tests/unit/data/share");
        const auto fixture = [](const char *name) {
            QFile f(QStringLiteral(PNV_SOURCE_DIR "/tests/unit/data/import/") + QLatin1String(name));
            return f.open(QIODevice::ReadOnly) ? QString::fromUtf8(f.readAll()) : QString();
        };
        const PnvImportedLink hy2 = pnvImportLink(fixture("bench-hysteria2.txt"), {}, {}, share);
        QVERIFY2(hy2.error.isEmpty(), qPrintable(hy2.detail));
        QCOMPARE(hy2.service, QStringLiteral(PNV_SERVICE_HYSTERIA2));
        QCOMPARE(hy2.name, QStringLiteral("bench"));
        QCOMPARE(hy2.data.value(QStringLiteral("server")), QStringLiteral("srv.stand.test"));
        QCOMPARE(hy2.data.value(QStringLiteral("password-flags")), QStringLiteral("0"));
        QVERIFY(!hy2.secrets.value(QStringLiteral("password")).isEmpty());

        // A name given wins; the defaults of SetDefaults reach the keys, with the lists' schema.
        const PnvImportedLink vless = pnvImportLink(fixture("bench-vless.txt"), QStringLiteral("Офис"),
                                                    QStringLiteral(R"({"routing": "blocked", "kill-switch": true})"), share);
        QVERIFY2(vless.error.isEmpty(), qPrintable(vless.detail));
        QCOMPARE(vless.name, QStringLiteral("Офис"));
        QCOMPARE(vless.data.value(QStringLiteral("routing")), QStringLiteral("blocked"));
        QCOMPARE(vless.data.value(QStringLiteral("kill-switch")), QStringLiteral("yes"));
        QVERIFY(vless.data.value(QStringLiteral("schema")).toInt() >= 3);

        // A .conf has no name of its own; its DNS stays without defaults that name one.
        const PnvImportedLink awg = pnvImportLink(fixture("bench-amneziawg.conf"), {}, QStringLiteral(R"({"routing": "except-ru"})"), share);
        QVERIFY2(awg.error.isEmpty(), qPrintable(awg.detail));
        QCOMPARE(awg.service, QStringLiteral(PNV_SERVICE_AMNEZIAWG));
        QVERIFY(awg.name.startsWith(QLatin1String("AmneziaWG ")));
        QCOMPARE(awg.data.value(QStringLiteral("dns")), QStringLiteral("203.0.113.1"));
        QCOMPARE(awg.data.value(QStringLiteral("routing")), QStringLiteral("except-ru"));

        // vpn:// and client JSON name their service once parsed.
        const PnvImportedLink amnezia = pnvImportLink(fixture("amnezia/awg-3.1.txt"), {}, {}, share);
        QVERIFY2(amnezia.error.isEmpty(), qPrintable(amnezia.detail));
        QCOMPARE(amnezia.service, QStringLiteral(PNV_SERVICE_AMNEZIAWG));
        const PnvImportedLink json = pnvImportLink(fixture("client/sb-vless-tls.json"), {}, {}, share);
        QVERIFY2(json.error.isEmpty(), qPrintable(json.detail));
        QCOMPARE(json.service, QStringLiteral(PNV_SERVICE_VLESS));

        // Refused: not a link, a broken one, bad defaults, a service whose package is not installed.
        QCOMPARE(pnvImportLink(QStringLiteral("hello"), {}, {}, share).error, QStringLiteral("import-format"));
        const PnvImportedLink broken = pnvImportLink(QStringLiteral("vless://@:"), {}, {}, share);
        QVERIFY(!broken.error.isEmpty() && !broken.detail.isEmpty());
        QCOMPARE(pnvImportLink(fixture("bench-vless.txt"), {}, QStringLiteral("[]"), share).error, QStringLiteral("bad-defaults"));
        QTemporaryDir onlySb;
        QVERIFY(QFile::link(QDir(share).absoluteFilePath(QStringLiteral("sb")), onlySb.filePath(QStringLiteral("sb"))));
        const PnvImportedLink missing = pnvImportLink(fixture("bench-vless.txt"), {}, {}, onlySb.path());
        QCOMPARE(missing.error, QStringLiteral("not-installed"));
        QVERIFY(missing.detail.contains(QLatin1String("plasma-nm-vpn")));
        QVERIFY(pnvImportLink(fixture("bench-hysteria2.txt"), {}, {}, onlySb.path()).error.isEmpty());
    }

    void sameServer()
    {
        const auto data = [](const char *server, const char *portKey, const char *port) {
            return NMStringMap{{QStringLiteral("server"), QLatin1String(server)}, {QLatin1String(portKey), QLatin1String(port)}};
        };
        const QString hy2 = QStringLiteral(PNV_SERVICE_HYSTERIA2), vless = QStringLiteral(PNV_SERVICE_VLESS);
        QVERIFY(pnvSameServer(hy2, data("srv.example", "ports", "443"), hy2, data("SRV.example", "ports", "443")));
        QVERIFY(!pnvSameServer(hy2, data("srv.example", "ports", "443"), hy2, data("srv.example", "ports", "8443")));
        QVERIFY(!pnvSameServer(hy2, data("srv.example", "ports", "443"), vless, data("srv.example", "port", "443")));
        QVERIFY(pnvSameServer(vless, data("198.51.100.1", "port", "443"), vless, data("198.51.100.1", "port", "443")));
    }
};

QTEST_GUILESS_MAIN(TestUpdater)
#include "test_updater.moc"
