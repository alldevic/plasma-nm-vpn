// SPDX-License-Identifier: MIT
// Which way an address goes (common/kcm/way.cpp): each rule and the order between them.
#include <QTest>

#include "way.h"

class TestWay : public QObject
{
    Q_OBJECT

    static NMStringMap mode(const char *routing, const NMStringMap &more = {})
    {
        NMStringMap data = more;
        data.insert(QStringLiteral("routing"), QLatin1String(routing));
        return data;
    }

private Q_SLOTS:
    void hosts()
    {
        QCOMPARE(pnvHostOf(QStringLiteral(" https://Sub.Example.COM:8443/a?b#c ")), QStringLiteral("sub.example.com"));
        QCOMPARE(pnvHostOf(QStringLiteral("example.com.")), QStringLiteral("example.com"));
        QCOMPARE(pnvHostOf(QStringLiteral("example.com/path")), QStringLiteral("example.com"));
        QCOMPARE(pnvHostOf(QStringLiteral("пример.рф")), QStringLiteral("xn--e1afmkfd.xn--p1ai"));
        QCOMPARE(pnvHostOf(QStringLiteral("192.0.2.7")), QStringLiteral("192.0.2.7"));
        QCOMPARE(pnvHostOf(QStringLiteral("2001:DB8::1")), QStringLiteral("2001:db8::1"));
        QCOMPARE(pnvHostOf(QStringLiteral("https://[2001:db8::1]/")), QStringLiteral("2001:db8::1"));
        QCOMPARE(pnvHostOf(QStringLiteral("")), QString());
        QCOMPARE(pnvHostOf(QStringLiteral("two words")), QString());
    }

    void traces()
    {
        const auto [ip, country] = pnvTraceOf("fl=1\nh=1.1.1.1\nip=192.0.2.7\nts=1\nloc=NL\ntls=TLSv1.3\n");
        QCOMPARE(ip, QStringLiteral("192.0.2.7"));
        QCOMPARE(country, QStringLiteral("NL"));
        QCOMPARE(pnvTraceOf("<html>ip=no</html>\nip=<b>\nloc=long").first, QString());
        QCOMPARE(pnvTraceOf("loc=long\n").second, QString());
    }

    void ways_data()
    {
        QTest::addColumn<NMStringMap>("data");
        QTest::addColumn<QString>("name");
        QTest::addColumn<QString>("address");
        QTest::addColumn<int>("listed"); // 1 the name, 2 the address, 4 the name among the blocked
        QTest::addColumn<int>("proxies"); // direction * 100 + rule
        QTest::addColumn<int>("amneziaWg");
        const auto row = [](const char *title, const NMStringMap &data, const char *name, const char *address, int listed, PnvWay::Direction d,
                            PnvWay::Rule r, PnvWay::Direction awgD, PnvWay::Rule awgR) {
            QTest::newRow(title) << data << QString::fromLatin1(name) << QString::fromLatin1(address) << listed << d * 100 + r << awgD * 100 + awgR;
        };
        const auto both = [&row](const char *title, const NMStringMap &data, const char *name, const char *address, int listed, PnvWay::Direction d,
                                 PnvWay::Rule r) {
            row(title, data, name, address, listed, d, r, d, r);
        };
        using W = PnvWay;
        const NMStringMap lists{{QStringLiteral("proxied-domains"), QStringLiteral("a.ru,b.com")},
                                {QStringLiteral("direct-domains"), QStringLiteral("b.com,c.com")},
                                {QStringLiteral("proxied-subnets"), QStringLiteral("198.51.100.0/24,2001:db8:1::/48")},
                                {QStringLiteral("direct-subnets"), QStringLiteral("203.0.113.0/24,198.51.100.7")}};
        const NMStringMap ru = mode("except-ru", lists), blocked = mode("blocked", lists);

        both("no mode", lists, "c.com", "203.0.113.1", 0, W::Through, W::All);
        both("no IPv6", ru, "c.com", "2001:db8:9::1", 0, W::Refused, W::NoIpv6);
        both("DoH by name", blocked, "dns.google", "192.0.2.1", 0, W::Through, W::PublicDns);
        both("DoH by address", blocked, "", "1.1.1.1", 0, W::Through, W::PublicDns);
        both("proxied name", ru, "x.a.ru", "192.0.2.1", 2, W::Through, W::Yours);
        both("proxied over direct", blocked, "b.com", "192.0.2.1", 0, W::Through, W::Yours);
        both("proxied subnet over direct", blocked, "", "198.51.100.7", 0, W::Through, W::Yours);
        both("proxied subnet over a direct name", blocked, "c.com", "198.51.100.1", 0, W::Through, W::Yours);
        both("direct name", ru, "c.com", "192.0.2.1", 0, W::Past, W::Yours);
        both("not a suffix of labels", ru, "abc.com", "192.0.2.1", 0, W::Through, W::NotRussian);
        both("direct subnet", ru, "", "203.0.113.9", 0, W::Past, W::Yours);
        row("a direct name at a blocked address", blocked, "c.com", "192.0.2.1", 2, W::Past, W::Yours, W::Through, W::Blocked);
        row("a Russian name elsewhere", ru, "site.ru", "192.0.2.1", 0, W::Past, W::RussianName, W::Through, W::NotRussian);
        both("a Russian address", ru, "site.net", "192.0.2.1", 2, W::Past, W::Russian);
        row("a blocked name at a Russian address", ru, "site.net", "192.0.2.1", 2 | 4, W::Past, W::Russian, W::Through, W::Blocked);
        both("abroad", ru, "site.net", "192.0.2.1", 0, W::Through, W::NotRussian);
        both("a blocked name", blocked, "site.net", "192.0.2.1", 1 | 4, W::Through, W::Blocked);
        both("a blocked address", blocked, "", "192.0.2.1", 2, W::Through, W::Blocked);
        both("not blocked", blocked, "site.net", "192.0.2.1", 0, W::Past, W::NotBlocked);
    }

    void ways()
    {
        QFETCH(NMStringMap, data);
        QFETCH(QString, name);
        QFETCH(QString, address);
        QFETCH(int, listed);
        QFETCH(int, proxies);
        QFETCH(int, amneziaWg);
        const PnvListed in{bool(listed & 1), bool(listed & 2), bool(listed & 4)};
        PnvWay way = pnvWay(data, false, name, QHostAddress(address), false, in);
        QCOMPARE(way.direction * 100 + way.rule, proxies);
        way = pnvWay(data, true, name, QHostAddress(address), false, in);
        QCOMPARE(way.direction * 100 + way.rule, amneziaWg);
    }

    void entries()
    {
        const NMStringMap data = mode("blocked", {{QStringLiteral("proxied-subnets"), QStringLiteral("2001:db8:1::/48")}});
        const PnvWay way = pnvWay(data, false, {}, QHostAddress(QStringLiteral("2001:db8:1::5")), true, {});
        QCOMPARE(int(way.direction), int(PnvWay::Through));
        QCOMPARE(way.entry, QStringLiteral("2001:db8:1::/48"));
    }
};

QTEST_GUILESS_MAIN(TestWay)
#include "test_way.moc"
