// SPDX-License-Identifier: MIT
#include <QTest>

#include "trace.h"

class TestTrace : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void traces()
    {
        const auto [ip, country] = pnvTraceOf("fl=1\nh=1.1.1.1\nip=192.0.2.7\nts=1\nloc=NL\ntls=TLSv1.3\n");
        QCOMPARE(ip, QStringLiteral("192.0.2.7"));
        QCOMPARE(country, QStringLiteral("NL"));
        QCOMPARE(pnvTraceOf("<html>ip=no</html>\nip=<b>\nloc=long").first, QString());
        QCOMPARE(pnvTraceOf("loc=long\n").second, QString());
    }
};

QTEST_GUILESS_MAIN(TestTrace)
#include "test_trace.moc"
