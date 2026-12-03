// SPDX-License-Identifier: MIT
// The routing group (9.15): the user's lists file, their expansion into a profile, the entries the lists do not
// explain kept, the list state shown, and the list dialog's checks.
#include <QComboBox>
#include <QFile>
#include <QLabel>
#include <QListWidget>
#include <QRegularExpression>
#include <QTemporaryDir>
#include <QTest>

#include "routingblock.h"
#include "pnv-profile.h"
#include "routinglistsdialog.h"

static const QString Hy2 = QStringLiteral(PNV_SERVICE_HYSTERIA2);
static const QString Awg = QStringLiteral(PNV_SERVICE_AMNEZIAWG);

static NMStringMap written(const PnvBlock &block)
{
    NMStringMap data;
    block.write(data);
    return data;
}

static void check(PnvBlock &block, const QStringList &names)
{
    auto *lists = block.findChild<QListWidget *>(QStringLiteral("routing-lists"));
    for (int i = 0; i < lists->count(); i++)
        if (lists->item(i)->flags() & Qt::ItemIsEnabled)
            lists->item(i)->setCheckState(names.contains(lists->item(i)->data(Qt::UserRole).toString()) ? Qt::Checked
                                                                                                         : Qt::Unchecked);
}

class TestRoutingBlock : public QObject
{
    Q_OBJECT

    QTemporaryDir dir;
    QList<PnvRoutingList> lists{
        {QStringLiteral("Банки"), true, {QStringLiteral("bank.example")}, {QStringLiteral("192.0.2.0/24")}},
        {QStringLiteral("work"), false, {QStringLiteral("work.example")}, {QStringLiteral("198.51.100.0/24")}},
    };

private Q_SLOTS:
    void initTestCase()
    {
        QVERIFY(dir.isValid());
        qputenv("XDG_CONFIG_HOME", dir.path().toUtf8());
        QString error;
        QVERIFY2(PnvRoutingLists::save(lists, &error), qPrintable(error));
    }

    void fileIsTheUsersOwn()
    {
        QFile file(PnvRoutingLists::path());
        QVERIFY(file.exists());
        QCOMPARE(file.permissions() & (QFileDevice::ReadGroup | QFileDevice::ReadOther), QFileDevice::Permissions());
        QCOMPARE(PnvRoutingLists::load(), lists);
    }

    void expandBySide()
    {
        const NMStringMap hy2 = PnvRoutingLists::expand(lists, {QStringLiteral("Банки"), QStringLiteral("work")}, true);
        QCOMPARE(hy2.value(QStringLiteral("direct-domains")), QStringLiteral("bank.example"));
        QCOMPARE(hy2.value(QStringLiteral("proxied-subnets")), QStringLiteral("198.51.100.0/24"));
        const NMStringMap awg = PnvRoutingLists::expand(lists, {QStringLiteral("Банки")}, false);
        QVERIFY(!awg.contains(QStringLiteral("direct-domains")));
        QCOMPARE(awg.value(QStringLiteral("direct-subnets")), QStringLiteral("192.0.2.0/24"));
    }

    void savesTheModeAndTheCheckedLists()
    {
        PnvRoutingBlock block(Hy2);
        block.findChild<QComboBox *>(QStringLiteral("routing"))->setCurrentIndex(1);
        check(block, {QStringLiteral("work")});
        const NMStringMap data = written(block);
        QCOMPARE(data.value(QStringLiteral("routing")), QStringLiteral("except-ru"));
        QCOMPARE(data.value(QStringLiteral("routing-lists")), QStringLiteral("work"));
        QCOMPARE(data.value(QStringLiteral("proxied-domains")), QStringLiteral("work.example"));
        QVERIFY(!data.contains(QStringLiteral("direct-subnets")));
        QVERIFY2(block.isValid(), qPrintable(block.problems().join(QLatin1Char('\n'))));
    }

    void knownListsAreWrittenAgainFromTheFile()
    {
        // An entry since removed from the list goes with the next save.
        PnvRoutingBlock block(Hy2);
        block.load({{QStringLiteral("routing"), QStringLiteral("blocked")},
                    {QStringLiteral("routing-lists"), QStringLiteral("Банки")},
                    {QStringLiteral("direct-domains"), QStringLiteral("bank.example, old.example")}});
        QCOMPARE(written(block).value(QStringLiteral("direct-domains")), QStringLiteral("bank.example"));
    }

    void ownEntriesStay()
    {
        PnvRoutingBlock block(Hy2);
        block.load({{QStringLiteral("routing"), QStringLiteral("except-ru")},
                    {QStringLiteral("direct-domains"), QStringLiteral("sub.example")}});
        check(block, {QStringLiteral("Банки")});
        const NMStringMap data = written(block);
        QCOMPARE(data.value(QStringLiteral("direct-domains")), QStringLiteral("bank.example, sub.example"));
        QVERIFY(block.findChild<QLabel *>(QStringLiteral("routingOwnEntries"))->isVisibleTo(&block));
    }

    void anotherUsersListStays()
    {
        PnvRoutingBlock block(Hy2);
        block.load({{QStringLiteral("routing"), QStringLiteral("except-ru")},
                    {QStringLiteral("routing-lists"), QStringLiteral("Банки, чужой")},
                    {QStringLiteral("direct-domains"), QStringLiteral("bank.example, their.example")}});
        const NMStringMap data = written(block);
        QCOMPARE(data.value(QStringLiteral("routing-lists")), QStringLiteral("Банки, чужой"));
        QCOMPARE(data.value(QStringLiteral("direct-domains")), QStringLiteral("bank.example, their.example"));
    }

    void amneziawgTakesSubnetsOnly()
    {
        PnvRoutingBlock block(Awg);
        block.findChild<QComboBox *>(QStringLiteral("routing"))->setCurrentIndex(2);
        check(block, {QStringLiteral("Банки")});
        const NMStringMap data = written(block);
        QCOMPARE(data.value(QStringLiteral("direct-subnets")), QStringLiteral("192.0.2.0/24"));
        QVERIFY(!data.contains(QStringLiteral("direct-domains")));
        QVERIFY(block.findChild<QLabel *>(QStringLiteral("routingAddressesOnly")));
    }

    void listState()
    {
        const QString conf = dir.filePath(QStringLiteral("lists.conf")), manifest = dir.filePath(QStringLiteral("m.json"));
        QFile c(conf), m(manifest);
        QVERIFY(c.open(QIODevice::WriteOnly) && m.open(QIODevice::WriteOnly));
        c.write("[blocked]\nsource=runetfreedom/russia-blocked-geosite\nlicense=GPL-3.0\nage-max-days=30\n");
        m.write(R"({"version":1,"lists":{"blocked":{"published":1000000000,"counts":[700001,88576,0],"files":{}}}})");
        c.close();
        m.close();
        const qint64 day = 86400;
        const QString fresh = PnvRoutingBlock::listState(QStringLiteral("blocked"), manifest, conf, 1000000000 + day);
        // The counts in the locale's format: compared by their digits.
        QVERIFY2(QString(fresh).remove(QRegularExpression(QStringLiteral("[^0-9A-Za-z]"))).contains(QLatin1String("700001domains")),
                 qPrintable(fresh));
        QVERIFY2(fresh.contains(QLatin1String("GPL-3.0")), qPrintable(fresh));
        const QString old = PnvRoutingBlock::listState(QStringLiteral("blocked"), manifest, conf, 1000000000 + 31 * day);
        QVERIFY2(old.contains(QLatin1String("30")), qPrintable(old));
        const QString missing = PnvRoutingBlock::listState(QStringLiteral("except-ru"), manifest, conf, 0);
        QVERIFY2(!missing.contains(QLatin1String("700001")), qPrintable(missing));
        QVERIFY(PnvRoutingBlock::listState(QString(), manifest, conf, 0) != missing);
    }

    void dialogChecks()
    {
        QVERIFY(PnvRoutingListsDialog::problems(lists[0], lists).isEmpty());
        PnvRoutingList bad{QStringLiteral("a,b"), true, {QStringLiteral("com"), QStringLiteral("pages.dev")},
                           {QStringLiteral("0.0.0.0/0")}};
        QCOMPARE(PnvRoutingListsDialog::problems(bad, {bad}).size(), 3);
        QCOMPARE(PnvRoutingListsDialog::problems(lists[0], {lists[0], lists[0]}).size(), 1);
    }
};

QTEST_MAIN(TestRoutingBlock)
#include "test_routing_block.moc"
