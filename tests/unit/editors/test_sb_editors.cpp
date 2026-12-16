// SPDX-License-Identifier: MIT
// The TUIC, AnyTLS, ShadowTLS (8.16) and VMess (10.11) editor forms: setting() for a loaded profile, the defaults and choices from
// the value lists of plasma-nm-vpn-sb, each form's own rules, the secrets and the prompts.
#include <QCheckBox>
#include <QComboBox>
#include <QFile>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QScrollArea>
#include <QTest>

#include "anytlswidget.h"
#include "passwordfield.h"
#include "pnv-profile.h"
#include "shadowtlswidget.h"
#include "trojanwidget.h"
#include "tuicwidget.h"
#include "vmesswidget.h"

// Shown on its page of the form: the pages other than the current one are hidden (0.6.1).
static bool onPage(const QWidget *w)
{
    const QWidget *page = w;
    while (page && !qobject_cast<const QScrollArea *>(page))
        page = page->parentWidget();
    return page && w->isVisibleTo(page);
}

static const QString DataDir = QStringLiteral(PNV_SOURCE_DIR "/backends/sb/data");

static NMStringMap map(std::initializer_list<std::pair<const char *, const char *>> items)
{
    NMStringMap data;
    for (const auto &[k, v] : items)
        data.insert(QString::fromUtf8(k), QString::fromUtf8(v));
    return data;
}

static NetworkManager::VpnSetting::Ptr profile(const char *service, const NMStringMap &data,
                                               const NMStringMap &secrets = {})
{
    NetworkManager::VpnSetting::Ptr vpn(new NetworkManager::VpnSetting);
    vpn->setServiceType(QString::fromLatin1(service));
    vpn->setData(data);
    vpn->setSecrets(secrets);
    return vpn;
}

static NetworkManager::VpnSetting saved(const SettingWidget &widget)
{
    NetworkManager::VpnSetting vpn;
    vpn.fromMap(widget.setting());
    return vpn;
}

static QStringList listFile(const QString &name)
{
    QFile f(DataDir + QLatin1Char('/') + name);
    if (!f.open(QIODevice::ReadOnly))
        return {};
    QStringList entries;
    for (const QByteArray &line : f.readAll().split('\n'))
        if (!line.trimmed().isEmpty() && !line.startsWith('#'))
            entries << QString::fromUtf8(line.trimmed().split(' ').first());
    return entries;
}

static QStringList choices(const QComboBox *box)
{
    QStringList items;
    for (int i = 0; i < box->count(); i++)
        items << box->itemData(i).toString();
    return items;
}

static QString problems(const QWidget &widget)
{
    QStringList texts;
    for (const QLabel *l : widget.findChildren<QLabel *>(QStringLiteral("problems")))
        if (!l->text().isEmpty())
            texts << l->text();
    return texts.join(QLatin1Char('\n'));
}

class TestSbEditors : public QObject
{
    Q_OBJECT

    const NMStringMap tuicFull = map({{"schema", "2"},
                                      {"server", "198.51.100.1"},
                                      {"port", "8443"},
                                      {"tls-sni", "srv.stand.test"},
                                      {"tls-alpn", "h3"},
                                      {"tls-insecure", "yes"},
                                      {"congestion-control", "bbr"},
                                      {"udp-relay-mode", "stream"},
                                      {"zero-rtt", "yes"},
                                      {"heartbeat", "10"},
                                      {"kill-switch", "no"},
                                      {"allow-lan", "yes"},
                                      {"dns", "203.0.113.1"},
                                      {"ipv6", "yes"},
                                      {"extra", "{\"max_concurrent_streams\": 64}"},
                                      {"uuid-flags", "0"},
                                      {"password-flags", "0"}});
    const NMStringMap anytlsFull = map({{"schema", "2"},
                                        {"server", "198.51.100.1"},
                                        {"port", "8444"},
                                        {"tls-sni", "srv.stand.test"},
                                        {"tls-alpn", "h2"},
                                        {"tls-insecure", "no"},
                                        {"tls-fingerprint", "firefox"},
                                        {"kill-switch", "yes"},
                                        {"allow-lan", "yes"},
                                        {"dns", "203.0.113.1"},
                                        {"extra", "{\"min_idle_session\": 2}"},
                                        {"password-flags", "0"}});
    const NMStringMap shadowtlsFull = map({{"schema", "2"},
                                           {"server", "198.51.100.1"},
                                           {"port", "8445"},
                                           {"shadowtls-version", "3"},
                                           {"tls-sni", "www.stand.test"},
                                           {"tls-insecure", "yes"},
                                           {"tls-fingerprint", "chrome"},
                                           {"ss-method", "2022-blake3-aes-128-gcm"},
                                           {"kill-switch", "no"},
                                           {"allow-lan", "yes"},
                                           {"dns", "203.0.113.1"},
                                           {"password-flags", "0"},
                                           {"ss-password-flags", "0"}});
    const NMStringMap stlsSecrets = map({{"password", "p"}, {"ss-password", "MDEyMzQ1Njc4OWFiY2RlZg=="}});

private Q_SLOTS:
    void roundTrip()
    {
        TuicWidget tuic(profile(PNV_SERVICE_TUIC, tuicFull, map({{"uuid", "2dd61d93-75d8-4da4-ac0e-6aece7eac365"},
                                                                  {"password", "p"}})),
                        nullptr, DataDir);
        QVERIFY2(tuic.isValid(), qPrintable(problems(tuic)));
        QCOMPARE(saved(tuic).data(), tuicFull);
        AnytlsWidget anytls(profile(PNV_SERVICE_ANYTLS, anytlsFull, map({{"password", "p"}})), nullptr, DataDir);
        QVERIFY2(anytls.isValid(), qPrintable(problems(anytls)));
        QCOMPARE(saved(anytls).data(), anytlsFull);
        ShadowtlsWidget shadowtls(profile(PNV_SERVICE_SHADOWTLS, shadowtlsFull, stlsSecrets), nullptr, DataDir);
        QVERIFY2(shadowtls.isValid(), qPrintable(problems(shadowtls)));
        QCOMPARE(saved(shadowtls).data(), shadowtlsFull);
        QCOMPARE(saved(shadowtls).secrets(), stlsSecrets);
    }

    // New profiles are schema 2 (protocols of schema 2) with the lists' first entries, the cores' defaults.
    void newProfiles()
    {
        TuicWidget tuic(profile(PNV_SERVICE_TUIC, {}), nullptr, DataDir);
        NMStringMap data = saved(tuic).data();
        QCOMPARE(data.value(QStringLiteral("schema")), QStringLiteral("2"));
        QCOMPARE(data.value(QStringLiteral("congestion-control")), listFile(QStringLiteral("tuic-congestion-control.list")).first());
        QCOMPARE(data.value(QStringLiteral("udp-relay-mode")), listFile(QStringLiteral("tuic-udp-relay-mode.list")).first());
        QCOMPARE(data.value(QStringLiteral("zero-rtt")), QStringLiteral("no"));
        QCOMPARE(tuic.findChild<QLineEdit *>(QStringLiteral("alpn"))->placeholderText(), QStringLiteral("h3"));
        AnytlsWidget anytls(profile(PNV_SERVICE_ANYTLS, {}), nullptr, DataDir);
        data = saved(anytls).data();
        QCOMPARE(data.value(QStringLiteral("schema")), QStringLiteral("2"));
        QVERIFY(!data.contains(QStringLiteral("tls-fingerprint"))); // the daemon's default, chrome
        QCOMPARE(anytls.findChild<QLineEdit *>(QStringLiteral("port"))->placeholderText(), QStringLiteral("443"));
        ShadowtlsWidget shadowtls(profile(PNV_SERVICE_SHADOWTLS, {}), nullptr, DataDir);
        data = saved(shadowtls).data();
        QCOMPARE(data.value(QStringLiteral("shadowtls-version")), QStringLiteral("3"));
        QCOMPARE(data.value(QStringLiteral("ss-method")), listFile(QStringLiteral("shadowtls-ss-method.list")).first());
        QVERIFY(!shadowtls.isValid()); // no server, port, cover domain or passwords
    }

    void choicesAreTheListFiles()
    {
        TuicWidget tuic(profile(PNV_SERVICE_TUIC, tuicFull), nullptr, DataDir);
        QCOMPARE(choices(tuic.findChild<QComboBox *>(QStringLiteral("congestionControl"))),
                 listFile(QStringLiteral("tuic-congestion-control.list")));
        QCOMPARE(choices(tuic.findChild<QComboBox *>(QStringLiteral("udpRelayMode"))),
                 listFile(QStringLiteral("tuic-udp-relay-mode.list")));
        AnytlsWidget anytls(profile(PNV_SERVICE_ANYTLS, anytlsFull), nullptr, DataDir);
        QCOMPARE(choices(anytls.findChild<QComboBox *>(QStringLiteral("fingerprint"))).mid(1),
                 listFile(QStringLiteral("tls-fingerprint.list")));
        ShadowtlsWidget shadowtls(profile(PNV_SERVICE_SHADOWTLS, shadowtlsFull), nullptr, DataDir);
        QCOMPARE(choices(shadowtls.findChild<QComboBox *>(QStringLiteral("ssMethod"))),
                 listFile(QStringLiteral("shadowtls-ss-method.list")));
    }

    void zeroRttWarning()
    {
        TuicWidget tuic(profile(PNV_SERVICE_TUIC, {}), nullptr, DataDir);
        auto *box = tuic.findChild<QCheckBox *>(QStringLiteral("zeroRtt"));
        auto *warning = tuic.findChild<QLabel *>(QStringLiteral("zeroRttWarning"));
        QVERIFY(!onPage(warning));
        box->setChecked(true);
        QVERIFY(onPage(warning) && !warning->text().isEmpty());
        QCOMPARE(saved(tuic).data().value(QStringLiteral("zero-rtt")), QStringLiteral("yes"));
    }

    // Only the chosen transport's fields are shown (0.6.1).
    void trojanTransportFields()
    {
        TrojanWidget trojan(profile(PNV_SERVICE_TROJAN, {}), nullptr, DataDir);
        auto *transport = trojan.findChild<QComboBox *>(QStringLiteral("transport"));
        auto *path = trojan.findChild<QLineEdit *>(QStringLiteral("wsPath"));
        auto *service = trojan.findChild<QLineEdit *>(QStringLiteral("grpcService"));
        QVERIFY(!onPage(path) && !onPage(service));
        transport->setCurrentIndex(transport->findData(QStringLiteral("ws")));
        QVERIFY(onPage(path) && !onPage(service));
        transport->setCurrentIndex(transport->findData(QStringLiteral("grpc")));
        QVERIFY(!onPage(path) && onPage(service));
    }

    void tuicFields()
    {
        TuicWidget tuic(profile(PNV_SERVICE_TUIC, tuicFull, map({{"uuid", "not-a-uuid"}})), nullptr, DataDir);
        QVERIFY(!tuic.isValid());
        tuic.findChild<PasswordField *>(QStringLiteral("uuid"))->setText(QStringLiteral("2dd61d93-75d8-4da4-ac0e-6aece7eac365"));
        QVERIFY(tuic.isValid());
        tuic.findChild<QLineEdit *>(QStringLiteral("heartbeat"))->setText(QStringLiteral("0"));
        QVERIFY(!tuic.isValid());
        QVERIFY(problems(tuic).startsWith(QStringLiteral("Heartbeat: ")));
    }

    // A 2022 method takes a base64 key of its length; an AEAD method any password; the cover domain is required.
    void shadowtlsRules()
    {
        ShadowtlsWidget shadowtls(profile(PNV_SERVICE_SHADOWTLS, shadowtlsFull, stlsSecrets), nullptr, DataDir);
        auto *key = shadowtls.findChild<PasswordField *>(QStringLiteral("ss-password"));
        auto *method = shadowtls.findChild<QComboBox *>(QStringLiteral("ssMethod"));
        key->setText(QStringLiteral("MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="));
        QVERIFY(!shadowtls.isValid());
        QVERIFY2(problems(shadowtls).contains(QStringLiteral("Password")), qPrintable(problems(shadowtls)));
        method->setCurrentIndex(method->findData(QStringLiteral("2022-blake3-aes-256-gcm")));
        QVERIFY2(shadowtls.isValid(), qPrintable(problems(shadowtls)));
        method->setCurrentIndex(method->findData(QStringLiteral("aes-128-gcm")));
        key->setText(QStringLiteral("any password"));
        QVERIFY(shadowtls.isValid());
        shadowtls.findChild<QLineEdit *>(QStringLiteral("sni"))->clear();
        QVERIFY(!shadowtls.isValid());
        QVERIFY(!shadowtls.findChild<QLabel *>(QStringLiteral("ssNote"))->text().isEmpty());
    }

    // TUIC and AnyTLS import and export their links (8.17); ShadowTLS has no link format, so no export.
    void importAndExport()
    {
        TuicWidget tuic(profile(PNV_SERVICE_TUIC, {}), nullptr, DataDir);
        AnytlsWidget anytls(profile(PNV_SERVICE_ANYTLS, {}), nullptr, DataDir);
        ShadowtlsWidget shadowtls(profile(PNV_SERVICE_SHADOWTLS, {}), nullptr, DataDir);
        QVERIFY(tuic.findChild<QPushButton *>(QStringLiteral("exportButton")));
        QVERIFY(anytls.findChild<QPushButton *>(QStringLiteral("exportButton")));
        QVERIFY(!shadowtls.findChild<QPushButton *>(QStringLiteral("exportButton")));
        QVERIFY(shadowtls.findChild<QPushButton *>(QStringLiteral("importButton")));
    }

    // ShadowTLS's only import: a sing-box client config (8.20), the pair of outbounds as one profile.
    void shadowtlsFromJson()
    {
        QFile config(QStringLiteral(PNV_SOURCE_DIR "/tests/unit/data/import/client/sb-shadowtls.json"));
        QVERIFY(config.open(QIODevice::ReadOnly));
        ShadowtlsWidget shadowtls(profile(PNV_SERVICE_SHADOWTLS, {}), nullptr, DataDir);
        shadowtls.findChild<QPlainTextEdit *>(QStringLiteral("importText"))->setPlainText(QString::fromUtf8(config.readAll()));
        shadowtls.findChild<QPushButton *>(QStringLiteral("importButton"))->click();
        QVERIFY2(shadowtls.isValid(), qPrintable(problems(shadowtls)));
        QCOMPARE(shadowtls.findChild<QLineEdit *>(QStringLiteral("server"))->text(), QStringLiteral("203.0.113.10"));
    }

    // A link imported into the form fills it, and the form exports it back.
    void tuicLinkRoundTrip()
    {
        TuicWidget tuic(profile(PNV_SERVICE_TUIC, {}), nullptr, DataDir);
        const QString link = QStringLiteral("tuic://2dd61d93-75d8-4da4-ac0e-6aece7eac365:p@198.51.100.1:8443?"
                                            "sni=srv.stand.test&congestion_control=bbr&udp_relay_mode=quic&allow_insecure=1");
        tuic.findChild<QPlainTextEdit *>(QStringLiteral("importText"))->setPlainText(link);
        tuic.findChild<QPushButton *>(QStringLiteral("importButton"))->click();
        QVERIFY2(tuic.isValid(), qPrintable(problems(tuic)));
        QCOMPARE(tuic.findChild<QComboBox *>(QStringLiteral("congestionControl"))->currentData().toString(), QStringLiteral("bbr"));
        QCOMPARE(tuic.exportText(true), link);
    }

    // VMess (10.11): TLS or none, each transport's keys; without TLS no TLS key is written.
    void vmess()
    {
        const NMStringMap tls = map({{"schema", "4"}, {"server", "vm.example.com"}, {"port", "443"},
                                     {"cipher", "chacha20-poly1305"}, {"security", "tls"}, {"tls-sni", "vm.example.com"},
                                     {"tls-fingerprint", "firefox"}, {"tls-insecure", "no"}, {"transport", "ws"}, {"ws-path", "/vm"},
                                     {"ws-host", "cdn.example.com"}, {"kill-switch", "no"}, {"allow-lan", "yes"},
                                     {"uuid-flags", "0"}});
        const NMStringMap plain = map({{"schema", "4"}, {"server", "198.51.100.1"}, {"port", "8470"},
                                       {"transport", "httpupgrade"}, {"httpupgrade-path", "/hu"},
                                       {"kill-switch", "no"}, {"allow-lan", "yes"}, {"uuid-flags", "0"}});
        const NMStringMap secrets = map({{"uuid", "2dd61d93-75d8-4da4-ac0e-6aece7eac365"}});
        for (const NMStringMap &data : {tls, plain}) {
            VmessWidget widget(profile(PNV_SERVICE_VMESS, data, secrets), nullptr, DataDir);
            QVERIFY(widget.isValid());
            QCOMPARE(saved(widget).data(), data);
        }
        VmessWidget widget(profile(PNV_SERVICE_VMESS, tls, secrets), nullptr, DataDir);
        auto *security = widget.findChild<QComboBox *>(QStringLiteral("security"));
        security->setCurrentIndex(security->findData(QString()));
        const NMStringMap data = saved(widget).data();
        QVERIFY(!data.contains(QStringLiteral("security")) && !data.contains(QStringLiteral("tls-sni")));
        QVERIFY(!data.contains(QStringLiteral("tls-fingerprint")));
        QVERIFY(widget.isValid());
        auto *cipher = widget.findChild<QComboBox *>(QStringLiteral("cipher"));
        QCOMPARE(cipher->currentData().toString(), QStringLiteral("chacha20-poly1305"));
    }

    void prompts()
    {
        NMStringMap data = tuicFull;
        data.insert(QStringLiteral("uuid-flags"), QStringLiteral("2"));
        data.insert(QStringLiteral("password-flags"), QStringLiteral("2"));
        PnvAuthWidget tuic(profile(PNV_SERVICE_TUIC, data), {}, tuicPromptSecrets(), nullptr);
        QCOMPARE(tuic.findChildren<PasswordField *>().size(), 2);
        data = shadowtlsFull;
        data.insert(QStringLiteral("password-flags"), QStringLiteral("2"));
        data.insert(QStringLiteral("ss-password-flags"), QStringLiteral("2"));
        PnvAuthWidget shadowtls(profile(PNV_SERVICE_SHADOWTLS, data), {}, shadowtlsPromptSecrets(), nullptr);
        QCOMPARE(shadowtls.findChildren<PasswordField *>().size(), 2);
        data = anytlsFull;
        data.insert(QStringLiteral("password-flags"), QStringLiteral("2"));
        PnvAuthWidget anytls(profile(PNV_SERVICE_ANYTLS, data), {}, anytlsPromptSecrets(), nullptr);
        QCOMPARE(anytls.findChildren<PasswordField *>().size(), 1);
    }
};

QTEST_MAIN(TestSbEditors)
#include "test_sb_editors.moc"
