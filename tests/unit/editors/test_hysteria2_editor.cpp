// SPDX-License-Identifier: MIT
// The Hysteria2 editor form (6.3): what setting() returns to plasma-nm for a loaded profile, the secrets, the
// flags, persistent and schema; the prompt widget.
#include <QCheckBox>
#include <QComboBox>
#include <QDialog>
#include <QLabel>
#include <QToolButton>
#include <QLineEdit>
#include <QListWidget>
#include <QFile>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSignalSpy>
#include <QScrollArea>
#include <QTabWidget>
#include <QTemporaryDir>
#include <QTest>

#include "hysteria2widget.h"
#include "managedbanner.h"
#include "routinglists.h"
#include "passwordfield.h"
#include "pnv-profile.h"
#include "tlsblock.h"

// Shown on its page of the form: the pages other than the current one are hidden (0.6.1).
static bool onPage(const QWidget *w)
{
    const QWidget *page = w;
    while (page && !qobject_cast<const QScrollArea *>(page))
        page = page->parentWidget();
    return page && w->isVisibleTo(page);
}

static NMStringMap map(std::initializer_list<std::pair<const char *, const char *>> items)
{
    NMStringMap data;
    for (const auto &[k, v] : items)
        data.insert(QString::fromUtf8(k), QString::fromUtf8(v));
    return data;
}

static NetworkManager::VpnSetting::Ptr profile(const NMStringMap &data, const NMStringMap &secrets = {})
{
    NetworkManager::VpnSetting::Ptr vpn(new NetworkManager::VpnSetting);
    vpn->setServiceType(QStringLiteral(PNV_SERVICE_HYSTERIA2));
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

class TestHysteria2Editor : public QObject
{
    Q_OBJECT

    const QString extraList = QStringLiteral(PNV_SOURCE_DIR "/backends/sb/data/hysteria2-extra.list");

    // The full data of a profile as the form writes it.
    const NMStringMap full = map({{"schema", "1"},
                                  {"server", "srv.stand.test"},
                                  {"ports", "443,20000-20100"},
                                  {"tls-sni", "srv.stand.test"},
                                  {"tls-alpn", "h3"},
                                  {"tls-insecure", "no"},
                                  {"obfs", "salamander"},
                                  {"hop-interval", "30"},
                                  {"up-mbps", "50"},
                                  {"down-mbps", "200"},
                                  {"kill-switch", "yes"},
                                  {"allow-lan", "yes"},
                                  {"dns", "203.0.113.1"},
                                  {"mtu", "1400"},
                                  {"extra", "{\"udp_fragment\": true}"},
                                  {"password-flags", "1"},
                                  {"obfs-password-flags", "0"}});

private Q_SLOTS:
    void roundTrip()
    {
        Hysteria2Widget widget(profile(full, map({{"password", "secret one"}, {"obfs-password", "secret two"}})), nullptr,
                               extraList);
        QVERIFY2(widget.isValid(), "the full profile is valid");
        const NetworkManager::VpnSetting vpn = saved(widget);
        QCOMPARE(vpn.serviceType(), QStringLiteral(PNV_SERVICE_HYSTERIA2));
        QCOMPARE(vpn.data(), full);
        QCOMPARE(vpn.secrets(), map({{"password", "secret one"}, {"obfs-password", "secret two"}}));
        QVERIFY(vpn.persistent());
        QVERIFY(!vpn.data().contains(QStringLiteral("port")) && !vpn.data().contains(QStringLiteral("password")));
    }

    // "(auto)"'s marker in user-name (12.14): the save keeps it, as it keeps any user-name.
    void keepsTheUserName()
    {
        auto setting = profile(full, map({{"password", "secret one"}, {"obfs-password", "secret two"}}));
        setting->setUsername(QStringLiteral("pnv-auto:0b7d6c2e-4a59-4f6e-9a0a-3c1f4f1d2b8e"));
        Hysteria2Widget widget(setting, nullptr, extraList);
        QCOMPARE(saved(widget).username(), QStringLiteral("pnv-auto:0b7d6c2e-4a59-4f6e-9a0a-3c1f4f1d2b8e"));
        Hysteria2Widget plain(profile(full), nullptr, extraList);
        QVERIFY(saved(plain).username().isEmpty());
    }

    void newProfileIsPersistentWithSchema()
    {
        Hysteria2Widget widget(profile({}), nullptr, extraList);
        const NetworkManager::VpnSetting vpn = saved(widget);
        QVERIFY(vpn.persistent());
        QCOMPARE(vpn.data().value(QStringLiteral("schema")), QStringLiteral("1"));
        QVERIFY(!widget.isValid()); // no server, no ports
    }

    void secretOptions()
    {
        NMStringMap data = full;
        data.insert(QStringLiteral("password-flags"), QStringLiteral("2")); // asked every time
        data.remove(QStringLiteral("obfs"));
        Hysteria2Widget widget(profile(data, map({{"password", "stale"}, {"obfs-password", "unused"}})), nullptr, extraList);
        const NetworkManager::VpnSetting vpn = saved(widget);
        QCOMPARE(vpn.data().value(QStringLiteral("password-flags")), QStringLiteral("2"));
        // Without obfuscation its password is not required, whatever the field says.
        QCOMPARE(vpn.data().value(QStringLiteral("obfs-password-flags")), QStringLiteral("4"));
        QVERIFY(vpn.secrets().isEmpty());
        QCOMPARE(widget.findChild<PasswordField *>(QStringLiteral("password"))->passwordOption(), PasswordField::AlwaysAsk);
    }

    void secretsAreMasked()
    {
        Hysteria2Widget widget(profile(full, map({{"password", "x"}})), nullptr, extraList);
        for (const char *name : {"password", "obfs-password"}) {
            auto *field = widget.findChild<PasswordField *>(QLatin1String(name));
            QVERIFY(field);
            QCOMPARE(field->findChild<QLineEdit *>()->echoMode(), QLineEdit::Password);
        }
    }

    void invalidFieldsHaveReadableMessages()
    {
        Hysteria2Widget widget(profile(full, map({{"password", "x"}})), nullptr, extraList);
        auto *tls = widget.findChild<PnvTlsBlock *>();
        tls->findChild<QLineEdit *>(QStringLiteral("sni"))->setText(QStringLiteral("srv.stand.test\nx"));
        QVERIFY(!widget.isValid());
        QVERIFY(tls->findChild<QLabel *>(QStringLiteral("problems"))->text().startsWith(QLatin1String("Server name (SNI): ")));
        tls->findChild<QLineEdit *>(QStringLiteral("sni"))->setText(QStringLiteral("srv.stand.test"));
        QVERIFY(widget.isValid());
        auto *extra = widget.findChild<QPlainTextEdit *>(QStringLiteral("extra"));
        extra->setPlainText(QStringLiteral("{\"detour\": \"x\"}"));
        QVERIFY(!widget.isValid());
        extra->setPlainText(QStringLiteral("{\"no_such_key\": 1}"));
        QVERIFY(!widget.isValid());
    }

    void hintIsShown()
    {
        Hysteria2Widget widget(profile(full), nullptr, extraList);
        auto *hint = widget.findChild<QLabel *>(QStringLiteral("killSwitchHint"));
        QVERIFY(hint && onPage(hint));
        QCOMPARE(hint->text(),
                 QStringLiteral("The kill switch applies only when all traffic goes through the VPN. It blocks IPv4 and "
                                "IPv6 alike."));
    }

    // IPv6 opt-in (8.8): off leaves the key out (schema 1 for the 0.1.0 daemon), on writes ipv6=yes and schema 2,
    // with IPv6 DNS servers next to an IPv4 one; IPv6 servers alone are refused (the liveness check needs IPv4).
    void ipv6OptIn()
    {
        Hysteria2Widget widget(profile(full), nullptr, extraList);
        auto *box = widget.findChild<QCheckBox *>(QStringLiteral("ipv6"));
        auto *hint = widget.findChild<QToolButton *>(QStringLiteral("ipv6Hint"));
        auto *dns = widget.findChild<QLineEdit *>(QStringLiteral("dns"));
        QVERIFY(box && onPage(box) && !box->isChecked() && onPage(hint));
        QVERIFY(!saved(widget).data().contains(QStringLiteral("ipv6")));
        box->setChecked(true);
        dns->setText(QStringLiteral("203.0.113.1, 2001:db8:113::1"));
        QVERIFY(widget.isValid());
        NMStringMap data = saved(widget).data();
        QCOMPARE(data.value(QStringLiteral("ipv6")), QStringLiteral("yes"));
        QCOMPARE(data.value(QStringLiteral("schema")), QStringLiteral("2"));
        Hysteria2Widget reloaded(profile(data), nullptr, extraList);
        QVERIFY(reloaded.findChild<QCheckBox *>(QStringLiteral("ipv6"))->isChecked());
        dns->setText(QStringLiteral("2001:db8:113::1"));
        QVERIFY(!widget.isValid());
        box->setChecked(false);
        dns->setText(QStringLiteral("203.0.113.1"));
        data = saved(widget).data();
        QVERIFY(!data.contains(QStringLiteral("ipv6")));
        QCOMPARE(data.value(QStringLiteral("schema")), QStringLiteral("1"));
    }

    void importFillsTheForm()
    {
        Hysteria2Widget widget(profile({}), nullptr, extraList);
        QFile link(QStringLiteral(PNV_SOURCE_DIR "/tests/unit/data/import/bench-hysteria2.txt"));
        QVERIFY(link.open(QIODevice::ReadOnly));
        auto *paste = widget.findChild<QPlainTextEdit *>(QStringLiteral("importText"));
        paste->setPlainText(QString::fromUtf8(link.readAll()));
        QSignalSpy valid(&widget, &SettingWidget::validChanged);
        widget.findChild<QPushButton *>(QStringLiteral("importButton"))->click();
        QVERIFY(paste->toPlainText().isEmpty());
        QVERIFY(widget.isValid());
        QVERIFY(!valid.isEmpty() && valid.last().at(0).toBool());
        const NetworkManager::VpnSetting vpn = saved(widget);
        QCOMPARE(vpn.data().value(QStringLiteral("server")), QStringLiteral("srv.stand.test"));
        QCOMPARE(vpn.data().value(QStringLiteral("obfs")), QStringLiteral("salamander"));
        QCOMPARE(vpn.secrets().value(QStringLiteral("obfs-password")), QStringLiteral("79b63d51a9800c5338f711cff5890afa"));
    }

    void importAsksBeforeReplacing()
    {
        Hysteria2Widget widget(profile(full, map({{"password", "mine"}})), nullptr, extraList);
        int asked = 0;
        widget.setImportConfirmation([&asked] {
            asked++;
            return false;
        });
        const NMStringMap before = saved(widget).data();
        QVERIFY(!widget.applyImport(map({{"server", "other.example"}, {"ports", "443"}}), {}));
        QCOMPARE(asked, 1);
        QCOMPARE(saved(widget).data(), before);
        widget.setImportConfirmation([] {
            return true;
        });
        QVERIFY(widget.applyImport(map({{"server", "other.example"}, {"ports", "443"}}), {}));
        QCOMPARE(saved(widget).data().value(QStringLiteral("server")), QStringLiteral("other.example"));
        // The optional secret the import has none of is not required.
        QCOMPARE(saved(widget).data().value(QStringLiteral("obfs-password-flags")), QStringLiteral("4"));
    }

    // The pages (0.6.1): a page with a rejected field is marked; "(auto)" shows its server-bound pages read-only.
    void pages()
    {
        Hysteria2Widget widget(profile(full), nullptr, extraList);
        auto *pages = widget.findChild<QTabWidget *>(QStringLiteral("pages"));
        QStringList titles;
        for (int i = 0; i < pages->count(); i++)
            titles << pages->tabText(i).remove(QLatin1Char('&'));
        QCOMPARE(titles, (QStringList{QStringLiteral("Server"), QStringLiteral("Protocol"), QStringLiteral("Routing"),
                                      QStringLiteral("Protection"), QStringLiteral("Advanced")}));
        auto *mtu = widget.findChild<QLineEdit *>(QStringLiteral("mtu"));
        QVERIFY(pages->tabIcon(4).isNull());
        mtu->setText(QStringLiteral("10"));
        QVERIFY(!pages->tabIcon(4).isNull() && pages->tabIcon(0).isNull());
        mtu->clear();
        QVERIFY(pages->tabIcon(4).isNull());

        Q_EMIT widget.findChild<PnvManagedBanner *>()->automatic();
        QCOMPARE(widget.findChildren<QLabel *>(QStringLiteral("readOnlyNote")).size(), 3);
        auto *server = widget.findChild<QLineEdit *>(QStringLiteral("server"));
        auto *password = widget.findChild<PasswordField *>(QStringLiteral("password"));
        QVERIFY(server->isReadOnly() && password->findChild<QLineEdit *>()->isReadOnly() && mtu->isReadOnly());
        QVERIFY(password->findChild<QComboBox *>()->isEnabled());
        QVERIFY(!widget.findChild<QCheckBox *>(QStringLiteral("insecure"))->isEnabled());
        QVERIFY(!widget.findChild<QComboBox *>(QStringLiteral("obfs"))->isEnabled());
        QVERIFY(!widget.findChild<QPushButton *>(QStringLiteral("importDialogButton"))->isEnabled());
        QVERIFY(widget.findChild<QComboBox *>(QStringLiteral("routing"))->isEnabled());
        QVERIFY(!widget.findChild<QLineEdit *>(QStringLiteral("dns"))->isReadOnly());
        QVERIFY(widget.findChild<QCheckBox *>(QStringLiteral("killSwitch"))->isEnabled());
    }

    // A new form (0.6.1): its pages are marked from the start, its messages shown once a field is typed in.
    void newFormIsQuiet()
    {
        Hysteria2Widget widget(profile({}), nullptr, extraList);
        auto *server = widget.findChild<QLineEdit *>(QStringLiteral("server"));
        auto *problems = server->parentWidget()->findChild<QLabel *>(QStringLiteral("problems"));
        auto *pages = widget.findChild<QTabWidget *>(QStringLiteral("pages"));
        QVERIFY(!widget.isValid() && !pages->tabIcon(0).isNull());
        QVERIFY(!onPage(problems));
        server->setText(QStringLiteral("bad host"));
        QVERIFY(onPage(problems) && !problems->text().isEmpty());
        // An existing profile shows what is wrong at once.
        NMStringMap data = full;
        data.insert(QStringLiteral("server"), QStringLiteral("bad host"));
        Hysteria2Widget opened(profile(data), nullptr, extraList);
        auto *shown = opened.findChild<QLineEdit *>(QStringLiteral("server"))->parentWidget()->findChild<QLabel *>(QStringLiteral("problems"));
        QVERIFY(onPage(shown));
    }

    // plasma-nm watches its own kinds of fields only: a checked list of the user's is a change too (0.6.1); opening a
    // dialog is none.
    void listsAreAChange()
    {
        QTemporaryDir dir;
        qputenv("XDG_CONFIG_HOME", dir.path().toUtf8());
        QString error;
        QVERIFY2(PnvRoutingLists::save({{QStringLiteral("work"), true, {QStringLiteral("work.example")}, {}, {}}}, &error),
                 qPrintable(error));
        NMStringMap data = full;
        data.insert(QStringLiteral("routing"), QStringLiteral("blocked"));
        Hysteria2Widget widget(profile(data), nullptr, extraList);
        QSignalSpy changed(&widget, &SettingWidget::settingChanged);
        widget.findChild<QPushButton *>(QStringLiteral("importDialogButton"))->click();
        widget.findChild<QDialog *>()->reject();
        QCOMPARE(changed.count(), 0);
        auto *lists = widget.findChild<QListWidget *>(QStringLiteral("routing-lists"));
        lists->item(0)->setCheckState(Qt::Checked);
        QVERIFY(changed.count() > 0);
        qunsetenv("XDG_CONFIG_HOME");
    }

    void prompt()
    {
        NMStringMap data = full;
        data.insert(QStringLiteral("password-flags"), QStringLiteral("2"));
        data.insert(QStringLiteral("obfs-password-flags"), QStringLiteral("1"));
        PnvAuthWidget widget(profile(data, map({{"obfs-password", "stored"}})), {}, hysteria2PromptSecrets(), nullptr);
        const auto fields = widget.findChildren<PasswordField *>();
        QCOMPARE(fields.size(), 1);
        QCOMPARE(fields[0]->objectName(), QStringLiteral("password"));
        QVERIFY(!widget.isValid());
        fields[0]->setText(QStringLiteral("typed"));
        QVERIFY(widget.isValid());
        NetworkManager::VpnSetting vpn;
        vpn.fromMap(widget.setting());
        QCOMPARE(vpn.secrets(), map({{"password", "typed"}}));
        // NM's hints name the secret it wants, e.g. after a wrong one.
        PnvAuthWidget hinted(profile(data, map({{"obfs-password", "stored"}})), {QStringLiteral("obfs-password")}, hysteria2PromptSecrets(), nullptr);
        QCOMPARE(hinted.findChildren<PasswordField *>().size(), 2);
    }
};

QTEST_MAIN(TestHysteria2Editor)
#include "test_hysteria2_editor.moc"
