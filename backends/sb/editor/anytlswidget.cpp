// SPDX-License-Identifier: MIT
#include "anytlswidget.h"

#include <KLocalizedString>
#include <QLineEdit>

#include "advancedblock.h"
#include "pnv-profile.h"
#include "serverblock.h"
#include "tlsblock.h"

static const QString Service = QStringLiteral(PNV_SERVICE_ANYTLS);
static const QString Password = QStringLiteral("password");

AnytlsWidget::AnytlsWidget(const NetworkManager::VpnSetting::Ptr &setting, QWidget *parent, const QString &dataDir)
    : PnvEditorWidget(Service, setting, parent)
{
    PasswordField *password = secretField(Password, false);
    auto *server = new PnvServerBlock(Service, PnvServerBlock::SinglePort);
    // The daemon takes 443 for an empty port (8.14).
    server->findChild<QLineEdit *>(QStringLiteral("port"))->setPlaceholderText(QStringLiteral("443"));
    addGroup(PnvPage::Server, {}, {server});
    addGroup(PnvPage::Server, {}, {authBlock(i18nc("@label:textbox", "Password:"), Password, password)});
    addGroup(PnvPage::Protocol, i18nc("@title:group", "TLS"),
             {new PnvTlsBlock(Service, dataDir + QStringLiteral("/tls-fingerprint.list"))});
    addUserSettings();
    addGroup(PnvPage::Advanced, {}, {new PnvAdvancedBlock(Service, dataDir + QStringLiteral("/anytls-extra.list"))});
    addImport({{"extra/", dataDir + QStringLiteral("/anytls-extra.list")},
               {"tls-fingerprint/", dataDir + QStringLiteral("/tls-fingerprint.list")}});
    finish(setting);
}

QList<PnvPromptSecret> anytlsPromptSecrets()
{
    return {{Password, i18nc("@label:textbox", "Password:"), {}}};
}
