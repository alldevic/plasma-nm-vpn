// SPDX-License-Identifier: MIT
#include "shadowsockswidget.h"

#include <KLocalizedString>
#include <QCheckBox>
#include <QComboBox>
#include <QFormLayout>
#include <QLabel>

#include "advancedblock.h"
#include "messages.h"
#include "pnv-profile.h"
#include "protectionblock.h"
#include "routingblock.h"
#include "serverblock.h"

static const QString Service = QStringLiteral(PNV_SERVICE_SHADOWSOCKS);
static const QString Password = QStringLiteral("password");
static const QString Method = QStringLiteral("ss-method");
static const QString Uot = QStringLiteral("udp-over-tcp");

static QString fieldName(const QLabel *label)
{
    const QString text = label->text().remove(QLatin1Char('&'));
    return text.endsWith(QLatin1Char(':')) ? text.chopped(1) : text;
}

SsMethodBlock::SsMethodBlock(const QString &methodList, PasswordField *password, QWidget *parent)
    : PnvBlock(Service, parent)
    , m_method(new QComboBox(this))
    , m_password(password)
    , m_uot(new QCheckBox(i18nc("@option:check", "UDP over TCP"), this))
{
    m_method->setObjectName(QStringLiteral("ssMethod"));
    m_uot->setObjectName(QStringLiteral("udpOverTcp"));
    loadList(methodList, "ss-method/");
    PnvChoice::fill(m_method, listEntries("ss-method/"));
    auto *hint = new QLabel(i18nc("@info", "Only when the server asks for it: it carries UDP inside the TCP connection, "
                                           "which sing-box servers take."),
                            this);
    hint->setWordWrap(true);
    auto *form = new QFormLayout(this);
    form->addRow(m_methodLabel = pnvBuddyLabel(i18nc("@label:listbox", "Method:"), m_method), m_method);
    form->addRow(m_passwordLabel = pnvBuddyLabel(i18nc("@label:textbox", "Password:"), m_password), m_password);
    form->addRow(QString(), m_uot);
    form->addRow(QString(), hint);
    auto *problems = new QLabel(this);
    problems->setObjectName(QStringLiteral("problems"));
    form->addRow(problems);
    connect(m_method, &QComboBox::currentIndexChanged, this, &SsMethodBlock::fieldChanged);
    connect(m_password, &PasswordField::textChanged, this, &SsMethodBlock::fieldChanged);
    connect(m_uot, &QCheckBox::toggled, this, &SsMethodBlock::fieldChanged);
    setProblemLabel(problems);
}

void SsMethodBlock::load(const NMStringMap &data)
{
    PnvChoice::select(m_method, data.value(Method));
    m_uot->setChecked(data.value(Uot) == QLatin1String("yes"));
}

void SsMethodBlock::write(NMStringMap &data) const
{
    data.insert(Method, m_method->currentData().toString());
    if (m_uot->isChecked())
        data.insert(Uot, QStringLiteral("yes"));
    else
        data.remove(Uot);
}

QList<PnvBlock::Field> SsMethodBlock::fields() const
{
    return {{Method, fieldName(m_methodLabel)}, {Password, fieldName(m_passwordLabel)}, {Uot, m_uot->text().remove(QLatin1Char('&'))}};
}

// The password is a secret: checked here, never written into vpn.data.
void SsMethodBlock::checkedValues(NMStringMap &data) const
{
    write(data);
    if (!m_password->text().isEmpty())
        data.insert(Password, m_password->text());
}

// A 2022 method takes a base64 key of the length its list entry gives, as the daemon checks it.
QStringList SsMethodBlock::extraProblems() const
{
    const QByteArray entry = QByteArrayLiteral("ss-method/") + m_method->currentData().toString().toUtf8();
    const char *const *fields = pnv_list_fields(list(), entry.constData());
    const QByteArray key = m_password->text().toUtf8();
    g_auto(PnvProblem) problem = {};
    guint length;

    if (key.isEmpty() || !fields || !fields[0] || !pnv_parse_uint("password", fields[0], 1, 64, &length, nullptr))
        return {};
    if (pnv_parse_base64("password", key.constData(), length, nullptr, &problem))
        return {};
    return {pnvProblemMessage(problem, fieldName(m_passwordLabel))};
}

ShadowsocksWidget::ShadowsocksWidget(const NetworkManager::VpnSetting::Ptr &setting, QWidget *parent, const QString &dataDir)
    : PnvEditorWidget(Service, setting, parent)
{
    PasswordField *password = secretField(Password, false);
    addGroup(i18nc("@title:group", "Server"), {new PnvServerBlock(Service, PnvServerBlock::SinglePort)});
    addGroup(QStringLiteral("Shadowsocks"), {new SsMethodBlock(dataDir + QStringLiteral("/shadowtls-ss-method.list"), password)});
    addGroup(i18nc("@title:group", "Protection"), {new PnvProtectionBlock(Service)});
    addGroup(i18nc("@title:group", "Routing"), {new PnvRoutingBlock(Service)});
    addGroup(i18nc("@title:group", "Advanced"), {new PnvAdvancedBlock(Service, dataDir + QStringLiteral("/shadowsocks-extra.list"))});
    addImport({{"extra/", dataDir + QStringLiteral("/shadowsocks-extra.list")},
               {"ss-method/", dataDir + QStringLiteral("/shadowtls-ss-method.list")}});
    finish(setting);
}

QList<PnvPromptSecret> shadowsocksPromptSecrets()
{
    return {{Password, i18nc("@label:textbox", "Password:"), {}}};
}
