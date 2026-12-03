// SPDX-License-Identifier: MIT
#include "shadowtlswidget.h"

#include <KLocalizedString>
#include <QComboBox>
#include <QFormLayout>
#include <QLabel>
#include <QLineEdit>

#include "advancedblock.h"
#include "messages.h"
#include "pnv-profile.h"
#include "protectionblock.h"
#include "routingblock.h"
#include "serverblock.h"
#include "tlsblock.h"

static const QString Service = QStringLiteral(PNV_SERVICE_SHADOWTLS);
static const QString Password = QStringLiteral("password");
static const QString SsPassword = QStringLiteral("ss-password");
static const QString SsMethod = QStringLiteral("ss-method");
static const QString Version = QStringLiteral("shadowtls-version");

static QString fieldName(const QLabel *label)
{
    // KDE inserts accelerators into the labels at run time.
    const QString text = label->text().remove(QLatin1Char('&'));
    return text.endsWith(QLatin1Char(':')) ? text.chopped(1) : text;
}

static QLabel *problemLabel(QFormLayout *form, QWidget *parent)
{
    auto *problems = new QLabel(parent);
    problems->setObjectName(QStringLiteral("problems"));
    form->addRow(problems);
    return problems;
}

ShadowtlsVersionBlock::ShadowtlsVersionBlock(QWidget *parent)
    : PnvBlock(Service, parent)
    , m_version(new QComboBox(this))
{
    m_version->setObjectName(QStringLiteral("shadowtlsVersion"));
    m_version->addItem(QStringLiteral("3"), QStringLiteral("3"));
    m_version->addItem(QStringLiteral("2"), QStringLiteral("2"));
    auto *form = new QFormLayout(this);
    form->addRow(m_label = pnvBuddyLabel(i18nc("@label:listbox", "Version:"), m_version), m_version);
    connect(m_version, &QComboBox::currentIndexChanged, this, &ShadowtlsVersionBlock::fieldChanged);
    setProblemLabel(problemLabel(form, this));
}

void ShadowtlsVersionBlock::load(const NMStringMap &data)
{
    PnvChoice::select(m_version, data.value(Version));
}

void ShadowtlsVersionBlock::write(NMStringMap &data) const
{
    data.insert(Version, m_version->currentData().toString());
}

QList<PnvBlock::Field> ShadowtlsVersionBlock::fields() const
{
    return {{Version, fieldName(m_label)}};
}

ShadowsocksBlock::ShadowsocksBlock(const QString &methodList, PasswordField *password, QWidget *parent)
    : PnvBlock(Service, parent)
    , m_method(new QComboBox(this))
    , m_password(password)
{
    m_method->setObjectName(QStringLiteral("ssMethod"));
    loadList(methodList, "ss-method/");
    PnvChoice::fill(m_method, listEntries("ss-method/"));
    auto *note = new QLabel(i18nc("@info", "The server must be sing-box, which takes UDP over TCP: through other "
                                           "Shadowsocks servers UDP does not work, and the connection gives up when "
                                           "its check fails."),
                            this);
    note->setObjectName(QStringLiteral("ssNote"));
    note->setWordWrap(true);
    auto *form = new QFormLayout(this);
    form->addRow(m_methodLabel = pnvBuddyLabel(i18nc("@label:listbox", "Method:"), m_method), m_method);
    form->addRow(m_passwordLabel = pnvBuddyLabel(i18nc("@label:textbox", "Password:"), m_password), m_password);
    form->addRow(note);
    connect(m_method, &QComboBox::currentIndexChanged, this, &ShadowsocksBlock::fieldChanged);
    connect(m_password, &PasswordField::textChanged, this, &ShadowsocksBlock::fieldChanged);
    setProblemLabel(problemLabel(form, this));
}

void ShadowsocksBlock::load(const NMStringMap &data)
{
    PnvChoice::select(m_method, data.value(SsMethod));
}

void ShadowsocksBlock::write(NMStringMap &data) const
{
    data.insert(SsMethod, m_method->currentData().toString());
}

QList<PnvBlock::Field> ShadowsocksBlock::fields() const
{
    return {{SsMethod, fieldName(m_methodLabel)}, {SsPassword, fieldName(m_passwordLabel)}};
}

// The password is a secret: checked here, never written into vpn.data.
void ShadowsocksBlock::checkedValues(NMStringMap &data) const
{
    write(data);
    if (!m_password->text().isEmpty())
        data.insert(SsPassword, m_password->text());
}

// A 2022 method takes a base64 key of the length its list entry gives (8.15), as the daemon checks it.
QStringList ShadowsocksBlock::extraProblems() const
{
    const QByteArray entry = QByteArrayLiteral("ss-method/") + m_method->currentData().toString().toUtf8();
    const char *const *fields = pnv_list_fields(list(), entry.constData());
    const QByteArray key = m_password->text().toUtf8();
    g_auto(PnvProblem) problem = {};
    guint length;

    if (key.isEmpty() || !fields || !fields[0] || !pnv_parse_uint("ss-password", fields[0], 1, 64, &length, nullptr))
        return {};
    if (pnv_parse_base64("ss-password", key.constData(), length, nullptr, &problem))
        return {};
    return {pnvProblemMessage(problem, fieldName(m_passwordLabel))};
}

ShadowtlsWidget::ShadowtlsWidget(const NetworkManager::VpnSetting::Ptr &setting, QWidget *parent, const QString &dataDir)
    : PnvEditorWidget(Service, setting, parent)
{
    PasswordField *password = secretField(Password, false);
    PasswordField *ssPassword = secretField(SsPassword, false);
    auto *tls = new PnvTlsBlock(Service, dataDir + QStringLiteral("/tls-fingerprint.list"));
    // The TLS handshake goes to this site, which the server forwards it to.
    tls->findChild<QLineEdit *>(QStringLiteral("sni"))
        ->setPlaceholderText(i18nc("@info:placeholder", "The cover site, for example www.example.com"));
    addGroup(i18nc("@title:group", "Server"), {new PnvServerBlock(Service, PnvServerBlock::SinglePort)});
    addGroup(QStringLiteral("ShadowTLS"), {new ShadowtlsVersionBlock,
                                           authBlock(i18nc("@label:textbox", "Password:"), Password, password), tls});
    addGroup(QStringLiteral("Shadowsocks"),
             {new ShadowsocksBlock(dataDir + QStringLiteral("/shadowtls-ss-method.list"), ssPassword)});
    addGroup(i18nc("@title:group", "Protection"), {new PnvProtectionBlock(Service)});
    addGroup(i18nc("@title:group", "Routing"), {new PnvRoutingBlock(Service)});
    addGroup(i18nc("@title:group", "Advanced"),
             {new PnvAdvancedBlock(Service, dataDir + QStringLiteral("/shadowtls-extra.list"))});
    // No link format: sing-box client JSON only (8.20).
    addImport({{"extra/", dataDir + QStringLiteral("/shadowtls-extra.list")},
               {"tls-fingerprint/", dataDir + QStringLiteral("/tls-fingerprint.list")},
               {"ss-method/", dataDir + QStringLiteral("/shadowtls-ss-method.list")}},
              false);
    finish(setting);
}

QList<PnvPromptSecret> shadowtlsPromptSecrets()
{
    return {{Password, i18nc("@label:textbox", "ShadowTLS password:"), {}},
            {SsPassword, i18nc("@label:textbox", "Shadowsocks password:"), {}}};
}
