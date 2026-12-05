// SPDX-License-Identifier: MIT
#include "vmesswidget.h"

#include <KLocalizedString>
#include <QComboBox>
#include <QFormLayout>
#include <QLabel>
#include <QLineEdit>

#include "advancedblock.h"
#include "pnv-profile.h"
#include "protectionblock.h"
#include "routingblock.h"
#include "serverblock.h"

static const QString Service = QStringLiteral(PNV_SERVICE_VMESS);
static const QString Uuid = QStringLiteral("uuid");

static void set(NMStringMap &data, const QString &key, const QString &value)
{
    if (value.isEmpty())
        data.remove(key);
    else
        data.insert(key, value);
}

static QString fieldName(const QLabel *label)
{
    const QString text = label->text().remove(QLatin1Char('&'));
    return text.endsWith(QLatin1Char(':')) ? text.chopped(1) : text;
}

template<typename T>
static T *named(const char *name, QWidget *parent)
{
    auto *w = new T(parent);
    w->setObjectName(QLatin1String(name));
    return w;
}

static QLabel *row(QFormLayout *form, const QString &text, QWidget *field)
{
    QLabel *label = pnvBuddyLabel(text, field);
    form->addRow(label, field);
    return label;
}

static QLabel *problemLabel(QFormLayout *form, QWidget *parent)
{
    auto *problems = named<QLabel>("problems", parent);
    form->addRow(problems);
    return problems;
}

VmessCipherBlock::VmessCipherBlock(QWidget *parent)
    : PnvBlock(Service, parent)
    , m_cipher(named<QComboBox>("cipher", this))
{
    m_cipher->addItem(i18nc("@item:inlistbox VMess cipher", "Automatic (AES-128-GCM)"), QStringLiteral("auto"));
    m_cipher->addItem(QStringLiteral("AES-128-GCM"), QStringLiteral("aes-128-gcm"));
    m_cipher->addItem(QStringLiteral("ChaCha20-Poly1305"), QStringLiteral("chacha20-poly1305"));
    auto *form = new QFormLayout(this);
    m_label = row(form, i18nc("@label:listbox", "Cipher:"), m_cipher);
    connect(m_cipher, &QComboBox::currentIndexChanged, this, &VmessCipherBlock::fieldChanged);
    setProblemLabel(problemLabel(form, this));
}

void VmessCipherBlock::load(const NMStringMap &data)
{
    m_cipher->setCurrentIndex(qMax(0, m_cipher->findData(data.value(QStringLiteral("cipher"), QStringLiteral("auto")))));
}

void VmessCipherBlock::write(NMStringMap &data) const
{
    const QString c = m_cipher->currentData().toString();
    set(data, QStringLiteral("cipher"), c == QStringLiteral("auto") ? QString() : c);
}

QList<PnvBlock::Field> VmessCipherBlock::fields() const
{
    return {{QStringLiteral("cipher"), fieldName(m_label)}};
}

VmessTransportBlock::VmessTransportBlock(QWidget *parent)
    : PnvBlock(Service, parent)
    , m_transport(named<QComboBox>("transport", this))
    , m_path(named<QLineEdit>("transportPath", this))
    , m_host(named<QLineEdit>("transportHost", this))
    , m_service(named<QLineEdit>("grpcService", this))
{
    m_transport->addItem(QStringLiteral("TCP"), QStringLiteral("tcp"));
    m_transport->addItem(QStringLiteral("WebSocket"), QStringLiteral("ws"));
    m_transport->addItem(QStringLiteral("gRPC"), QStringLiteral("grpc"));
    m_transport->addItem(QStringLiteral("HTTPUpgrade"), QStringLiteral("httpupgrade"));
    m_path->setPlaceholderText(QStringLiteral("/"));
    m_host->setPlaceholderText(i18nc("@info:placeholder", "The server name when empty"));
    m_service->setPlaceholderText(i18nc("@info:placeholder", "As the server sets it; may be empty"));
    m_form = new QFormLayout(this);
    m_labels = {row(m_form, i18nc("@label:listbox", "Transport:"), m_transport),
                row(m_form, i18nc("@label:textbox", "Path:"), m_path), row(m_form, i18nc("@label:textbox", "Host:"), m_host),
                row(m_form, i18nc("@label:textbox", "gRPC service name:"), m_service)};
    connect(m_transport, &QComboBox::currentIndexChanged, this, &VmessTransportBlock::update);
    for (QLineEdit *e : {m_path, m_host, m_service})
        connect(e, &QLineEdit::textChanged, this, &VmessTransportBlock::fieldChanged);
    setProblemLabel(problemLabel(m_form, this));
    update();
}

void VmessTransportBlock::update()
{
    const QString t = m_transport->currentData().toString();
    const bool web = t == QStringLiteral("ws") || t == QStringLiteral("httpupgrade");
    m_form->setRowVisible(m_path, web);
    m_form->setRowVisible(m_host, web);
    m_form->setRowVisible(m_service, t == QStringLiteral("grpc"));
    Q_EMIT fieldChanged();
}

void VmessTransportBlock::load(const NMStringMap &data)
{
    const QString t = data.value(QStringLiteral("transport"), QStringLiteral("tcp"));
    const QString prefix = t == QStringLiteral("httpupgrade") ? QStringLiteral("httpupgrade-") : QStringLiteral("ws-");
    m_transport->setCurrentIndex(qMax(0, m_transport->findData(t)));
    m_path->setText(data.value(prefix + QStringLiteral("path")));
    m_host->setText(data.value(prefix + QStringLiteral("host")));
    m_service->setText(data.value(QStringLiteral("grpc-service")));
    update();
}

// Only the chosen transport's keys: the others would be refused (not-for-transport).
void VmessTransportBlock::write(NMStringMap &data) const
{
    const QString t = m_transport->currentData().toString();
    set(data, QStringLiteral("transport"), t == QStringLiteral("tcp") ? QString() : t);
    for (const QString &prefix : {QStringLiteral("ws-"), QStringLiteral("httpupgrade-")}) {
        const bool mine = t + QLatin1Char('-') == prefix;
        set(data, prefix + QStringLiteral("path"), mine ? m_path->text() : QString());
        set(data, prefix + QStringLiteral("host"), mine ? m_host->text() : QString());
    }
    set(data, QStringLiteral("grpc-service"), t == QStringLiteral("grpc") ? m_service->text() : QString());
}

QList<PnvBlock::Field> VmessTransportBlock::fields() const
{
    const bool hu = m_transport->currentData().toString() == QStringLiteral("httpupgrade");
    return {{QStringLiteral("transport"), fieldName(m_labels[0])},
            {hu ? QStringLiteral("httpupgrade-path") : QStringLiteral("ws-path"), fieldName(m_labels[1])},
            {hu ? QStringLiteral("httpupgrade-host") : QStringLiteral("ws-host"), fieldName(m_labels[2])},
            {QStringLiteral("grpc-service"), fieldName(m_labels[3])}};
}

VmessSecurityBlock::VmessSecurityBlock(QWidget *parent)
    : PnvBlock(Service, parent)
    , m_security(named<QComboBox>("security", this))
    , m_note(named<QLabel>("securityNote", this))
{
    m_security->addItem(i18nc("@item:inlistbox VMess security", "None"), QString());
    m_security->addItem(QStringLiteral("TLS"), QStringLiteral("tls"));
    m_note->setWordWrap(true);
    m_note->setText(i18nc("@info", "Without TLS, VMess is encrypted by its cipher only, and DPI recognizes it more easily."));
    auto *form = new QFormLayout(this);
    m_label = row(form, i18nc("@label:listbox", "Security:"), m_security);
    form->addRow(m_note);
    connect(m_security, &QComboBox::currentIndexChanged, this, [this] {
        m_note->setVisible(!tls());
        Q_EMIT tlsChanged(tls());
        fieldChanged();
    });
    setProblemLabel(problemLabel(form, this));
}

bool VmessSecurityBlock::tls() const
{
    return m_security->currentData().toString() == QStringLiteral("tls");
}

void VmessSecurityBlock::load(const NMStringMap &data)
{
    m_security->setCurrentIndex(qMax(0, m_security->findData(data.value(QStringLiteral("security")))));
    m_note->setVisible(!tls());
    Q_EMIT tlsChanged(tls());
}

void VmessSecurityBlock::write(NMStringMap &data) const
{
    set(data, QStringLiteral("security"), m_security->currentData().toString());
}

QList<PnvBlock::Field> VmessSecurityBlock::fields() const
{
    return {{QStringLiteral("security"), fieldName(m_label)}};
}

void VmessTlsBlock::setUsed(bool used)
{
    m_used = used;
    setVisible(used);
    fieldChanged();
}

void VmessTlsBlock::write(NMStringMap &data) const
{
    PnvTlsBlock::write(data);
    if (!m_used)
        for (const char *key : {"tls-sni", "tls-alpn", "tls-insecure", "tls-fingerprint"})
            data.remove(QLatin1String(key));
}

VmessWidget::VmessWidget(const NetworkManager::VpnSetting::Ptr &setting, QWidget *parent, const QString &dataDir)
    : PnvEditorWidget(Service, setting, parent)
{
    PasswordField *uuid = secretField(Uuid, false);
    auto *security = new VmessSecurityBlock;
    auto *tls = new VmessTlsBlock(Service, dataDir + QStringLiteral("/tls-fingerprint.list"));
    addGroup(i18nc("@title:group", "Server"), {new PnvServerBlock(Service, PnvServerBlock::SinglePort)});
    addGroup(i18nc("@title:group", "Authentication"),
             {authBlock(i18nc("@label:textbox", "UUID:"), Uuid, uuid), new VmessCipherBlock});
    addGroup(i18nc("@title:group", "Transport"), {new VmessTransportBlock});
    connect(security, &VmessSecurityBlock::tlsChanged, tls, &VmessTlsBlock::setUsed);
    tls->setUsed(false);
    addGroup(i18nc("@title:group", "TLS"), {security, tls});
    addGroup(i18nc("@title:group", "Protection"), {new PnvProtectionBlock(Service)});
    addGroup(i18nc("@title:group", "Routing"), {new PnvRoutingBlock(Service)});
    addGroup(i18nc("@title:group", "Advanced"), {new PnvAdvancedBlock(Service, dataDir + QStringLiteral("/vmess-extra.list"))});
    addImport({{"extra/", dataDir + QStringLiteral("/vmess-extra.list")},
               {"tls-fingerprint/", dataDir + QStringLiteral("/tls-fingerprint.list")}});
    finish(setting);
}

QList<PnvPromptSecret> vmessPromptSecrets()
{
    return {{Uuid, i18nc("@label:textbox", "UUID:"), {}}};
}
