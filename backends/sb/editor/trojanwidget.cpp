// SPDX-License-Identifier: MIT
#include "trojanwidget.h"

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
#include "tlsblock.h"

static const QString Service = QStringLiteral(PNV_SERVICE_TROJAN);
static const QString Password = QStringLiteral("password");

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

static QLineEdit *edit(const char *name, QWidget *parent)
{
    auto *e = new QLineEdit(parent);
    e->setObjectName(QLatin1String(name));
    return e;
}

static QLabel *problemLabel(QFormLayout *form, QWidget *parent)
{
    auto *problems = new QLabel(parent);
    problems->setObjectName(QStringLiteral("problems"));
    form->addRow(problems);
    return problems;
}

TrojanTransportBlock::TrojanTransportBlock(QWidget *parent)
    : PnvBlock(Service, parent)
    , m_transport(new QComboBox(this))
    , m_path(edit("wsPath", this))
    , m_host(edit("wsHost", this))
    , m_service(edit("grpcService", this))
{
    m_transport->setObjectName(QStringLiteral("transport"));
    m_transport->addItem(QStringLiteral("TCP"), QStringLiteral("tcp"));
    m_transport->addItem(QStringLiteral("WebSocket"), QStringLiteral("ws"));
    m_transport->addItem(QStringLiteral("gRPC"), QStringLiteral("grpc"));
    m_path->setPlaceholderText(QStringLiteral("/"));
    m_host->setPlaceholderText(i18nc("@info:placeholder", "The server name when empty"));
    m_service->setPlaceholderText(i18nc("@info:placeholder", "As the server sets it; may be empty"));
    auto *form = new QFormLayout(this);
    const QList<QPair<QString, QWidget *>> rows{{i18nc("@label:listbox", "Transport:"), m_transport},
                                                {i18nc("@label:textbox", "WebSocket path:"), m_path},
                                                {i18nc("@label:textbox", "WebSocket host:"), m_host},
                                                {i18nc("@label:textbox", "gRPC service:"), m_service}};
    for (const auto &[text, field] : rows) {
        QLabel *label = pnvBuddyLabel(text, field);
        form->addRow(label, field);
        m_labels.append(label);
    }
    connect(m_transport, &QComboBox::currentIndexChanged, this, [this] {
        update();
        fieldChanged();
    });
    for (QLineEdit *e : {m_path, m_host, m_service})
        connect(e, &QLineEdit::textChanged, this, &TrojanTransportBlock::fieldChanged);
    update();
    setProblemLabel(problemLabel(form, this));
}

void TrojanTransportBlock::update()
{
    const QString t = m_transport->currentData().toString();
    for (int i : {1, 2}) {
        m_labels[i]->setEnabled(t == QLatin1String("ws"));
        (i == 1 ? m_path : m_host)->setEnabled(t == QLatin1String("ws"));
    }
    m_labels[3]->setEnabled(t == QLatin1String("grpc"));
    m_service->setEnabled(t == QLatin1String("grpc"));
}

void TrojanTransportBlock::load(const NMStringMap &data)
{
    const QString t = data.value(QStringLiteral("transport"), QStringLiteral("tcp"));
    int index = m_transport->findData(t);
    if (index < 0) {
        m_transport->addItem(t, t);
        index = m_transport->count() - 1;
    }
    m_transport->setCurrentIndex(index);
    m_path->setText(data.value(QStringLiteral("ws-path")));
    m_host->setText(data.value(QStringLiteral("ws-host")));
    m_service->setText(data.value(QStringLiteral("grpc-service")));
}

// Only the chosen transport's keys: the others would be refused (not-for-transport).
void TrojanTransportBlock::write(NMStringMap &data) const
{
    const QString t = m_transport->currentData().toString();
    set(data, QStringLiteral("transport"), t == QLatin1String("tcp") ? QString() : t);
    set(data, QStringLiteral("ws-path"), t == QLatin1String("ws") ? m_path->text() : QString());
    set(data, QStringLiteral("ws-host"), t == QLatin1String("ws") ? m_host->text() : QString());
    set(data, QStringLiteral("grpc-service"), t == QLatin1String("grpc") ? m_service->text() : QString());
}

QList<PnvBlock::Field> TrojanTransportBlock::fields() const
{
    return {{QStringLiteral("transport"), fieldName(m_labels[0])},
            {QStringLiteral("ws-path"), fieldName(m_labels[1])},
            {QStringLiteral("ws-host"), fieldName(m_labels[2])},
            {QStringLiteral("grpc-service"), fieldName(m_labels[3])}};
}

TrojanRealityBlock::TrojanRealityBlock(QWidget *parent)
    : PnvBlock(Service, parent)
    , m_pbk(edit("pbk", this))
    , m_sid(edit("sid", this))
{
    m_pbk->setPlaceholderText(i18nc("@info:placeholder", "Empty for TLS; for Reality, the server's public key"));
    m_sid->setPlaceholderText(i18nc("@info:placeholder", "Hex, up to 16 digits; may be empty"));
    auto *form = new QFormLayout(this);
    for (const auto &[text, field] : QList<QPair<QString, QLineEdit *>>{
             {i18nc("@label:textbox", "Reality public key:"), m_pbk}, {i18nc("@label:textbox", "Short ID:"), m_sid}}) {
        QLabel *label = pnvBuddyLabel(text, field);
        form->addRow(label, field);
        m_labels.append(label);
        connect(field, &QLineEdit::textChanged, this, &TrojanRealityBlock::fieldChanged);
    }
    setProblemLabel(problemLabel(form, this));
}

void TrojanRealityBlock::load(const NMStringMap &data)
{
    m_pbk->setText(data.value(QStringLiteral("reality-pbk")));
    m_sid->setText(data.value(QStringLiteral("reality-sid")));
}

void TrojanRealityBlock::write(NMStringMap &data) const
{
    set(data, QStringLiteral("reality-pbk"), m_pbk->text());
    set(data, QStringLiteral("reality-sid"), m_sid->text());
}

QList<PnvBlock::Field> TrojanRealityBlock::fields() const
{
    return {{QStringLiteral("reality-pbk"), fieldName(m_labels[0])}, {QStringLiteral("reality-sid"), fieldName(m_labels[1])}};
}

TrojanWidget::TrojanWidget(const NetworkManager::VpnSetting::Ptr &setting, QWidget *parent, const QString &dataDir)
    : PnvEditorWidget(Service, setting, parent)
{
    PasswordField *password = secretField(Password, false);
    auto *server = new PnvServerBlock(Service, PnvServerBlock::SinglePort);
    server->findChild<QLineEdit *>(QStringLiteral("port"))->setPlaceholderText(QStringLiteral("443"));
    addGroup(i18nc("@title:group", "Server"), {server});
    addGroup(i18nc("@title:group", "Authentication"), {authBlock(i18nc("@label:textbox", "Password:"), Password, password)});
    addGroup(i18nc("@title:group", "Transport"), {new TrojanTransportBlock});
    addGroup(i18nc("@title:group", "TLS"), {new PnvTlsBlock(Service, dataDir + QStringLiteral("/tls-fingerprint.list")),
                                            new TrojanRealityBlock});
    addGroup(i18nc("@title:group", "Protection"), {new PnvProtectionBlock(Service)});
    addGroup(i18nc("@title:group", "Routing"), {new PnvRoutingBlock(Service)});
    addGroup(i18nc("@title:group", "Advanced"), {new PnvAdvancedBlock(Service, dataDir + QStringLiteral("/trojan-extra.list"))});
    addImport({{"extra/", dataDir + QStringLiteral("/trojan-extra.list")},
               {"tls-fingerprint/", dataDir + QStringLiteral("/tls-fingerprint.list")}});
    finish(setting);
}

QList<PnvPromptSecret> trojanPromptSecrets()
{
    return {{Password, i18nc("@label:textbox", "Password:"), {}}};
}
