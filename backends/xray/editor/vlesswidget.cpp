// SPDX-License-Identifier: MIT
#include "vlesswidget.h"

#include <KLocalizedString>
#include <QComboBox>
#include <QFormLayout>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>

#include "advancedblock.h"
#include "messages.h"
#include "pnv-profile.h"
#include "protectionblock.h"
#include "routingblock.h"
#include "serverblock.h"

static const QString Service = QStringLiteral(PNV_SERVICE_VLESS);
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
    // KDE inserts accelerators into the labels at run time.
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

// A form row whose label also names the field in messages; the problems label goes last.
static QLabel *row(QFormLayout *form, const QString &text, QWidget *field, QList<QLabel *> &labels)
{
    QLabel *label = pnvBuddyLabel(text, field);
    form->addRow(label, field);
    labels.append(label);
    return label;
}

// A problem of the profile as a whole (vless_check in schema.c), which no single field shows.
static QString problem(PnvCode code, const char *key, const QLabel *label)
{
    PnvProblem p = {code, const_cast<char *>(key), nullptr, 0, 0, 0};
    return pnvProblemMessage(p, fieldName(label));
}

static QLabel *problemLabel(QFormLayout *form, QWidget *parent)
{
    auto *problems = named<QLabel>("problems", parent);
    form->addRow(problems);
    return problems;
}

VlessEncryptionBlock::VlessEncryptionBlock(QWidget *parent)
    : PnvBlock(Service, parent)
    , m_encryption(named<QLineEdit>("encryption", this))
{
    m_encryption->setPlaceholderText(i18nc("@info:placeholder", "none, or a VLESS Encryption (ML-KEM) key"));
    m_encryption->setText(QStringLiteral("none"));
    auto *form = new QFormLayout(this);
    QList<QLabel *> labels;
    m_label = row(form, i18nc("@label:textbox", "Encryption:"), m_encryption, labels);
    connect(m_encryption, &QLineEdit::textChanged, this, &VlessEncryptionBlock::fieldChanged);
    setProblemLabel(problemLabel(form, this));
}

void VlessEncryptionBlock::load(const NMStringMap &data)
{
    const QString value = data.value(QStringLiteral("encryption"));
    m_encryption->setText(value.isEmpty() ? QStringLiteral("none") : value);
}

void VlessEncryptionBlock::write(NMStringMap &data) const
{
    set(data, QStringLiteral("encryption"), m_encryption->text());
}

QList<PnvBlock::Field> VlessEncryptionBlock::fields() const
{
    return {{QStringLiteral("encryption"), fieldName(m_label)}};
}

VlessSecurityBlock::VlessSecurityBlock(const QString &fingerprintList, QWidget *parent)
    : PnvBlock(Service, parent)
    , m_security(named<QComboBox>("security", this))
    , m_sni(named<QLineEdit>("sni", this))
    , m_pbk(named<QLineEdit>("pbk", this))
    , m_sid(named<QLineEdit>("sid", this))
    , m_spx(named<QLineEdit>("spx", this))
    , m_alpn(named<QLineEdit>("alpn", this))
    , m_pin(named<QLineEdit>("pin", this))
    , m_fingerprint(named<QComboBox>("fingerprint", this))
{
    loadList(fingerprintList, "tls-fingerprint/");
    PnvChoice::fill(m_fingerprint, listEntries("tls-fingerprint/"));
    m_security->addItem(QStringLiteral("Reality"), QStringLiteral("reality"));
    m_security->addItem(QStringLiteral("TLS"), QStringLiteral("tls"));
    m_pbk->setPlaceholderText(i18nc("@info:placeholder", "The server's public key, base64url"));
    m_sid->setPlaceholderText(i18nc("@info:placeholder", "Hex, up to 16 digits; may be empty"));
    m_spx->setPlaceholderText(QStringLiteral("/"));
    m_alpn->setPlaceholderText(i18nc("@info:placeholder", "Comma-separated, for example h2,http/1.1; may be empty"));
    m_pin->setPlaceholderText(i18nc("@info:placeholder", "Empty for a certificate of a public authority"));
    m_form = new QFormLayout(this);
    row(m_form, i18nc("@label:listbox", "Security:"), m_security, m_labels);
    row(m_form, i18nc("@label:textbox", "Server name (SNI):"), m_sni, m_labels);
    row(m_form, i18nc("@label:textbox", "Public key:"), m_pbk, m_labels);
    row(m_form, i18nc("@label:textbox", "Short ID:"), m_sid, m_labels);
    row(m_form, i18nc("@label:textbox", "Spider path:"), m_spx, m_labels);
    row(m_form, i18nc("@label:textbox", "ALPN:"), m_alpn, m_labels);
    row(m_form, i18nc("@label:textbox", "Certificate SHA-256:"), m_pin, m_labels);
    row(m_form, i18nc("@label:listbox", "Fingerprint:"), m_fingerprint, m_labels);
    m_tlsNote = named<QLabel>("tlsNote", this);
    m_tlsNote->setWordWrap(true);
    m_tlsNote->setText(i18nc("@info", "The server's certificate is always checked: by a public authority, or, for a "
                                      "server with a certificate of its own, by its SHA-256. Xray has no way to turn the "
                                      "check off."));
    m_form->addRow(m_tlsNote);
    for (QLineEdit *edit : {m_sni, m_pbk, m_sid, m_spx, m_alpn, m_pin})
        connect(edit, &QLineEdit::textChanged, this, &VlessSecurityBlock::fieldChanged);
    connect(m_fingerprint, &QComboBox::currentIndexChanged, this, &VlessSecurityBlock::fieldChanged);
    connect(m_security, &QComboBox::currentIndexChanged, this, &VlessSecurityBlock::update);
    setProblemLabel(problemLabel(m_form, this));
    update();
}

bool VlessSecurityBlock::reality() const
{
    return m_security->currentData().toString() == QStringLiteral("reality");
}

// Reality's own fields or TLS's: only those of the chosen one are shown and written (not-for-security).
void VlessSecurityBlock::update()
{
    for (QWidget *w : {static_cast<QWidget *>(m_pbk), static_cast<QWidget *>(m_sid), static_cast<QWidget *>(m_spx)})
        m_form->setRowVisible(w, reality());
    m_form->setRowVisible(m_alpn, !reality());
    m_form->setRowVisible(m_pin, !reality());
    m_tlsNote->setVisible(!reality());
    m_sni->setPlaceholderText(reality() ? i18nc("@info:placeholder", "The site the server borrows its TLS from")
                                        : i18nc("@info:placeholder", "The name in the server's certificate"));
    Q_EMIT securityChanged(reality());
    Q_EMIT fieldChanged();
}

QStringList VlessSecurityBlock::extraProblems() const
{
    if (reality() && m_pbk->text().isEmpty())
        return {problem(PNV_E_MISSING, "reality-pbk", m_labels[2])};
    return {};
}

void VlessSecurityBlock::load(const NMStringMap &data)
{
    m_security->setCurrentIndex(qMax(0, m_security->findData(data.value(QStringLiteral("security"), QStringLiteral("reality")))));
    m_sni->setText(data.value(QStringLiteral("tls-sni")));
    m_pbk->setText(data.value(QStringLiteral("reality-pbk")));
    m_sid->setText(data.value(QStringLiteral("reality-sid")));
    m_spx->setText(data.value(QStringLiteral("reality-spx")));
    m_alpn->setText(data.value(QStringLiteral("tls-alpn")));
    m_pin->setText(data.value(QStringLiteral("tls-pin-sha256")));
    PnvChoice::select(m_fingerprint, data.value(QStringLiteral("tls-fingerprint")));
    update();
}

void VlessSecurityBlock::write(NMStringMap &data) const
{
    // Reality is the default: left out, so that the profile needs no schema 4.
    set(data, QStringLiteral("security"), reality() ? QString() : QStringLiteral("tls"));
    set(data, QStringLiteral("tls-sni"), m_sni->text());
    set(data, QStringLiteral("reality-pbk"), reality() ? m_pbk->text() : QString());
    set(data, QStringLiteral("reality-sid"), reality() ? m_sid->text() : QString());
    set(data, QStringLiteral("reality-spx"), reality() ? m_spx->text() : QString());
    set(data, QStringLiteral("tls-alpn"), reality() ? QString() : m_alpn->text());
    set(data, QStringLiteral("tls-pin-sha256"), reality() ? QString() : m_pin->text());
    set(data, QStringLiteral("tls-fingerprint"), m_fingerprint->currentData().toString());
}

QList<PnvBlock::Field> VlessSecurityBlock::fields() const
{
    const QStringList keys{QStringLiteral("security"), QStringLiteral("tls-sni"), QStringLiteral("reality-pbk"),
                           QStringLiteral("reality-sid"), QStringLiteral("reality-spx"), QStringLiteral("tls-alpn"),
                           QStringLiteral("tls-pin-sha256"), QStringLiteral("tls-fingerprint")};
    QList<Field> list;
    for (int i = 0; i < keys.size(); i++)
        list.append({keys[i], fieldName(m_labels[i])});
    return list;
}

VlessTransportBlock::VlessTransportBlock(QWidget *parent)
    : PnvBlock(Service, parent)
    , m_transport(named<QComboBox>("transport", this))
    , m_flow(named<QComboBox>("flow", this))
    , m_path(named<QLineEdit>("transportPath", this))
    , m_host(named<QLineEdit>("transportHost", this))
    , m_service(named<QLineEdit>("grpcService", this))
{
    m_transport->addItem(i18nc("@item:inlistbox VLESS transport", "XHTTP"), QStringLiteral("xhttp"));
    m_transport->addItem(i18nc("@item:inlistbox VLESS transport", "TCP"), QStringLiteral("raw"));
    m_transport->addItem(QStringLiteral("WebSocket"), QStringLiteral("ws"));
    m_transport->addItem(QStringLiteral("gRPC"), QStringLiteral("grpc"));
    m_transport->addItem(QStringLiteral("HTTPUpgrade"), QStringLiteral("httpupgrade"));
    m_flow->addItem(i18nc("@item:inlistbox VLESS flow", "None"), QString());
    m_flow->addItem(i18nc("@item:inlistbox VLESS flow", "Vision (xtls-rprx-vision)"), QStringLiteral("xtls-rprx-vision"));
    m_flow->addItem(i18nc("@item:inlistbox VLESS flow", "Vision, UDP 443 too (xtls-rprx-vision-udp443)"),
                    QStringLiteral("xtls-rprx-vision-udp443"));
    m_path->setPlaceholderText(QStringLiteral("/"));
    m_host->setPlaceholderText(i18nc("@info:placeholder", "The server address"));
    m_service->setPlaceholderText(i18nc("@info:placeholder", "May be empty"));
    m_form = new QFormLayout(this);
    m_transportLabel = row(m_form, i18nc("@label:listbox", "Transport:"), m_transport, m_labels);
    m_flowLabel = row(m_form, i18nc("@label:listbox", "Flow:"), m_flow, m_labels);
    row(m_form, i18nc("@label:textbox", "Path:"), m_path, m_labels);
    row(m_form, i18nc("@label:textbox", "Host:"), m_host, m_labels);
    row(m_form, i18nc("@label:textbox", "gRPC service name:"), m_service, m_labels);
    connect(m_transport, &QComboBox::currentIndexChanged, this, &VlessTransportBlock::update);
    connect(m_flow, &QComboBox::currentIndexChanged, this, &VlessTransportBlock::fieldChanged);
    for (QLineEdit *edit : {m_path, m_host, m_service})
        connect(edit, &QLineEdit::textChanged, this, &VlessTransportBlock::fieldChanged);
    setProblemLabel(problemLabel(m_form, this));
    update();
}

QString VlessTransportBlock::transport() const
{
    return m_transport->currentData().toString();
}

bool VlessTransportBlock::xhttp() const
{
    return transport() == QStringLiteral("xhttp");
}

void VlessTransportBlock::setReality(bool reality)
{
    m_reality = reality;
    fieldChanged();
}

// Reality over raw, XHTTP and gRPC; TLS over all but raw (10.4).
QStringList VlessTransportBlock::extraProblems() const
{
    const QString t = transport();
    if (m_reality ? t == QStringLiteral("ws") || t == QStringLiteral("httpupgrade") : t == QStringLiteral("raw"))
        return {problem(PNV_E_NOT_FOR_SECURITY, "transport", m_labels[0])};
    return {};
}

void VlessTransportBlock::update()
{
    const QString t = transport();
    const bool web = t == QStringLiteral("ws") || t == QStringLiteral("httpupgrade");
    m_form->setRowVisible(m_flow, t == QStringLiteral("raw"));
    m_form->setRowVisible(m_path, web);
    m_form->setRowVisible(m_host, web);
    m_form->setRowVisible(m_service, t == QStringLiteral("grpc"));
    Q_EMIT transportChanged(xhttp());
    Q_EMIT fieldChanged();
}

void VlessTransportBlock::load(const NMStringMap &data)
{
    const QString t = data.value(QStringLiteral("transport"), QStringLiteral("xhttp"));
    const QString prefix = t == QStringLiteral("httpupgrade") ? QStringLiteral("httpupgrade-") : QStringLiteral("ws-");
    m_transport->setCurrentIndex(qMax(0, m_transport->findData(t)));
    m_flow->setCurrentIndex(qMax(0, m_flow->findData(data.value(QStringLiteral("flow")))));
    m_path->setText(data.value(prefix + QStringLiteral("path")));
    m_host->setText(data.value(prefix + QStringLiteral("host")));
    m_service->setText(data.value(QStringLiteral("grpc-service")));
    update();
}

// Only the chosen transport's keys: the others would be refused (not-for-transport).
void VlessTransportBlock::write(NMStringMap &data) const
{
    const QString t = transport();
    // XHTTP is the default: left out, so that the profile needs no schema 3.
    set(data, QStringLiteral("transport"), xhttp() ? QString() : t);
    set(data, QStringLiteral("flow"), t == QStringLiteral("raw") ? m_flow->currentData().toString() : QString());
    for (const QString &prefix : {QStringLiteral("ws-"), QStringLiteral("httpupgrade-")}) {
        const bool mine = t + QLatin1Char('-') == prefix;
        set(data, prefix + QStringLiteral("path"), mine ? m_path->text() : QString());
        set(data, prefix + QStringLiteral("host"), mine ? m_host->text() : QString());
    }
    set(data, QStringLiteral("grpc-service"), t == QStringLiteral("grpc") ? m_service->text() : QString());
}

QList<PnvBlock::Field> VlessTransportBlock::fields() const
{
    const bool hu = transport() == QStringLiteral("httpupgrade");
    return {{QStringLiteral("transport"), fieldName(m_labels[0])},
            {QStringLiteral("flow"), fieldName(m_labels[1])},
            {hu ? QStringLiteral("httpupgrade-path") : QStringLiteral("ws-path"), fieldName(m_labels[2])},
            {hu ? QStringLiteral("httpupgrade-host") : QStringLiteral("ws-host"), fieldName(m_labels[3])},
            {QStringLiteral("grpc-service"), fieldName(m_labels[4])}};
}

VlessXhttpBlock::VlessXhttpBlock(const QString &modeList, const QString &extraAllowlist, QWidget *parent)
    : PnvBlock(Service, parent)
    , m_mode(named<QComboBox>("mode", this))
    , m_path(named<QLineEdit>("path", this))
    , m_host(named<QLineEdit>("host", this))
    , m_extra(named<QPlainTextEdit>("xhttpExtra", this))
{
    loadList(modeList, "xhttp-mode/");
    loadList(extraAllowlist, "xhttp-extra/");
    PnvChoice::fill(m_mode, listEntries("xhttp-mode/"));
    m_extra->setTabChangesFocus(true);
    m_path->setPlaceholderText(QStringLiteral("/"));
    m_host->setPlaceholderText(i18nc("@info:placeholder", "The server address"));
    m_extra->setPlaceholderText(i18nc("@info:placeholder", "XHTTP settings, for example {\"xPaddingBytes\": \"100-1000\"}"));
    auto *form = new QFormLayout(this);
    row(form, i18nc("@label:listbox", "Mode:"), m_mode, m_labels);
    row(form, i18nc("@label:textbox", "Path:"), m_path, m_labels);
    row(form, i18nc("@label:textbox", "Host:"), m_host, m_labels);
    row(form, i18nc("@label:textbox", "Additional XHTTP parameters (JSON):"), m_extra, m_labels);
    connect(m_mode, &QComboBox::currentIndexChanged, this, &VlessXhttpBlock::fieldChanged);
    for (QLineEdit *edit : {m_path, m_host})
        connect(edit, &QLineEdit::textChanged, this, &VlessXhttpBlock::fieldChanged);
    connect(m_extra, &QPlainTextEdit::textChanged, this, &VlessXhttpBlock::fieldChanged);
    setProblemLabel(problemLabel(form, this));
}

void VlessXhttpBlock::load(const NMStringMap &data)
{
    PnvChoice::select(m_mode, data.value(QStringLiteral("xhttp-mode")));
    m_path->setText(data.value(QStringLiteral("xhttp-path")));
    m_host->setText(data.value(QStringLiteral("xhttp-host")));
    m_extra->setPlainText(data.value(QStringLiteral("xhttp-extra")));
}

void VlessXhttpBlock::setUsed(bool used)
{
    m_used = used;
    setVisible(used);
    Q_EMIT fieldChanged();
}

void VlessXhttpBlock::write(NMStringMap &data) const
{
    if (!m_used) {
        for (const char *key : {"xhttp-mode", "xhttp-path", "xhttp-host", "xhttp-extra"})
            data.remove(QLatin1String(key));
        return;
    }
    set(data, QStringLiteral("xhttp-mode"), m_mode->currentData().toString());
    set(data, QStringLiteral("xhttp-path"), m_path->text());
    set(data, QStringLiteral("xhttp-host"), m_host->text());
    set(data, QStringLiteral("xhttp-extra"), m_extra->toPlainText());
}

QList<PnvBlock::Field> VlessXhttpBlock::fields() const
{
    const QStringList keys{QStringLiteral("xhttp-mode"), QStringLiteral("xhttp-path"), QStringLiteral("xhttp-host"),
                           QStringLiteral("xhttp-extra")};
    QList<Field> list;
    for (int i = 0; i < keys.size(); i++)
        list.append({keys[i], fieldName(m_labels[i])});
    return list;
}

VlessWidget::VlessWidget(const NetworkManager::VpnSetting::Ptr &setting, QWidget *parent, const QString &dataDir)
    : PnvEditorWidget(Service, setting, parent)
{
    PasswordField *uuid = secretField(Uuid, false);
    addGroup(i18nc("@title:group", "Server"), {new PnvServerBlock(Service, PnvServerBlock::SinglePort)});
    addGroup(i18nc("@title:group", "Authentication"),
             {authBlock(i18nc("@label:textbox", "UUID:"), Uuid, uuid), new VlessEncryptionBlock});
    auto *security = new VlessSecurityBlock(dataDir + QStringLiteral("/tls-fingerprint.list"));
    addGroup(i18nc("@title:group", "Security"), {security});
    auto *transport = new VlessTransportBlock;
    auto *xhttp = new VlessXhttpBlock(dataDir + QStringLiteral("/xhttp-mode.list"), dataDir + QStringLiteral("/xhttp-extra.list"));
    connect(transport, &VlessTransportBlock::transportChanged, xhttp, &VlessXhttpBlock::setUsed);
    connect(security, &VlessSecurityBlock::securityChanged, transport, &VlessTransportBlock::setReality);
    transport->setReality(security->reality());
    addGroup(i18nc("@title:group", "Transport"), {transport, xhttp});
    addGroup(i18nc("@title:group", "Protection"), {new PnvProtectionBlock(Service)});
    addGroup(i18nc("@title:group", "Routing"), {new PnvRoutingBlock(Service)});
    addGroup(i18nc("@title:group", "Advanced"), {new PnvAdvancedBlock(Service, dataDir + QStringLiteral("/vless-extra.list"))});
    addImport({{"extra/", dataDir + QStringLiteral("/vless-extra.list")},
               {"xhttp-extra/", dataDir + QStringLiteral("/xhttp-extra.list")},
               {"tls-fingerprint/", dataDir + QStringLiteral("/tls-fingerprint.list")},
               {"xhttp-mode/", dataDir + QStringLiteral("/xhttp-mode.list")}});
    finish(setting);
}

QList<PnvPromptSecret> vlessPromptSecrets()
{
    return {{Uuid, i18nc("@label:textbox", "UUID:"), {}}};
}
