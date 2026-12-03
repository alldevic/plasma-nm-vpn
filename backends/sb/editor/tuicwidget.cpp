// SPDX-License-Identifier: MIT
#include "tuicwidget.h"

#include <KLocalizedString>
#include <QCheckBox>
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

static const QString Service = QStringLiteral(PNV_SERVICE_TUIC);
static const QString Uuid = QStringLiteral("uuid");
static const QString Password = QStringLiteral("password");

static QString fieldName(const QLabel *label)
{
    // KDE inserts accelerators into the labels at run time.
    const QString text = label->text().remove(QLatin1Char('&'));
    return text.endsWith(QLatin1Char(':')) ? text.chopped(1) : text;
}

TuicBlock::TuicBlock(const QString &congestionList, const QString &relayList, QWidget *parent)
    : PnvBlock(Service, parent)
    , m_congestion(new QComboBox(this))
    , m_relay(new QComboBox(this))
    , m_zeroRtt(new QCheckBox(i18nc("@option:check", "0-RTT handshake"), this))
    , m_zeroRttWarning(new QLabel(this))
    , m_heartbeat(new QLineEdit(this))
{
    m_congestion->setObjectName(QStringLiteral("congestionControl"));
    m_relay->setObjectName(QStringLiteral("udpRelayMode"));
    m_zeroRtt->setObjectName(QStringLiteral("zeroRtt"));
    m_zeroRttWarning->setObjectName(QStringLiteral("zeroRttWarning"));
    m_heartbeat->setObjectName(QStringLiteral("heartbeat"));
    loadList(congestionList, "congestion-control/");
    loadList(relayList, "udp-relay-mode/");
    PnvChoice::fill(m_congestion, listEntries("congestion-control/"));
    PnvChoice::fill(m_relay, listEntries("udp-relay-mode/"));
    m_zeroRttWarning->setText(i18nc("@info", "Data sent in the first round trip can be replayed by anyone who records "
                                             "it: turn this on only if the server's applications tolerate that."));
    m_zeroRttWarning->setWordWrap(true);
    m_heartbeat->setPlaceholderText(i18nc("@info:placeholder", "Seconds; the core's default when empty"));

    auto *form = new QFormLayout(this);
    for (const auto &[text, field] : {std::pair<QString, QWidget *>{i18nc("@label:listbox", "Congestion control:"), m_congestion},
                                      {i18nc("@label:listbox", "UDP relay mode:"), m_relay},
                                      {i18nc("@label:textbox", "Heartbeat:"), m_heartbeat}}) {
        QLabel *label = pnvBuddyLabel(text, field);
        form->addRow(label, field);
        m_labels.append(label);
    }
    form->addRow(m_zeroRtt);
    form->addRow(m_zeroRttWarning);
    auto *problems = new QLabel(this);
    problems->setObjectName(QStringLiteral("problems"));
    form->addRow(problems);

    connect(m_congestion, &QComboBox::currentIndexChanged, this, &TuicBlock::fieldChanged);
    connect(m_relay, &QComboBox::currentIndexChanged, this, &TuicBlock::fieldChanged);
    connect(m_heartbeat, &QLineEdit::textChanged, this, &TuicBlock::fieldChanged);
    connect(m_zeroRtt, &QCheckBox::toggled, this, [this](bool on) {
        m_zeroRttWarning->setVisible(on);
        fieldChanged();
    });
    m_zeroRttWarning->hide();
    setProblemLabel(problems);
}

void TuicBlock::load(const NMStringMap &data)
{
    PnvChoice::select(m_congestion, data.value(QStringLiteral("congestion-control")));
    PnvChoice::select(m_relay, data.value(QStringLiteral("udp-relay-mode")));
    m_zeroRtt->setChecked(data.value(QStringLiteral("zero-rtt")) == QLatin1String("yes"));
    m_heartbeat->setText(data.value(QStringLiteral("heartbeat")));
}

void TuicBlock::write(NMStringMap &data) const
{
    data.insert(QStringLiteral("congestion-control"), m_congestion->currentData().toString());
    data.insert(QStringLiteral("udp-relay-mode"), m_relay->currentData().toString());
    data.insert(QStringLiteral("zero-rtt"), m_zeroRtt->isChecked() ? QStringLiteral("yes") : QStringLiteral("no"));
    if (m_heartbeat->text().isEmpty())
        data.remove(QStringLiteral("heartbeat"));
    else
        data.insert(QStringLiteral("heartbeat"), m_heartbeat->text());
}

QList<PnvBlock::Field> TuicBlock::fields() const
{
    return {{QStringLiteral("congestion-control"), fieldName(m_labels[0])},
            {QStringLiteral("udp-relay-mode"), fieldName(m_labels[1])},
            {QStringLiteral("heartbeat"), fieldName(m_labels[2])},
            {QStringLiteral("zero-rtt"), m_zeroRtt->text().remove(QLatin1Char('&'))}};
}

TuicWidget::TuicWidget(const NetworkManager::VpnSetting::Ptr &setting, QWidget *parent, const QString &dataDir)
    : PnvEditorWidget(Service, setting, parent)
{
    PasswordField *uuid = secretField(Uuid, false);
    PasswordField *password = secretField(Password, true);
    auto *tls = new PnvTlsBlock(Service);
    // The daemon takes h3 for an empty ALPN (design.md, "Decided for 0.2.0").
    tls->findChild<QLineEdit *>(QStringLiteral("alpn"))->setPlaceholderText(QStringLiteral("h3"));
    addGroup(i18nc("@title:group", "Server"), {new PnvServerBlock(Service, PnvServerBlock::SinglePort)});
    addGroup(i18nc("@title:group", "Authentication"),
             {authBlock(i18nc("@label:textbox", "UUID:"), Uuid, uuid),
              authBlock(i18nc("@label:textbox", "Password:"), Password, password)});
    addGroup(i18nc("@title:group", "TLS"), {tls});
    addGroup(QStringLiteral("TUIC"), {new TuicBlock(dataDir + QStringLiteral("/tuic-congestion-control.list"),
                                                    dataDir + QStringLiteral("/tuic-udp-relay-mode.list"))});
    addGroup(i18nc("@title:group", "Protection"), {new PnvProtectionBlock(Service)});
    addGroup(i18nc("@title:group", "Routing"), {new PnvRoutingBlock(Service)});
    addGroup(i18nc("@title:group", "Advanced"), {new PnvAdvancedBlock(Service, dataDir + QStringLiteral("/tuic-extra.list"))});
    addImport({{"extra/", dataDir + QStringLiteral("/tuic-extra.list")},
               {"congestion-control/", dataDir + QStringLiteral("/tuic-congestion-control.list")},
               {"udp-relay-mode/", dataDir + QStringLiteral("/tuic-udp-relay-mode.list")}});
    finish(setting);
}

QList<PnvPromptSecret> tuicPromptSecrets()
{
    return {{Uuid, i18nc("@label:textbox", "UUID:"), {}}, {Password, i18nc("@label:textbox", "Password:"), {}}};
}
