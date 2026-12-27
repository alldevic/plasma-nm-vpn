// SPDX-License-Identifier: MIT
#include "protectionblock.h"

#include <KLocalizedString>
#include <QCheckBox>
#include <QFormLayout>
#include <QLineEdit>
#include <QToolButton>

#include "formstyle.h"
#include "pnv-profile.h"
#include "ui_protectionblock.h"
#include "util.h"

static const QString KillSwitch = QStringLiteral("kill-switch");
static const QString AllowLan = QStringLiteral("allow-lan");
static const QString LanDiscovery = QStringLiteral("lan-discovery");
static const QString Dns = QStringLiteral("dns");
static const QString Ipv6 = QStringLiteral("ipv6");

PnvProtectionBlock::PnvProtectionBlock(const QString &service, QWidget *parent)
    : PnvBlock(service, parent)
    , ui(std::make_unique<Ui::ProtectionBlock>())
{
    ui->setupUi(this);
    ui->killSwitchReason->setTextFormat(Qt::PlainText);
    ui->killSwitchReason->hide();
    ui->allowLan->setChecked(true);
    // It depends on the kill switch, so it sits under it (0.6.1).
    int row = -1;
    QFormLayout::ItemRole role;
    ui->form->getWidgetPosition(ui->allowLan, &row, &role);
    delete ui->form->takeRow(row).fieldItem;
    ui->form->insertRow(row, static_cast<QWidget *>(nullptr), pnvIndented(ui->allowLan));
    // And this one on both (0.8.0).
    m_lanDiscovery = new QCheckBox(i18nc("@option:check", "Find computers and devices by name (mDNS)"), this);
    m_lanDiscovery->setObjectName(QStringLiteral("lanDiscovery"));
    auto *discoveryHelp = pnvHelpButton(QStringLiteral("lanDiscoveryHelp"),
                                        i18nc("@info", "This computer finds others by names such as computer.local, and printers and TVs; others on "
                                              "the same network see its name. Without it the kill switch blocks these requests."),
                                        this);
    ui->form->insertRow(row + 1, static_cast<QWidget *>(nullptr),
                        pnvIndented(pnvIndented(pnvRow({m_lanDiscovery, discoveryHelp}, this))));
    // The proxies opt in (8.5); AmneziaWG carries IPv6 when its own fields have IPv6 entries.
    m_ipv6 = service != QLatin1String(PNV_SERVICE_AMNEZIAWG);
    // The kill switch's limit is a warning, so shown; the IPv6 advice behind a help button (12.16, 12.18).
    QToolButton *ipv6Help = pnvHintToHelp(ui->form, ui->ipv6Hint, ui->ipv6);
    ui->ipv6->setVisible(m_ipv6);
    ipv6Help->setVisible(m_ipv6);
    connect(ui->killSwitch, &QCheckBox::toggled, this, [this] {
        updateAllowLan();
        fieldChanged();
    });
    connect(ui->allowLan, &QCheckBox::toggled, this, [this] {
        updateAllowLan();
        fieldChanged();
    });
    connect(m_lanDiscovery, &QCheckBox::toggled, this, &PnvProtectionBlock::fieldChanged);
    connect(ui->ipv6, &QCheckBox::toggled, this, &PnvProtectionBlock::fieldChanged);
    updateAllowLan();
    setProblemLabel(ui->problems);
}

PnvProtectionBlock::~PnvProtectionBlock() = default;

void PnvProtectionBlock::load(const NMStringMap &data)
{
    ui->killSwitch->setChecked(data.value(KillSwitch) == QLatin1String("yes"));
    ui->allowLan->setChecked(data.value(AllowLan) != QLatin1String("no"));
    m_lanDiscovery->setChecked(data.value(LanDiscovery) == QLatin1String("yes"));
    ui->ipv6->setChecked(data.value(Ipv6) == QLatin1String("yes"));
}

void PnvProtectionBlock::write(NMStringMap &data) const
{
    pnvSetBool(data, KillSwitch, ui->killSwitch->isChecked());
    pnvSetBool(data, AllowLan, ui->allowLan->isChecked());
    // Left out when off: the profile then needs no schema 9.
    if (m_lanDiscovery->isChecked())
        data.insert(LanDiscovery, QStringLiteral("yes"));
    else
        data.remove(LanDiscovery);
    // Left out when off: the profile then needs no schema 2 and stays readable by the 0.1.0 daemon (8.5).
    if (m_ipv6 && ui->ipv6->isChecked())
        data.insert(Ipv6, QStringLiteral("yes"));
    else
        data.remove(Ipv6);
}

void PnvProtectionBlock::setKillSwitchDisabled(const QString &reason)
{
    ui->killSwitch->setEnabled(reason.isEmpty());
    ui->killSwitchReason->setText(reason);
    ui->killSwitchReason->setVisible(!reason.isEmpty());
    updateAllowLan();
}

void PnvProtectionBlock::updateAllowLan()
{
    ui->allowLan->setEnabled(ui->killSwitch->isEnabled() && ui->killSwitch->isChecked());
    m_lanDiscovery->setEnabled(ui->allowLan->isEnabled() && ui->allowLan->isChecked());
}

QList<PnvBlock::Field> PnvProtectionBlock::fields() const
{
    QList<Field> fields{{KillSwitch, ui->killSwitch->text().remove(QLatin1Char('&'))},
                        {AllowLan, ui->allowLan->text().remove(QLatin1Char('&'))},
                        {LanDiscovery, m_lanDiscovery->text().remove(QLatin1Char('&'))}};
    if (m_ipv6)
        fields.append({Ipv6, ui->ipv6->text().remove(QLatin1Char('&'))});
    return fields;
}

PnvDnsBlock::PnvDnsBlock(const QString &service, QWidget *parent)
    : PnvBlock(service, parent)
    , m_dns(new QLineEdit(this))
{
    m_dns->setObjectName(Dns);
    m_dns->setPlaceholderText(i18nc("@info:placeholder", "1.1.1.1, 9.9.9.9 when all traffic goes through the VPN"));
    m_label = new QLabel(i18nc("@label:textbox", "DNS servers:"), this);
    m_label->setObjectName(QStringLiteral("dnsLabel"));
    m_label->setBuddy(m_dns);
    auto *problems = new QLabel(this);
    problems->setObjectName(QStringLiteral("problems"));
    auto *form = new QFormLayout(this);
    form->addRow(m_label, m_dns);
    form->addRow(problems);
    connect(m_dns, &QLineEdit::textChanged, this, &PnvDnsBlock::fieldChanged);
    setProblemLabel(problems);
}

void PnvDnsBlock::load(const NMStringMap &data)
{
    m_dns->setText(data.value(Dns));
}

void PnvDnsBlock::write(NMStringMap &data) const
{
    pnvSet(data, Dns, m_dns->text());
}

QList<PnvBlock::Field> PnvDnsBlock::fields() const
{
    return {{Dns, pnvLabel(m_label)}};
}
