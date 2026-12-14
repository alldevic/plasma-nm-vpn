// SPDX-License-Identifier: MIT
#include "protectionblock.h"

#include <QToolButton>

#include "formstyle.h"
#include "pnv-profile.h"
#include "ui_protectionblock.h"
#include "util.h"

static const QString KillSwitch = QStringLiteral("kill-switch");
static const QString AllowLan = QStringLiteral("allow-lan");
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
    connect(ui->allowLan, &QCheckBox::toggled, this, &PnvProtectionBlock::fieldChanged);
    connect(ui->ipv6, &QCheckBox::toggled, this, &PnvProtectionBlock::fieldChanged);
    connect(ui->dns, &QLineEdit::textChanged, this, &PnvProtectionBlock::fieldChanged);
    updateAllowLan();
    setProblemLabel(ui->problems);
}

PnvProtectionBlock::~PnvProtectionBlock() = default;

void PnvProtectionBlock::load(const NMStringMap &data)
{
    ui->killSwitch->setChecked(data.value(KillSwitch) == QLatin1String("yes"));
    ui->allowLan->setChecked(data.value(AllowLan) != QLatin1String("no"));
    ui->dns->setText(data.value(Dns));
    ui->ipv6->setChecked(data.value(Ipv6) == QLatin1String("yes"));
}

void PnvProtectionBlock::write(NMStringMap &data) const
{
    pnvSetBool(data, KillSwitch, ui->killSwitch->isChecked());
    pnvSetBool(data, AllowLan, ui->allowLan->isChecked());
    pnvSet(data, Dns, ui->dns->text());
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
}

QList<PnvBlock::Field> PnvProtectionBlock::fields() const
{
    QList<Field> fields{{KillSwitch, ui->killSwitch->text().remove(QLatin1Char('&'))},
                        {AllowLan, ui->allowLan->text().remove(QLatin1Char('&'))},
                        {Dns, pnvLabel(ui->dnsLabel)}};
    if (m_ipv6)
        fields.append({Ipv6, ui->ipv6->text().remove(QLatin1Char('&'))});
    return fields;
}
