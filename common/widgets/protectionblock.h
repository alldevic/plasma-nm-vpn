// SPDX-License-Identifier: MIT
#pragma once

#include "block.h"

class QCheckBox;
class QLineEdit;

namespace Ui
{
class ProtectionBlock;
}

// "Protection": kill-switch (default no), allow-lan (default yes), lan-discovery and private-direct (default no), and
// for the proxies ipv6 (default no, 8.8).
// The editor cannot see never-default, so the hint next to the kill switch is always shown (design.md, "Leak
// protection").
class PNV_WIDGETS_EXPORT PnvProtectionBlock : public PnvBlock
{
    Q_OBJECT
public:
    explicit PnvProtectionBlock(const QString &service, QWidget *parent = nullptr);
    ~PnvProtectionBlock() override;

    void load(const NMStringMap &data) override;
    void write(NMStringMap &data) const override;

    // For editors that can tell from their own fields that the tunnel is not a default-route tunnel (AmneziaWG
    // allowed-ips): the checkbox is disabled with the reason shown and keeps its value. An empty reason enables it.
    void setKillSwitchDisabled(const QString &reason);

protected:
    QList<Field> fields() const override;

private:
    void updateAllowLan();

    std::unique_ptr<Ui::ProtectionBlock> ui;
    QCheckBox *m_lanDiscovery, *m_privateDirect;
    bool m_ipv6 = false;
};

// dns: the servers asked while all traffic goes through the VPN, on the Routing page (0.6.1).
class PNV_WIDGETS_EXPORT PnvDnsBlock : public PnvBlock
{
    Q_OBJECT
public:
    explicit PnvDnsBlock(const QString &service, QWidget *parent = nullptr);

    void load(const NMStringMap &data) override;
    void write(NMStringMap &data) const override;

protected:
    QList<Field> fields() const override;

private:
    QLabel *m_label;
    QLineEdit *m_dns;
};
