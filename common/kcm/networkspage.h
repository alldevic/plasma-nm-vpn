// SPDX-License-Identifier: MIT
// System Settings → VPN → Networks (0.9.0): the VPN that connects by itself, and the networks without it. Every change is
// the updater's at once.
#pragma once

#include <QJsonObject>
#include <QWidget>

class QComboBox;
class QLabel;
class QTreeWidget;

class PnvNetworksPage : public QWidget
{
    Q_OBJECT
public:
    explicit PnvNetworksPage(QWidget *parent = nullptr);
    void refresh();
    // For the offscreen driver.
    QJsonObject state() const;

private:
    void change(const QString &method, const QVariantList &args);

    QComboBox *m_start;
    QLabel *m_login, *m_refused, *m_error;
    QTreeWidget *m_networks;
    bool m_filling = false;
};
