// SPDX-License-Identifier: MIT
// System Settings → VPN Subscriptions (9.20): the updater's subscriptions over the session bus (io.github.alldevic.
// PlasmaNmVpn, which D-Bus starts when needed). Provider text is shown as plain text only; links with their domain.
#pragma once

#include <KCModule>
#include <QJsonObject>

class KMessageWidget;
class QCheckBox;
class QComboBox;
class QLabel;
class QLineEdit;
class QListWidget;
class QPushButton;
class QStackedWidget;
class QToolButton;
class QTreeWidget;
class QWidget;

class PnvSubscriptionsKcm : public KCModule
{
    Q_OBJECT
public:
    // args: an address to add, from an editor's import field.
    PnvSubscriptionsKcm(QObject *parent, const KPluginMetaData &data, const QVariantList &args);
    void load() override;

    // What the buttons do, without their dialogs: for the offscreen driver.
    Q_INVOKABLE void removeSubscription(bool withConnections);
    Q_INVOKABLE bool importResponse(const QString &body);
    Q_INVOKABLE QString state();

public Q_SLOTS:
    void refresh();

private:
    QString current() const;
    void showDetails();
    void add();
    void saveDefaults();
    void applyServers();
    void filter();

    QListWidget *m_list;
    QLineEdit *m_url, *m_dns, *m_filter;
    QLabel *m_problem, *m_status, *m_empty, *m_links, *m_other, *m_routingNote, *m_usable, *m_notices, *m_autoNote,
        *m_startNote;
    KMessageWidget *m_result, *m_announce, *m_insecure;
    QToolButton *m_update;
    QStackedWidget *m_pages;
    QComboBox *m_routing, *m_start;
    QListWidget *m_lists;
    QCheckBox *m_killSwitch, *m_allowLan, *m_lanDiscovery, *m_privateDirect, *m_proxiedUdp, *m_ipv6, *m_hwid, *m_auto,
        *m_switch;
    QTreeWidget *m_servers;
    QToolButton *m_autoHelp;
    QWidget *m_details;
    QList<QWidget *> m_controls;
    QJsonObject m_selected;
    bool m_filling = false;
};
