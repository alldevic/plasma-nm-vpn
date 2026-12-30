// SPDX-License-Identifier: MIT
// System Settings → VPN (9.20; until 0.9.0 VPN Subscriptions): the updater's subscriptions and networks over the session bus (io.github.alldevic.
// PlasmaNmVpn, which D-Bus starts when needed). Provider text is shown as plain text only; links with their domain.
#pragma once

#include <KCModule>
#include <QHash>
#include <QJsonObject>

class KMessageWidget;
class PnvCheckPage;
class PnvNetworksPage;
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
    void save() override;
    bool eventFilter(QObject *watched, QEvent *event) override;

    // What the buttons do, without their dialogs: for the offscreen driver.
    Q_INVOKABLE void removeSubscription(bool withConnections);
    Q_INVOKABLE bool importResponse(const QString &body);
    Q_INVOKABLE QString state();

public Q_SLOTS:
    void refresh();

private:
    QString current() const;
    QString idAt(int row) const;
    void showDetails();
    // The connections with a value of their own, and those up with the previous settings, from Servers().
    void showDiffering(const QJsonObject &servers);
    void fill(const QJsonObject &defaults);
    void add();
    void filter();
    // The shared settings as the form has them.
    QJsonObject shared() const;
    // Edits not applied yet; what depends on that.
    bool edited() const;
    void editedChanged();
    // Before the selected subscription changes: its edits applied or dropped; false: the user stays.
    bool settled();
    void forget();
    // What a change of the shared settings did, from the updater's answer.
    void showApplied(const QString &answer, const QString &error);
    // A form's row for the connections with another value of the setting.
    QWidget *overrideRow(const QString &key, QWidget *parent);

    PnvNetworksPage *m_networks;
    PnvCheckPage *m_check;
    QListWidget *m_list;
    QLineEdit *m_url, *m_dns, *m_filter;
    QLabel *m_problem, *m_status, *m_empty, *m_links, *m_other, *m_routingNote, *m_usable, *m_notices, *m_autoNote;
    KMessageWidget *m_result, *m_announce, *m_insecure, *m_applied, *m_outdated;
    QToolButton *m_update;
    QStackedWidget *m_pages;
    QComboBox *m_routing;
    QListWidget *m_lists;
    QCheckBox *m_killSwitch, *m_allowLan, *m_lanDiscovery, *m_privateDirect, *m_proxiedUdp, *m_runApps, *m_ipv6, *m_hwid, *m_auto,
        *m_switch;
    QTreeWidget *m_servers;
    QToolButton *m_autoHelp;
    QWidget *m_details;
    QList<QWidget *> m_controls;
    struct Override {
        QWidget *row;
        QLabel *text;
    };
    QHash<QString, Override> m_overrides; // by the setting's key
    QJsonObject m_selected;
    QJsonObject m_shared; // the shared settings as saved, in the form's terms
    QHash<QString, bool> m_ticks; // the servers checked or unchecked and not applied yet
    QString m_shown; // the subscription the form is filled with
    bool m_filling = false;
};
