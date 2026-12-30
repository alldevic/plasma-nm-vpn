// SPDX-License-Identifier: MIT
// The notifier of degraded states (9.4): the banner of each VPN connection of ours, once per connection and line
// while it lasts; a line it knows is shown translated.
#pragma once

#include <NetworkManagerQt/ActiveConnection>
#include <QObject>
#include <QSet>

class PnvNotifier : public QObject
{
    Q_OBJECT
public:
    explicit PnvNotifier(QObject *parent = nullptr);

Q_SIGNALS:
    // A VPN connection of ours came up, or failed without the user's own disconnect (11.16).
    void connectionUp(const QString &uuid);
    // It ended, by the user or not.
    void connectionDown(const QString &uuid);
    // NM took it down with its network: a connection that does not outlive one (PnvUpdater::placeAtStart).
    void connectionLost(const QString &uuid);
    // serverSide: another server may do better; not so when the network, the password or the connection itself went.
    void connectionFailed(const QString &uuid, const QString &name, bool serverSide);

private:
    void watch(const NetworkManager::ActiveConnection::Ptr &connection);
    void banner(const QString &uuid, const QString &name, const QString &text);

    QSet<QString> m_shown; // uuid + '\n' + line
};
