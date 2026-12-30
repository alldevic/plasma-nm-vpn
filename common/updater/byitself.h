// SPDX-License-Identifier: MIT
// The networks and the VPN (0.9.0, design.md, "Decided for 0.9.0"): which VPN came up by itself, as NetworkManager does not
// tell it from one the user connected; and where one that did is disconnected again.
#pragma once

#include <NetworkManagerQt/ActiveConnection>
#include <QHash>
#include <QObject>
#include <QSet>
#include <QTimer>

#include "startvpn.h"

class PnvByItself : public QObject
{
    Q_OBJECT
public:
    explicit PnvByItself(QObject *parent = nullptr);

    // The updater is about to connect it, not the user; not after all.
    void expect(const QString &uuid);
    void unexpect(const QString &uuid);
    bool cameUp(const QString &uuid) const;
    QStringList all() const;
    // One the user had connected, gone with its network: theirs still when it is up again.
    void lost(const QString &uuid);
    QString lost() const;
    // The networks that are up.
    static QList<PnvBase> networks();
    // Of a protocol of ours.
    static bool ours(const NetworkManager::Connection::Ptr &c);

Q_SIGNALS:
    // The networks that lead to the internet are others than before, once they have settled; those that came up. After a
    // login this begins with those up already.
    void networksChanged(const QStringList &appeared);

private:
    void watch(const NetworkManager::ActiveConnection::Ptr &ac);
    void remember();

    QHash<QString, QString> m_up; // uuid → the active connection that came up by itself
    QSet<QString> m_expected;
    QString m_lost;
    QTimer m_settle;
    QStringList m_networks;
};
