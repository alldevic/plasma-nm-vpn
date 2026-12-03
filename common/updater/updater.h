// SPDX-License-Identifier: MIT
// The user's subscriptions on the session bus (9.8, 9.18): io.github.alldevic.PlasmaNmVpn at /Subscriptions, for the
// System Settings module (9.20). Fetches go through plasma-nm-vpn-fetch; the state is the user's own file.
#pragma once

#include <QDBusContext>
#include <QObject>
#include <QSet>
#include <QTimer>

#include "fetchclient.h"
#include "store.h"

class PnvUpdater : public QObject, protected QDBusContext
{
    Q_OBJECT
    Q_CLASSINFO("D-Bus Interface", "io.github.alldevic.PlasmaNmVpn.Subscriptions")
public:
    explicit PnvUpdater(QObject *parent = nullptr);

public Q_SLOTS:
    // A new subscription by its https:// URL; its id, and its first fetch starts. agent: a preset name.
    Q_SCRIPTABLE QString Add(const QString &url, const QString &agent, bool hwid);
    Q_SCRIPTABLE void Remove(const QString &id);
    Q_SCRIPTABLE void Update(const QString &id);
    // Every subscription without its URL: JSON, for the module.
    Q_SCRIPTABLE QString List();
    // A subscription's servers and the skipped ones: JSON without secrets.
    Q_SCRIPTABLE QString Servers(const QString &id);
    // A response the user saved, when the panel is blocked directly and no VPN is up (once).
    Q_SCRIPTABLE void ImportResponse(const QString &id, const QString &body);
    Q_SCRIPTABLE void SetHwid(const QString &id, bool on);
    Q_SCRIPTABLE void ResetHwid(const QString &id);
    Q_SCRIPTABLE void SetAgent(const QString &id, const QString &agent);

Q_SIGNALS:
    Q_SCRIPTABLE void Changed(const QString &id);

private:
    PnvSubscriptionState *subscription(const QString &id);
    void fetch(const QString &id);
    void fetched(const QString &id, bool first, const PnvFetchAnswer &answer);
    void tick();
    void save();

    PnvSubscriptionStore m_store;
    QTimer m_timer;
    QSet<QString> m_running;
};
