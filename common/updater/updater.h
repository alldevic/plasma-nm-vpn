// SPDX-License-Identifier: MIT
// The user's subscriptions on the session bus (9.8, 9.18): io.github.alldevic.PlasmaNmVpn at /Subscriptions, for the
// System Settings module (9.20). Fetches go through plasma-nm-vpn-fetch; the state is the user's own file.
#pragma once

#include <NetworkManagerQt/ActiveConnection>
#include <QDBusContext>
#include <QObject>
#include <QSet>
#include <QTimer>

#include <functional>

#include "fetchclient.h"
#include "nmconnections.h"
#include "store.h"

class PnvUpdater : public QObject, protected QDBusContext
{
    Q_OBJECT
    Q_CLASSINFO("D-Bus Interface", "io.github.alldevic.PlasmaNmVpn.Subscriptions")
public:
    explicit PnvUpdater(QObject *parent = nullptr);

    // A connection came up or failed (the notifier, 11.16): the server's last success, the offer of the next one.
    void connectionUp(const QString &uuid);
    void connectionDown(const QString &uuid);
    void connectionFailed(const QString &uuid, const QString &name, bool serverSide);

public Q_SLOTS:
    // The package's version: the module talks only to an updater of its own release (10.1).
    Q_SCRIPTABLE QString Version();
    // A new subscription by its https:// URL; its id, and its first fetch starts.
    Q_SCRIPTABLE QString Add(const QString &url, bool hwid);
    // withConnections: the connections it made go too; otherwise they stay as plain ones.
    Q_SCRIPTABLE void Remove(const QString &id, bool withConnections);
    Q_SCRIPTABLE void Update(const QString &id);
    // Every subscription without its URL: JSON, for the module.
    Q_SCRIPTABLE QString List();
    // A subscription's servers and the skipped ones: JSON without secrets.
    Q_SCRIPTABLE QString Servers(const QString &id);
    // A response the user saved, when the panel is blocked directly and no VPN is up (once).
    Q_SCRIPTABLE void ImportResponse(const QString &id, const QString &body);
    Q_SCRIPTABLE void SetHwid(const QString &id, bool on);
    Q_SCRIPTABLE void ResetHwid(const QString &id);
    // The servers that become connections (9.19), by identity (a JSON array); applied at once from the last fetch.
    Q_SCRIPTABLE void SetChosen(const QString &id, const QString &identities);
    // The settings the subscription's connections share, new ones too: {routing, lists, kill-switch, allow-lan,
    // lan-discovery, private-direct, proxied-udp, run-apps, ipv6, dns} as JSON. A connection keeps a value set in it alone.
    // What was done: JSON {connections: how many there are, refused: [names NM did not let change]}.
    Q_SCRIPTABLE QString SetDefaults(const QString &id, const QString &defaults);
    // One of them, by the key Servers() names in "overrides", back to the shared value in every connection (0.8.1).
    Q_SCRIPTABLE QString UseShared(const QString &id, const QString &key);
    // The connections that are up with settings from before a change ("outdated" in Servers()), connected again.
    Q_SCRIPTABLE void Reconnect(const QString &id);
    // For the editors, which see only the vpn setting: the subscription managing a connection to this server, as
    // JSON {id, title}, or empty; and Detach, which leaves the connection as a plain one, never managed again.
    Q_SCRIPTABLE QString ManagedBy(const QString &service, const QString &server, const QString &port);
    Q_SCRIPTABLE void Detach(const QString &service, const QString &server, const QString &port);
    // Latency on demand (10.22): each server of the subscription measured once, in parallel; Servers() gives the
    // results ({ms} or {error}, {measuring} meanwhile) until the next fetch, and Changed says when they are in.
    Q_SCRIPTABLE void Measure(const QString &id);
    // The automatic choice (11.17): on makes the subscription's "(auto)" connection from its best checked server,
    // whose server the updater then rewrites; off removes that connection (the module asks first).
    Q_SCRIPTABLE void SetAuto(const QString &id, bool on);
    // After a failure (0.8.0): on connects to the next chosen server without asking, off only offers it.
    Q_SCRIPTABLE void SetSwitch(const QString &id, bool on);
    // The VPN at system start (0.6.1): server, a chosen server's identity or "auto", empty for none; one subscription
    // at a time has it. List() gives "start" and the base connections NM refused to change, "start-refused".
    Q_SCRIPTABLE void SetStart(const QString &id, const QString &server);
    // One link, a client config, an AmneziaWG .conf or a vpn:// key into a plain connection of the user's (0.6.2),
    // for a device without the editors: parsed as the editors parse it, named name (empty: the link's own), with the
    // defaults of SetDefaults (empty: as a new profile), its secrets stored with it. JSON {uuid, name, service,
    // exists, warnings}, exists when a connection to the same server is there already; or {error, detail}.
    Q_SCRIPTABLE QString ImportLink(const QString &text, const QString &name, const QString &defaults);

Q_SIGNALS:
    Q_SCRIPTABLE void Changed(const QString &id);

private:
    PnvSubscriptionState *subscription(const QString &id);
    void fetch(const QString &id);
    // answers: one per format, in agents()' order.
    void fetched(const QString &id, bool first, const QList<PnvFetchAnswer> &answers);
    void tick();
    void save();

    void merge(PnvSubscriptionState &s, bool first);
    // Runs a change of the shared settings; notes the active connections it changed; the calls' JSON.
    QString share(PnvSubscriptionState &s, const std::function<void()> &change);
    QHash<QString, QString> m_outdated; // uuid → the active connection that began before its profile changed
    // Those of the subscription still up.
    QList<NetworkManager::ActiveConnection::Ptr> outdated(const PnvSubscriptionState &s) const;
    // Once NM is done with the previous one.
    void connectAgain(const QString &uuid, int tries);
    // The subscription and identity managing a connection to this server.
    bool managing(const QString &service, const QString &server, const QString &port, QString *id, QString *identity);

    PnvSubscriptionStore m_store;
    PnvNmConnections m_nm;
    QTimer m_timer;
    QSet<QString> m_running;
    // Latency (10.22): per subscription, per server identity; the probes waiting and running.
    QHash<QString, QHash<QString, QJsonObject>> m_latency;
    struct Probe {
        QString id, identity, program;
        QByteArray input;
        bool through = false; /* through a session of the user's, by the fetch service (11.15) */
    };
    QList<Probe> m_probes;
    int m_probing = 0;
    void measure(const QString &id, const QStringList &only, bool through);
    void probeNext();
    void probeThrough(const Probe &p);
    QHash<QString, qint64> m_offered; // uuid → when it was last offered another server
    // rewriteTo: the server the "(auto)" connection is rewritten to before it is activated.
    void offer(const QString &failed, const QString &name, const QString &candidate, const QString &remark,
               bool clearFirst, const QString &subscription = {}, const QString &rewriteTo = {});
    QSet<QString> m_autoRounds; // the subscriptions whose round of probes is running
    void autoRound(PnvSubscriptionState &s);
    void autoChoose(const QString &id);
    bool autoWeaker(const PnvSubscriptionState &s);
    bool autoFailed(PnvSubscriptionState &s, const QString &name);
    QHash<QString, qint64> m_failed; // subscription id + identity → when it last failed, with the switch on
    QSet<QString> m_switching; // the failed connections whose next server is about to be connected to
    bool failedLately(const PnvSubscriptionState &s, const QString &identity) const;
    // The subscription and server whose connection this is, "(auto)" included.
    PnvSubscriptionState *ownerOf(const QString &uuid, QString *identity);
    // The connection of another chosen server that may stand in for this one; switching: without asking.
    QString nextConnection(const PnvSubscriptionState &s, const QString &identity, const QString &uuid, bool switching,
                           QString *remark, QString *server);
    bool offerNext(const QString &uuid, const QString &name);
    void switchServer(const QString &uuid, const QString &name);
    void probeDone(const Probe &p, const QJsonObject &out);
    QTimer m_startTimer; // after any change, the secondaries in step with the start choice
    QStringList m_startRefused;
    void placeAtStart();
};
