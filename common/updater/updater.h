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

#include "byitself.h"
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
    void connectionLost(const QString &uuid);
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
    // The VPN that comes up with a network, at system start too (0.6.1): server, a chosen server's identity or "auto";
    // with an empty id a connection of the user's own by its UUID (0.9.0); empty for none. One connection has it.
    // List() gives "start" and the base connections NM refused to change, "start-refused".
    Q_SCRIPTABLE void SetStart(const QString &id, const QString &server);
    // The networks and the VPN (0.9.0): JSON {start: {id, server}, connections: [{id, server, uuid, name, login}],
    // networks: [{uuid, name, type, active, without, refused}]}; login: its password is not there before the login,
    // so the updater itself brings it up after it, as in a network NM refused to change.
    Q_SCRIPTABLE QString Networks();
    // A network where no VPN comes up by itself, or one where it does again.
    Q_SCRIPTABLE void SetNetwork(const QString &uuid, bool without);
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
    bool warn(PnvSubscriptionState &s);
    void save();

    void merge(PnvSubscriptionState &s, bool first);
    // Runs a change of the shared settings; notes the active connections it changed; the calls' JSON.
    QString share(PnvSubscriptionState &s, const std::function<void()> &change);
    QHash<QString, QString> m_outdated; // uuid → the active connection that began before its profile changed
    // Those of the subscription still up.
    QList<NetworkManager::ActiveConnection::Ptr> outdated(const PnvSubscriptionState &s) const;
    // Once NM is done with the previous one.
    void connectAgain(const QString &uuid, bool byItself, int tries);
    // byItself: not the user's own doing (PnvByItself). False: there is no such connection.
    bool activate(const QString &uuid, bool byItself, bool serverSide);
    static QStringList connectionsOf(const PnvSubscriptionState &s);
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
    QMap<QString, QString> m_startRefused; // the networks NM did not let us change: UUID → name
    void placeAtStart();
    PnvByItself m_byItself;
    QSet<QString> m_newNetworks; // added since the updater began, and not up yet
    QSet<QString> m_appeared; // came up, and not joined yet
    // The connection chosen to come up with the networks.
    QString startConnection();
    // The VPN that came up by itself goes where every network is one without it, and so does the kill switch's block it
    // left when NM took it down with the previous network.
    void leaveNetworks();
    // A secondary must go down with its network: NM refuses to start one that is up, and fails the network (0.9.0). False
    // while it may not be one: its profile cannot be changed, or it is up as it was before.
    bool madeSecondary(const NetworkManager::Connection::Ptr &c);
    QString m_persistentUp; // its active connection, begun before its profile changed
    // The VPN brought up where NetworkManager does not do it: its password waits for the login, the network is new and
    // came up before the VPN was in its secondaries, or NM refused to change it. Or the user's own, gone with the previous
    // network, again.
    void joinNetworks(int tries = 15);
};
