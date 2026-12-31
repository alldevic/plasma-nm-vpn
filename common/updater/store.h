// SPDX-License-Identifier: MIT
// The updater's state (9.18): $XDG_STATE_HOME/plasma-nm-vpn/subscriptions.json, 0600. The subscription URL is a
// secret: it lives here only, is never logged and never goes on a connection. The HWID is random per subscription and
// stays across reinstalls, until the user resets it.
#pragma once

#include <QJsonArray>
#include <QJsonObject>
#include <QList>
#include <QString>

struct PnvSubscriptionState {
    QString id;
    QString url;
    bool hwid = false;
    QString hwidId;
    // The last fetch and the last that worked (seconds since the epoch), its result and the failures since.
    qint64 lastFetch = 0, lastSuccess = 0;
    QString lastError;
    int failures = 0;
    // Told already: that it expires soon, and the level its traffic reached (0.10.0).
    bool expiryNotified = false;
    int trafficNotified = 0;
    // From the provider's headers, cleaned by the parser.
    QString title, announce, support, webPage;
    QStringList otherUrls; // URL-changing headers: shown, never followed
    qint64 upload = 0, download = 0, total = 0, expire = 0;
    int updateHours = 0;
    bool routingIgnored = false;
    // The last servers ([{identity, remark, service, data, secrets}]) and the skipped ones ([{reason, what, remark}]).
    QJsonArray servers, skipped;
    // The merge (9.19): the defaults of new connections (the keys of the module's saveDefaults()); the
    // servers the user chose; per chosen server its connection ({uuid, written, missing, remark, service}); the ones
    // the user deleted or detached, kept so; those new since the user last chose; every one seen; what an update held
    // back ([{uuid, key}]).
    QJsonObject defaults, managed;
    QStringList chosen, tombstones, fresh, known;
    QStringList refused; // not saved: the connections NM did not let the current call change
    QJsonArray notices;
    // The last measurement per server (11.15): {identity: {ms | error, at, through}}; a new server list drops it.
    QJsonObject measured;
    // The last successful connection per server (11.16): {identity: seconds since the epoch}.
    QJsonObject successes;
    // The automatic choice (11.17): on, its "(auto)" connection and the server it holds, the last round.
    bool autoChoice = false;
    QString autoUuid, autoIdentity, autoService, autoSecrets; // autoSecrets: the fingerprint of those last written
    qint64 autoAt = 0;
    // After a failure the next chosen server is connected to without asking (0.8.0).
    bool switchServer = false;
    // The VPN at system start (0.6.1): a server's identity or "auto", and the connection last placed into the base
    // connections' secondaries, which the updater alone takes out again.
    QString start, startUuid;
};

// The networks and the VPN (0.9.0): the VPN at start when it is a connection of the user's own, not a subscription's,
// with the one placed for it, as start and startUuid above; and the networks where no VPN comes up by itself.
struct PnvNetworkState {
    QString start, startUuid;
    QStringList without;
};

class PnvSubscriptionStore
{
public:
    static QString path();
    // The User-Agents each fetch asks with, as panels pick the format by it: ours (share links), sing-box (its
    // JSON), clash.meta (Mihomo YAML).
    static QStringList agents();
    static QString agentHeader(const QString &preset);

    bool load(QString *error = nullptr);
    bool save(QString *error = nullptr) const;

    QList<PnvSubscriptionState> &all();
    PnvNetworkState &networks();
    PnvSubscriptionState *find(const QString &id);
    PnvSubscriptionState &add(const QString &url);
    bool remove(const QString &id);
    static QString newHwid();

private:
    QList<PnvSubscriptionState> m_items;
    PnvNetworkState m_networks;
};
