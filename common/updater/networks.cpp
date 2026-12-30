// SPDX-License-Identifier: MIT
// The updater's networks (0.6.1, 0.9.0): the VPN that comes up with them, and those without it.
#include "updater.h"

#include <KLocalizedString>
#include <KNotification>
#include <NetworkManagerQt/Connection>
#include <NetworkManagerQt/Manager>
#include <NetworkManagerQt/Settings>
#include <NetworkManagerQt/VpnSetting>
#include <QDBusConnection>
#include <QDBusConnectionInterface>
#include <QDBusPendingReply>
#include <QDBusReply>
#include <QDateTime>
#include <QJsonArray>
#include <QJsonDocument>
#include <QProcess>

#include <algorithm>

#include "guardstatus.h"

// Its connection: the server's own, or the "(auto)" one.
static QString connectionOf(const PnvSubscriptionState &s, const QString &server)
{
    if (server == QLatin1String("auto"))
        return s.autoChoice ? s.autoUuid : QString();
    return s.managed.value(server).toObject().value(QStringLiteral("uuid")).toString();
}

static bool needsLogin(const NetworkManager::Connection::Ptr &c)
{
    const auto vpn = !c ? nullptr : c->settings()->setting(NetworkManager::Setting::Vpn).staticCast<NetworkManager::VpnSetting>();
    return vpn && pnvNeedsLogin(vpn->data());
}

void PnvUpdater::SetStart(const QString &id, const QString &server)
{
    PnvSubscriptionState *s = id.isEmpty() ? nullptr : subscription(id);
    if (!id.isEmpty() && !s)
        return;
    if (!s && !server.isEmpty() && !PnvByItself::ours(NetworkManager::findConnectionByUuid(server))) {
        if (calledFromDBus())
            sendErrorReply(QStringLiteral("io.github.alldevic.PlasmaNmVpn.Error.NoSuch"), QStringLiteral("no such connection"));
        return;
    }
    for (PnvSubscriptionState &other : m_store.all())
        if (&other != s && !other.start.isEmpty()) {
            other.start.clear();
            Q_EMIT Changed(other.id);
        }
    m_store.networks().start = s ? QString() : server;
    if (s)
        s->start = server;
    save();
    Q_EMIT Changed(id);
}

void PnvUpdater::SetNetwork(const QString &uuid, bool without)
{
    QStringList &list = m_store.networks().without;
    if (uuid.isEmpty() || list.contains(uuid) == without)
        return;
    if (without)
        list << uuid;
    else
        list.removeAll(uuid);
    save();
    Q_EMIT Changed(QString());
}

QString PnvUpdater::Networks()
{
    QHash<QString, QPair<QString, QString>> managed; // a connection's UUID → the subscription and server it is for
    QJsonObject start{{QStringLiteral("id"), QString()}, {QStringLiteral("server"), m_store.networks().start}};
    for (const PnvSubscriptionState &s : m_store.all()) {
        for (auto it = s.managed.constBegin(); it != s.managed.constEnd(); ++it)
            managed.insert(connectionOf(s, it.key()), {s.id, it.key()});
        if (s.autoChoice)
            managed.insert(s.autoUuid, {s.id, QStringLiteral("auto")});
        if (!s.start.isEmpty())
            start = {{QStringLiteral("id"), s.id}, {QStringLiteral("server"), s.start}};
    }
    QStringList up;
    for (const NetworkManager::ActiveConnection::Ptr &ac : NetworkManager::activeConnections())
        up << ac->uuid();
    struct Network {
        bool active;
        QDateTime used;
        QJsonObject json;
    };
    QJsonArray connections;
    QList<Network> networks;
    for (const NetworkManager::Connection::Ptr &c : NetworkManager::listConnections()) {
        const NetworkManager::ConnectionSettings::Ptr settings = c->settings();
        if (PnvByItself::ours(c)) {
            const auto [id, server] = managed.value(c->uuid(), {QString(), c->uuid()});
            connections.append(QJsonObject{{QStringLiteral("id"), id},
                                           {QStringLiteral("server"), server},
                                           {QStringLiteral("uuid"), c->uuid()},
                                           {QStringLiteral("name"), c->name()},
                                           {QStringLiteral("login"), needsLogin(c)}});
        } else if (pnvStartSecondaries(settings->toMap(), {}, {})) {
            networks.append({up.contains(c->uuid()), settings->timestamp(),
                             QJsonObject{{QStringLiteral("uuid"), c->uuid()},
                                         {QStringLiteral("name"), c->name()},
                                         {QStringLiteral("type"), NetworkManager::ConnectionSettings::typeAsString(settings->connectionType())},
                                         {QStringLiteral("active"), up.contains(c->uuid())},
                                         {QStringLiteral("without"), m_store.networks().without.contains(c->uuid())},
                                         {QStringLiteral("refused"), m_startRefused.contains(c->uuid())}}});
        }
    }
    // Those in use first, then by when they last were.
    std::stable_sort(networks.begin(), networks.end(), [](const Network &a, const Network &b) {
        return a.active != b.active ? a.active : a.used > b.used;
    });
    QJsonArray list;
    for (const Network &n : std::as_const(networks))
        list.append(n.json);
    return QString::fromUtf8(QJsonDocument(QJsonObject{{QStringLiteral("start"), start},
                                                       {QStringLiteral("connections"), connections},
                                                       {QStringLiteral("networks"), list}})
                                 .toJson(QJsonDocument::Compact));
}

void PnvUpdater::placeAtStart()
{
    PnvNetworkState &own = m_store.networks();
    QSet<QString> ours;
    QString target;
    PnvSubscriptionState *holder = nullptr;
    bool changed = false;
    if (!own.startUuid.isEmpty())
        ours << own.startUuid;
    if (!own.start.isEmpty()) {
        const std::optional<bool> exists = m_nm.exists(own.start);
        if (!exists)
            return;
        if (*exists) {
            target = own.start;
        } else {
            own.start.clear();
            changed = true;
        }
    }
    for (PnvSubscriptionState &s : m_store.all()) {
        if (!s.startUuid.isEmpty())
            ours << s.startUuid;
        if (s.start.isEmpty() || !target.isEmpty())
            continue;
        const QString uuid = connectionOf(s, s.start);
        const std::optional<bool> exists = uuid.isEmpty() ? std::optional<bool>(false) : m_nm.exists(uuid);
        if (!exists)
            return;
        if (!*exists) {
            // Its server unchecked, its connection deleted: no VPN at start.
            s.start.clear();
            changed = true;
            continue;
        }
        target = uuid;
        holder = &s;
    }
    if (const NetworkManager::Connection::Ptr c = NetworkManager::findConnectionByUuid(target)) {
        // Where its password is kept may change.
        connect(c.data(), &NetworkManager::Connection::updated, &m_startTimer, qOverload<>(&QTimer::start), Qt::UniqueConnection);
        // Not a secondary: before the login it would fail, and the network with it (joinNetworks()).
        if (needsLogin(c) || !madeSecondary(c))
            target.clear();
    }
    QMap<QString, QString> refused;
    QSet<QString> secondaries;
    for (const NetworkManager::Connection::Ptr &c : target.isEmpty() && ours.isEmpty() ? NetworkManager::Connection::List() : NetworkManager::listConnections()) {
        const QDBusMessage get = QDBusMessage::createMethodCall(QStringLiteral("org.freedesktop.NetworkManager"), c->path(),
                                                                QStringLiteral("org.freedesktop.NetworkManager.Settings.Connection"),
                                                                QStringLiteral("GetSettings"));
        const QDBusReply<NMVariantMapMap> reply = QDBusConnection::systemBus().call(get, QDBus::Block, 10000);
        if (!reply.isValid())
            continue;
        NMVariantMapMap settings = reply.value();
        // Where the user wants none, the chosen one goes even if they had set it there.
        const bool without = own.without.contains(c->uuid());
        const std::optional<QStringList> next = pnvStartSecondaries(settings, without ? QString() : target,
                                                                    without && !target.isEmpty() ? ours + QSet<QString>{target} : ours);
        QVariantMap connection = settings.value(QStringLiteral("connection"));
        const QStringList was = connection.value(QStringLiteral("secondaries")).toStringList();
        if (!next || *next == was) {
            secondaries.unite(QSet<QString>(was.begin(), was.end()));
            continue;
        }
        // Unchanged otherwise, secrets left out: NM keeps the stored ones.
        connection.insert(QStringLiteral("secondaries"), *next);
        settings.insert(QStringLiteral("connection"), connection);
        QDBusPendingReply<> update = c->update(settings);
        update.waitForFinished();
        const QStringList &now = update.isError() ? was : *next;
        secondaries.unite(QSet<QString>(now.begin(), now.end()));
        if (update.isError()) {
            refused.insert(c->uuid(), connection.value(QStringLiteral("id")).toString());
            qWarning("the VPN at start not set on %s: %s", qPrintable(c->uuid()), qPrintable(update.error().message()));
        }
    }
    // The others outlive a change of network, as those the editors save; one placed before too.
    QSet<QString> others = ours;
    for (const PnvSubscriptionState &s : m_store.all())
        for (const QString &uuid : connectionsOf(s))
            others << uuid;
    for (const QString &uuid : others - secondaries)
        if (const NetworkManager::Connection::Ptr c = NetworkManager::findConnectionByUuid(uuid); PnvByItself::ours(c))
            m_nm.setPersistent(uuid, true);
    changed = changed || refused != m_startRefused;
    m_startRefused = refused;
    const auto placed = [&changed](QString &was, const QString &now) {
        changed = changed || was != now;
        was = now;
    };
    placed(own.startUuid, holder ? QString() : target);
    for (PnvSubscriptionState &s : m_store.all())
        placed(s.startUuid, &s == holder ? target : QString());
    joinNetworks();
    if (!changed)
        return;
    QString error;
    if (!m_store.save(&error))
        qWarning("cannot save the subscriptions: %s", qPrintable(error));
    Q_EMIT Changed(QString());
    for (const PnvSubscriptionState &s : m_store.all())
        Q_EMIT Changed(s.id);
}

bool PnvUpdater::madeSecondary(const NetworkManager::Connection::Ptr &c)
{
    const auto vpn = c->settings()->setting(NetworkManager::Setting::Vpn).staticCast<NetworkManager::VpnSetting>();
    if (vpn->persistent()) {
        for (const NetworkManager::ActiveConnection::Ptr &ac : NetworkManager::activeConnections())
            if (ac->uuid() == c->uuid())
                m_persistentUp = ac->path();
        if (!m_nm.setPersistent(c->uuid(), false))
            return false;
    }
    return m_persistentUp.isEmpty() || !NetworkManager::findActiveConnection(m_persistentUp);
}

void PnvUpdater::leaveNetworks()
{
    const QList<PnvBase> up = PnvByItself::networks();
    for (const QString &uuid : m_byItself.all()) {
        const NetworkManager::Connection::Ptr vpn = NetworkManager::findConnectionByUuid(uuid);
        if (!PnvByItself::ours(vpn) || !pnvLeftWithoutVpn(up, m_store.networks().without, uuid))
            continue;
        NetworkManager::ActiveConnection::Ptr active;
        for (const NetworkManager::ActiveConnection::Ptr &ac : NetworkManager::activeConnections())
            if (ac->uuid() == uuid && ac->state() <= NetworkManager::ActiveConnection::Activated)
                active = ac;
        bool block = false;
        for (const PnvGuardEntry &e : pnvReadGuardStatus(QStringLiteral("/run/plasma-nm-vpn/guard-status")))
            block = block || (e.uuid == uuid && e.reason == QLatin1String("network-change"));
        if (!active && !block)
            continue;
        QStringList names;
        for (const PnvBase &b : up)
            if (const NetworkManager::Connection::Ptr c = b.gateway ? NetworkManager::findConnectionByUuid(b.uuid) : nullptr)
                names << c->name().toHtmlEscaped();
        const QString name = vpn->name().toHtmlEscaped(), network = names.join(QStringLiteral("”, “"));
        const auto notify = [name, network](bool released) {
            KNotification::event(QStringLiteral("withoutVpn"), i18nc("@title", "VPN disconnected"),
                                 released ? i18nc("@info %1 a VPN connection's name, %2 a network's",
                                                  "“%1” had connected by itself, and “%2” is a network without the VPN.", name, network)
                                          : i18nc("@info %1 a VPN connection's name, %2 a network's",
                                                  "“%2” is a network without the VPN, but the kill switch of “%1” still blocks the traffic. "
                                                  "Clear it in the connection's settings.",
                                                  name, network),
                                 QStringLiteral("network-vpn"));
        };
        if (active) {
            // As the user's own Disconnect: the kill switch goes with it.
            NetworkManager::deactivateConnection(active->path());
            notify(true);
            continue;
        }
        // Not detached: pkexec serves no process whose parent is gone.
        auto *guard = new QProcess(this);
        guard->setProcessChannelMode(QProcess::ForwardedChannels);
        connect(guard, &QProcess::finished, this, [guard, notify](int code) {
            guard->deleteLater();
            notify(code == 0);
        });
        guard->start(QStringLiteral("/usr/bin/plasma-nm-vpn-guard"), {QStringLiteral("--release"), uuid});
    }
}

QString PnvUpdater::startConnection()
{
    if (!m_store.networks().start.isEmpty())
        return m_store.networks().start;
    for (const PnvSubscriptionState &s : m_store.all())
        if (!s.start.isEmpty())
            return connectionOf(s, s.start);
    return {};
}

// Plasma's agent, which has the passwords of the wallet, may still be on its way at login.
static bool agentAbsent()
{
    const QDBusMessage loaded = QDBusMessage::createMethodCall(QStringLiteral("org.kde.kded6"), QStringLiteral("/kded"), QStringLiteral("org.kde.kded6"),
                                                               QStringLiteral("loadedModules"));
    if (!QDBusConnection::sessionBus().interface()->isServiceRegistered(loaded.service()))
        return false;
    const QDBusReply<QStringList> reply = QDBusConnection::sessionBus().call(loaded, QDBus::Block, 5000);
    return reply.isValid() && !reply.value().contains(QStringLiteral("networkmanagement"));
}

void PnvUpdater::joinNetworks(int tries)
{
    // Placed first; its end calls again.
    if (m_appeared.isEmpty() || m_startTimer.isActive())
        return;
    const QString lost = m_byItself.lost(), target = startConnection();
    const bool login = needsLogin(NetworkManager::findConnectionByUuid(target));
    if (login && tries > 0 && agentAbsent()) {
        QTimer::singleShot(2000, this, [this, tries] {
            joinNetworks(tries - 1);
        });
        return;
    }
    bool join = false;
    for (const PnvBase &b : PnvByItself::networks())
        if (b.gateway && m_appeared.contains(b.uuid) && !m_store.networks().without.contains(b.uuid))
            join = join || login || m_newNetworks.contains(b.uuid) || m_startRefused.contains(b.uuid);
    m_newNetworks.subtract(m_appeared);
    m_appeared.clear();
    if (lost.isEmpty() && (!join || target.isEmpty()))
        return;
    for (const NetworkManager::ActiveConnection::Ptr &ac : NetworkManager::activeConnections())
        if (ac->vpn())
            return;
    if (lost.isEmpty())
        activate(target, true, true);
    else
        activate(lost, false, false);
}
