// SPDX-License-Identifier: MIT
#include "byitself.h"

#include <NetworkManagerQt/Manager>
#include <NetworkManagerQt/Settings>
#include <NetworkManagerQt/VpnSetting>
#include <QFile>
#include <QJsonDocument>
#include <QJsonObject>
#include <QStandardPaths>

// For an updater started again in the same login; gone with the login.
static QString note()
{
    return QStandardPaths::writableLocation(QStandardPaths::RuntimeLocation) + QStringLiteral("/plasma-nm-vpn-by-itself");
}

// NetworkManager starts the secondaries of a network before that network counts as up; the user can connect a VPN only
// over one that is.
static bool startedByNetwork(const QString &uuid, bool settled)
{
    for (const NetworkManager::ActiveConnection::Ptr &ac : NetworkManager::activeConnections())
        if (!ac->vpn() && ac->connection() && (settled || ac->state() != NetworkManager::ActiveConnection::Activated)
            && ac->connection()->settings()->secondaries().contains(uuid))
            return true;
    return false;
}

PnvByItself::PnvByItself(QObject *parent)
    : QObject(parent)
{
    QFile file(note());
    const bool known = file.open(QIODevice::ReadOnly);
    const QJsonObject before = QJsonDocument::fromJson(known ? file.readAll() : QByteArray()).object();
    for (const NetworkManager::ActiveConnection::Ptr &ac : NetworkManager::activeConnections()) {
        if (ac->vpn() && (known ? before.value(ac->uuid()).toString() == ac->path() : startedByNetwork(ac->uuid(), true)))
            m_up.insert(ac->uuid(), ac->path());
        watch(ac);
    }
    remember();
    m_settle.setSingleShot(true);
    m_settle.setInterval(1000);
    const auto leading = [] {
        QStringList out;
        for (const PnvBase &b : networks())
            if (b.gateway)
                out << b.uuid;
        out.sort();
        return out;
    };
    if (known)
        m_networks = leading();
    connect(&m_settle, &QTimer::timeout, this, [this, leading] {
        const QStringList now = leading();
        if (now == m_networks)
            return;
        QStringList appeared = now;
        appeared.removeIf([this](const QString &uuid) {
            return m_networks.contains(uuid);
        });
        m_networks = now;
        Q_EMIT networksChanged(appeared);
    });
    connect(NetworkManager::notifier(), &NetworkManager::Notifier::activeConnectionAdded, this, [this](const QString &path) {
        const NetworkManager::ActiveConnection::Ptr ac = NetworkManager::findActiveConnection(path);
        if (ac && ac->vpn()) {
            if (m_expected.remove(ac->uuid()) || (ac->uuid() != m_lost && startedByNetwork(ac->uuid(), false)))
                m_up.insert(ac->uuid(), path);
            else
                m_up.remove(ac->uuid());
            m_lost.clear();
            remember();
        }
        watch(ac);
    });
    connect(NetworkManager::notifier(), &NetworkManager::Notifier::activeConnectionRemoved, &m_settle, qOverload<>(&QTimer::start));
    m_settle.start();
}

void PnvByItself::watch(const NetworkManager::ActiveConnection::Ptr &ac)
{
    if (!ac || ac->vpn())
        return;
    connect(ac.data(), &NetworkManager::ActiveConnection::stateChanged, &m_settle, qOverload<>(&QTimer::start));
    connect(ac.data(), &NetworkManager::ActiveConnection::ipV4ConfigChanged, &m_settle, qOverload<>(&QTimer::start));
    connect(ac.data(), &NetworkManager::ActiveConnection::ipV6ConfigChanged, &m_settle, qOverload<>(&QTimer::start));
    m_settle.start();
}

void PnvByItself::remember()
{
    QJsonObject out;
    for (auto it = m_up.cbegin(); it != m_up.cend(); ++it)
        out.insert(it.key(), it.value());
    QFile file(note());
    if (!file.open(QIODevice::WriteOnly) || file.write(QJsonDocument(out).toJson(QJsonDocument::Compact)) < 0)
        qWarning("cannot write %s: %s", qPrintable(file.fileName()), qPrintable(file.errorString()));
}

void PnvByItself::expect(const QString &uuid)
{
    m_expected.insert(uuid);
}

void PnvByItself::unexpect(const QString &uuid)
{
    m_expected.remove(uuid);
}

QStringList PnvByItself::all() const
{
    return m_up.keys();
}

void PnvByItself::lost(const QString &uuid)
{
    if (!cameUp(uuid))
        m_lost = uuid;
}

QString PnvByItself::lost() const
{
    return m_lost;
}

bool PnvByItself::cameUp(const QString &uuid) const
{
    return m_up.contains(uuid);
}

QList<PnvBase> PnvByItself::networks()
{
    QList<PnvBase> out;
    for (const NetworkManager::ActiveConnection::Ptr &ac : NetworkManager::activeConnections()) {
        if (ac->vpn() || !ac->connection() || ac->state() != NetworkManager::ActiveConnection::Activated)
            continue;
        const NetworkManager::ConnectionSettings::Ptr settings = ac->connection()->settings();
        if (pnvStartSecondaries(settings->toMap(), {}, {}))
            out.append({ac->uuid(), settings->secondaries(), !ac->ipV4Config().gateway().isEmpty() || !ac->ipV6Config().gateway().isEmpty()});
    }
    return out;
}

bool PnvByItself::ours(const NetworkManager::Connection::Ptr &c)
{
    const auto vpn = c ? c->settings()->setting(NetworkManager::Setting::Vpn).staticCast<NetworkManager::VpnSetting>() : nullptr;
    return vpn && vpn->serviceType().startsWith(QLatin1String("org.freedesktop.NetworkManager.pnv."));
}
