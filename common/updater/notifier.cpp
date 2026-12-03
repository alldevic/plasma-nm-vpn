// SPDX-License-Identifier: MIT
#include "notifier.h"

#include <KLocalizedString>
#include <KNotification>
#include <NetworkManagerQt/Manager>
#include <NetworkManagerQt/VpnConnection>
#include <NetworkManagerQt/VpnSetting>

#include "explain.h"

static const char ServicePrefix[] = "org.freedesktop.NetworkManager.pnv.";

PnvNotifier::PnvNotifier(QObject *parent)
    : QObject(parent)
{
    for (const NetworkManager::ActiveConnection::Ptr &ac : NetworkManager::activeConnections())
        watch(ac);
    connect(NetworkManager::notifier(), &NetworkManager::Notifier::activeConnectionAdded, this, [this](const QString &path) {
        watch(NetworkManager::findActiveConnection(path));
    });
}

void PnvNotifier::watch(const NetworkManager::ActiveConnection::Ptr &ac)
{
    if (!ac || !ac->vpn())
        return;
    auto vpn = ac.objectCast<NetworkManager::VpnConnection>();
    auto setting = ac->connection()->settings()->setting(NetworkManager::Setting::Vpn).staticCast<NetworkManager::VpnSetting>();
    if (!vpn || !setting || !setting->serviceType().startsWith(QLatin1String(ServicePrefix)))
        return;
    const QString uuid = ac->uuid(), name = ac->id();
    connect(vpn.data(), &NetworkManager::VpnConnection::bannerChanged, this, [this, uuid, name](const QString &text) {
        banner(uuid, name, text);
    });
    banner(uuid, name, vpn->banner());
}

void PnvNotifier::banner(const QString &uuid, const QString &name, const QString &text)
{
    const QStringList lines = text.split(QLatin1Char('\n'), Qt::SkipEmptyParts);
    QSet<QString> current;

    for (const QString &line : lines) {
        const QString key = uuid + QLatin1Char('\n') + line;
        current.insert(key);
        if (m_shown.contains(key))
            continue;
        m_shown.insert(key);
        KNotification::event(QStringLiteral("degraded"), name, pnvBannerText(line), QStringLiteral("network-vpn"));
    }
    // A state that ends and comes back is shown again.
    for (auto it = m_shown.begin(); it != m_shown.end();)
        it = it->startsWith(uuid + QLatin1Char('\n')) && !current.contains(*it) ? m_shown.erase(it) : std::next(it);
}
