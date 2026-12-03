// idle: the session process's floor, a QCoreApplication watching NM's VPN connections through NetworkManagerQt
// (as the notifier would, for the banner) and owning a session bus name (as the subscription service would).
// Its RSS and CPU time after a minute idle are the cost of starting it at every login.
#include <NetworkManagerQt/ActiveConnection>
#include <NetworkManagerQt/Manager>
#include <NetworkManagerQt/VpnConnection>
#include <QCoreApplication>
#include <QDBusConnection>
#include <cstdio>

int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    QDBusConnection::sessionBus().registerService(QStringLiteral("io.github.alldevic.plasma_nm_vpn.Idle"));
    auto watch = [](const NetworkManager::ActiveConnection::Ptr &ac) {
        if (auto vpn = ac.objectCast<NetworkManager::VpnConnection>())
            QObject::connect(vpn.data(), &NetworkManager::VpnConnection::bannerChanged, [](const QString &b) {
                std::printf("banner: %s\n", qPrintable(b));
                std::fflush(stdout);
            });
    };
    for (const auto &ac : NetworkManager::activeConnections())
        watch(ac);
    QObject::connect(NetworkManager::notifier(), &NetworkManager::Notifier::activeConnectionAdded,
                     [watch](const QString &path) { watch(NetworkManager::findActiveConnection(path)); });
    return app.exec();
}
