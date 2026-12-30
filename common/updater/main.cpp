// SPDX-License-Identifier: MIT
// plasma-nm-vpn-updater (9.8, 9.18): autostarted at every login, one per session.
#include <KLocalizedString>
#include <QCoreApplication>
#include <QDBusConnection>

#include "notifier.h"
#include "updater.h"

int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    QCoreApplication::setApplicationName(QStringLiteral("plasma-nm-vpn"));
    KLocalizedString::setApplicationDomain("plasma-nm-vpn");
    QDBusConnection bus = QDBusConnection::sessionBus();

    if (!bus.registerService(QStringLiteral("io.github.alldevic.PlasmaNmVpn")))
        return 0; // one is running already
    PnvUpdater updater;
    bus.registerObject(QStringLiteral("/Subscriptions"), &updater,
                       QDBusConnection::ExportScriptableSlots | QDBusConnection::ExportScriptableSignals);
    PnvNotifier notifier;
    QObject::connect(&notifier, &PnvNotifier::connectionUp, &updater, &PnvUpdater::connectionUp);
    QObject::connect(&notifier, &PnvNotifier::connectionDown, &updater, &PnvUpdater::connectionDown);
    QObject::connect(&notifier, &PnvNotifier::connectionLost, &updater, &PnvUpdater::connectionLost);
    QObject::connect(&notifier, &PnvNotifier::connectionFailed, &updater, &PnvUpdater::connectionFailed);
    return app.exec();
}
