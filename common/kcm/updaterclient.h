// SPDX-License-Identifier: MIT
// The module's calls to the updater on the session bus (9.20).
#pragma once

#include <QDBusConnection>
#include <QDBusMessage>
#include <QVariant>

inline const QString Service = QStringLiteral("io.github.alldevic.PlasmaNmVpn");

// One call to the updater; its reply's first value, or the error text in *error.
inline QVariant call(const QString &method, const QVariantList &args = {}, QString *error = nullptr)
{
    QDBusMessage m = QDBusMessage::createMethodCall(Service, QStringLiteral("/Subscriptions"),
                                                    QStringLiteral("io.github.alldevic.PlasmaNmVpn.Subscriptions"), method);
    m.setArguments(args);
    const QDBusMessage reply = QDBusConnection::sessionBus().call(m, QDBus::Block, 15000);
    if (reply.type() == QDBusMessage::ErrorMessage) {
        if (error)
            *error = reply.errorMessage();
        return {};
    }
    return reply.arguments().value(0);
}

// After an upgrade the session's updater may still be the previous release's, which lacks this one's methods, until
// the user logs in again (10.1). Any other error is the updater's own, shown as such.
inline bool olderUpdater()
{
    const QDBusMessage m = QDBusMessage::createMethodCall(Service, QStringLiteral("/Subscriptions"),
                                                          QStringLiteral("io.github.alldevic.PlasmaNmVpn.Subscriptions"), QStringLiteral("Version"));
    const QDBusMessage reply = QDBusConnection::sessionBus().call(m, QDBus::Block, 15000);
    if (reply.type() == QDBusMessage::ErrorMessage)
        return reply.errorName() == QLatin1String("org.freedesktop.DBus.Error.UnknownMethod");
    return reply.arguments().value(0).toString() != QLatin1String(PNV_VERSION);
}
