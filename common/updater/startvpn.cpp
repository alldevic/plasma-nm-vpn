// SPDX-License-Identifier: MIT
#include "startvpn.h"

std::optional<QStringList> pnvStartSecondaries(const NMVariantMapMap &settings, const QString &target, const QSet<QString> &ours)
{
    static const QSet<QString> bases{QStringLiteral("802-3-ethernet"), QStringLiteral("802-11-wireless"), QStringLiteral("gsm"),
                                     QStringLiteral("cdma")};
    const QVariantMap connection = settings.value(QStringLiteral("connection"));
    if (!bases.contains(connection.value(QStringLiteral("type")).toString())
        || !connection.value(QStringLiteral("master")).toString().isEmpty()
        || !connection.value(QStringLiteral("controller")).toString().isEmpty()
        || settings.value(QStringLiteral("802-11-wireless")).value(QStringLiteral("mode")).toString() == QLatin1String("ap"))
        return std::nullopt;
    QStringList out;
    for (const QString &uuid : connection.value(QStringLiteral("secondaries")).toStringList())
        if (!ours.contains(uuid) || uuid == target)
            out << uuid;
    if (!target.isEmpty() && !out.contains(target))
        out << target;
    return out;
}
