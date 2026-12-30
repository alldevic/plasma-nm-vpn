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

bool pnvLeftWithoutVpn(const QList<PnvBase> &up, const QStringList &without, const QString &vpn)
{
    bool any = false;
    for (const PnvBase &b : up) {
        if (!b.gateway)
            continue;
        if (!without.contains(b.uuid) || b.secondaries.contains(vpn))
            return false;
        any = true;
    }
    return any;
}

bool pnvNeedsLogin(const NMStringMap &data)
{
    for (auto it = data.cbegin(); it != data.cend(); ++it)
        if (it.key().endsWith(QLatin1String("-flags")) && (it.value().toInt() & 3))
            return true;
    return false;
}
