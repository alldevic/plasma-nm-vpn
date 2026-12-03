// SPDX-License-Identifier: MIT
#include "routinglists.h"

#include <NetworkManagerQt/Connection>
#include <NetworkManagerQt/ConnectionSettings>
#include <NetworkManagerQt/Settings>
#include <NetworkManagerQt/VpnSetting>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSaveFile>
#include <QStandardPaths>

#include "pnv-profile.h"

static const QString Lists = QStringLiteral("routing-lists");
static const char ServicePrefix[] = "org.freedesktop.NetworkManager.pnv.";

QString PnvRoutingLists::path()
{
    return QStandardPaths::writableLocation(QStandardPaths::GenericConfigLocation)
        + QStringLiteral("/plasma-nm-vpn/routing-lists.json");
}

static QStringList strings(const QJsonValue &value)
{
    QStringList out;
    for (const QJsonValue &v : value.toArray())
        if (v.isString())
            out.append(v.toString());
    return out;
}

QList<PnvRoutingList> PnvRoutingLists::load(QString *error)
{
    QFile file(path());
    QList<PnvRoutingList> lists;

    if (!file.exists())
        return lists;
    if (!file.open(QIODevice::ReadOnly) || file.size() > 4 * 1024 * 1024) {
        if (error)
            *error = file.errorString();
        return lists;
    }
    const QJsonDocument doc = QJsonDocument::fromJson(file.readAll());
    if (!doc.isObject() || doc.object().value(QStringLiteral("version")).toInt() != 1) {
        if (error)
            *error = QStringLiteral("%1 is not a list file of version 1").arg(path());
        return lists;
    }
    for (const QJsonValue &v : doc.object().value(QStringLiteral("lists")).toArray()) {
        const QJsonObject o = v.toObject();
        PnvRoutingList list;
        list.name = o.value(QStringLiteral("name")).toString();
        list.direct = o.value(QStringLiteral("purpose")).toString() != QLatin1String("proxied");
        list.domains = strings(o.value(QStringLiteral("domains")));
        list.subnets = strings(o.value(QStringLiteral("subnets")));
        if (!list.name.isEmpty())
            lists.append(list);
    }
    return lists;
}

bool PnvRoutingLists::save(const QList<PnvRoutingList> &lists, QString *error)
{
    QJsonArray array;
    for (const PnvRoutingList &list : lists)
        array.append(QJsonObject{{QStringLiteral("name"), list.name},
                                 {QStringLiteral("purpose"), list.direct ? QStringLiteral("direct") : QStringLiteral("proxied")},
                                 {QStringLiteral("domains"), QJsonArray::fromStringList(list.domains)},
                                 {QStringLiteral("subnets"), QJsonArray::fromStringList(list.subnets)}});
    const QJsonObject root{{QStringLiteral("version"), 1}, {QStringLiteral("lists"), array}};
    QDir().mkpath(QFileInfo(path()).path());
    QSaveFile file(path());
    // The entries are the user's own: no one else on the machine reads them from here.
    if (!file.open(QIODevice::WriteOnly) || !file.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner)
        || file.write(QJsonDocument(root).toJson()) < 0 || !file.commit()) {
        if (error)
            *error = file.errorString();
        return false;
    }
    return true;
}

QStringList PnvRoutingLists::entryKeys(bool domains)
{
    QStringList keys{QStringLiteral("direct-subnets"), QStringLiteral("proxied-subnets")};
    if (domains)
        keys << QStringLiteral("direct-domains") << QStringLiteral("proxied-domains");
    return keys;
}

QStringList PnvRoutingLists::split(const QString &value)
{
    QStringList out;
    for (const QString &item : value.split(QLatin1Char(',')))
        if (!item.trimmed().isEmpty())
            out.append(item.trimmed());
    return out;
}

QStringList PnvRoutingLists::names(const NMStringMap &data)
{
    return split(data.value(Lists));
}

NMStringMap PnvRoutingLists::expand(const QList<PnvRoutingList> &lists, const QStringList &names, bool domains)
{
    QHash<QString, QStringList> entries;

    for (const PnvRoutingList &list : lists) {
        if (!names.contains(list.name))
            continue;
        const QString side = list.direct ? QStringLiteral("direct") : QStringLiteral("proxied");
        QStringList &subnets = entries[side + QStringLiteral("-subnets")];
        for (const QString &s : list.subnets)
            if (!subnets.contains(s))
                subnets.append(s);
        if (!domains)
            continue;
        QStringList &found = entries[side + QStringLiteral("-domains")];
        for (const QString &d : list.domains)
            if (!found.contains(d))
                found.append(d);
    }
    NMStringMap data;
    for (const QString &key : entryKeys(domains))
        if (!entries.value(key).isEmpty())
            data.insert(key, entries.value(key).join(QStringLiteral(", ")));
    return data;
}

struct Profile {
    NetworkManager::Connection::Ptr connection;
    NetworkManager::ConnectionSettings::Ptr settings;
    NetworkManager::VpnSetting::Ptr vpn;
};

static QList<Profile> using_(const QStringList &names)
{
    QList<Profile> out;
    for (const NetworkManager::Connection::Ptr &c : NetworkManager::listConnections()) {
        NetworkManager::ConnectionSettings::Ptr s = c->settings();
        auto vpn = s->setting(NetworkManager::Setting::Vpn).staticCast<NetworkManager::VpnSetting>();
        if (!vpn || !vpn->serviceType().startsWith(QLatin1String(ServicePrefix)))
            continue;
        const QStringList used = PnvRoutingLists::names(vpn->data());
        for (const QString &n : names)
            if (used.contains(n)) {
                out.append({c, s, vpn});
                break;
            }
    }
    return out;
}

QStringList PnvRoutingLists::profilesUsing(const QStringList &names)
{
    QStringList out;
    for (const Profile &p : using_(names))
        out.append(p.settings->id());
    return out;
}

QStringList PnvRoutingLists::updateProfiles(const QList<PnvRoutingList> &lists, const QStringList &names,
                                            QStringList *skipped)
{
    QStringList known, updated;
    for (const PnvRoutingList &l : lists)
        known.append(l.name);
    for (const Profile &p : using_(names)) {
        NMStringMap data = p.vpn->data();
        const QStringList used = PnvRoutingLists::names(data);
        const bool domains = p.vpn->serviceType() != QLatin1String(PNV_SERVICE_AMNEZIAWG);
        bool all = true;
        for (const QString &n : used)
            all = all && known.contains(n);
        if (!all) {
            if (skipped)
                skipped->append(p.settings->id());
            continue;
        }
        for (const QString &key : entryKeys(true))
            data.remove(key);
        const NMStringMap entries = expand(lists, used, domains);
        for (auto it = entries.cbegin(); it != entries.cend(); ++it)
            data.insert(it.key(), it.value());
        p.vpn->setData(data);
        NMVariantMapMap map = p.settings->toMap();
        // Update replaces the profile whole: its secrets stored in NM come along, or they would be dropped.
        QDBusPendingReply<NMVariantMapMap> secrets = p.connection->secrets(QStringLiteral("vpn"));
        secrets.waitForFinished();
        if (secrets.isValid() && secrets.value().contains(QStringLiteral("vpn"))) {
            QVariantMap vpn = map.value(QStringLiteral("vpn"));
            const QVariantMap stored = secrets.value().value(QStringLiteral("vpn"));
            if (stored.contains(QStringLiteral("secrets")))
                vpn.insert(QStringLiteral("secrets"), stored.value(QStringLiteral("secrets")));
            map.insert(QStringLiteral("vpn"), vpn);
        }
        QDBusPendingReply<> reply = p.connection->update(map);
        reply.waitForFinished();
        if (reply.isError()) {
            if (skipped)
                skipped->append(p.settings->id());
        } else {
            updated.append(p.settings->id());
        }
    }
    return updated;
}
