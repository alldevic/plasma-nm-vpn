// SPDX-License-Identifier: MIT
#include "merge.h"

#include <QCryptographicHash>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QSet>

#include "parse.h"
#include "pnv-profile.h"
#include "routinglists.h"
#include "store.h"

// The keys the subscription's defaults decide; the provider never sets them.
static const QStringList DefaultKeys{QStringLiteral("routing"),        QStringLiteral("routing-lists"),
                                     QStringLiteral("direct-domains"), QStringLiteral("proxied-domains"),
                                     QStringLiteral("direct-subnets"), QStringLiteral("proxied-subnets"),
                                     QStringLiteral("kill-switch"),    QStringLiteral("allow-lan"),
                                     QStringLiteral("ipv6"),           QStringLiteral("dns"),
                                     QStringLiteral("lan-discovery"),  QStringLiteral("private-direct"),
                                     QStringLiteral("proxied-udp"),    QStringLiteral("run-apps")};

// The shared settings: the main key first, then those written with it.
static const QList<QStringList> SharedSettings{
    {QStringLiteral("routing")},
    {QStringLiteral("routing-lists"), QStringLiteral("direct-domains"), QStringLiteral("proxied-domains"),
     QStringLiteral("direct-subnets"), QStringLiteral("proxied-subnets")},
    {QStringLiteral("proxied-udp")},
    {QStringLiteral("run-apps")},
    {QStringLiteral("kill-switch")},
    {QStringLiteral("allow-lan")},
    {QStringLiteral("lan-discovery")},
    {QStringLiteral("private-direct")},
    {QStringLiteral("ipv6")},
    {QStringLiteral("dns")}};

// The same choice however it is written: the editors write a default out ("kill-switch=no"), the shared settings leave
// it out.
static bool sameChoice(const QString &key, const QString &a, const QString &b)
{
    const auto plain = [&key](QString v) {
        if (key == QLatin1String("routing-lists")) {
            QStringList names = v.split(QLatin1Char(','), Qt::SkipEmptyParts);
            for (QString &n : names)
                n = n.trimmed();
            names.sort();
            return names.join(QLatin1Char(','));
        }
        if (key == QLatin1String("dns"))
            return v.remove(QLatin1Char(' '));
        return v == (key == QLatin1String("allow-lan") ? QLatin1String("yes") : QLatin1String("no")) ? QString() : v;
    };
    return plain(a) == plain(b);
}

static void put(NMStringMap &data, const QString &key, const QString &value)
{
    if (value.isEmpty())
        data.remove(key);
    else
        data.insert(key, value);
}

bool pnvBlocked(const QString &uuid, const QString &status)
{
    QFile f(status);
    return f.open(QIODevice::ReadOnly) && f.readAll().contains(("[" + uuid + "]").toUtf8());
}

// The user's own keys of the "(auto)" connection, which a rewrite keeps (11.17).
static const QStringList OwnKeys = DefaultKeys + QStringList{QStringLiteral("direct-apps"), QStringLiteral("proxied-apps")};
// Changed by an update only through the user: a key, a pinned certificate.
static const QStringList HeldKeys{QStringLiteral("reality-pbk"), QStringLiteral("tls-pin-sha256")};

static NMStringMap toMap(const QJsonObject &o)
{
    NMStringMap m;
    for (auto it = o.begin(); it != o.end(); ++it)
        m.insert(it.key(), it.value().toString());
    return m;
}

static QJsonObject toJson(const NMStringMap &m)
{
    QJsonObject o;
    for (auto it = m.cbegin(); it != m.cend(); ++it)
        o.insert(it.key(), it.value());
    return o;
}

NMStringMap pnvDefaultsData(const QJsonObject &d, const QString &service)
{
    NMStringMap data;
    const auto set = [&data](const QString &key, const QString &value) {
        if (!value.isEmpty())
            data.insert(key, value);
    };
    const bool awg = service == QLatin1String(PNV_SERVICE_AMNEZIAWG);
    set(QStringLiteral("routing"), d.value(QStringLiteral("routing")).toString());
    QStringList names;
    for (const QJsonValue &v : d.value(QStringLiteral("lists")).toArray())
        names.append(v.toString());
    if (!names.isEmpty()) {
        const NMStringMap entries = PnvRoutingLists::expand(PnvRoutingLists::load(), names, true);
        for (auto it = entries.cbegin(); it != entries.cend(); ++it)
            data.insert(it.key(), it.value());
        data.insert(QStringLiteral("routing-lists"), names.join(QStringLiteral(", ")));
    }
    if (d.value(QStringLiteral("kill-switch")).toBool())
        data.insert(QStringLiteral("kill-switch"), QStringLiteral("yes"));
    if (!d.value(QStringLiteral("allow-lan")).toBool(true))
        data.insert(QStringLiteral("allow-lan"), QStringLiteral("no"));
    if (d.value(QStringLiteral("lan-discovery")).toBool())
        data.insert(QStringLiteral("lan-discovery"), QStringLiteral("yes"));
    if (d.value(QStringLiteral("private-direct")).toBool())
        data.insert(QStringLiteral("private-direct"), QStringLiteral("yes"));
    if (d.value(QStringLiteral("proxied-udp")).toBool() && data.value(QStringLiteral("routing")) == QLatin1String("blocked"))
        data.insert(QStringLiteral("proxied-udp"), QStringLiteral("yes"));
    if (d.value(QStringLiteral("run-apps")).toBool())
        data.insert(QStringLiteral("run-apps"), QStringLiteral("yes"));
    if (d.value(QStringLiteral("ipv6")).toBool() && !awg)
        data.insert(QStringLiteral("ipv6"), QStringLiteral("yes"));
    set(QStringLiteral("dns"), d.value(QStringLiteral("dns")).toString());
    return data;
}

// The schema a profile of these keys needs, as the editors write it.
static void schema(const QString &service, NMStringMap &data)
{
    g_autoptr(GHashTable) t = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
    QByteArray s = service.toUtf8();
    data.remove(QStringLiteral("schema"));
    for (auto it = data.cbegin(); it != data.cend(); ++it)
        g_hash_table_insert(t, g_strdup(it.key().toUtf8().constData()), g_strdup(it.value().toUtf8().constData()));
    const guint needed = pnv_profile_schema_needed(s.constData(), t);
    if (needed > 1)
        data.insert(QStringLiteral("schema"), QString::number(needed));
}

static QString name(const PnvSubscriptionState &s, const QString &remark)
{
    const QString title = s.title.isEmpty() ? QStringLiteral("VPN") : s.title;
    return remark.isEmpty() ? title : title + QStringLiteral(" – ") + remark;
}

static void notice(PnvSubscriptionState &s, const QString &uuid, const QString &key)
{
    const QJsonObject n{{QStringLiteral("uuid"), uuid}, {QStringLiteral("key"), key}};
    if (!s.notices.contains(n))
        s.notices.append(n);
}

// What was last written of the secrets kept with a profile, to tell a change without reading them back.
static const QString SecretsKey = QStringLiteral("@secrets");

static QString fingerprint(const NMStringMap &secrets)
{
    return QString::fromLatin1(QCryptographicHash::hash(QJsonDocument(toJson(secrets)).toJson(QJsonDocument::Compact),
                                                        QCryptographicHash::Sha256).toHex());
}

// One managed connection in step with its server: the provider's keys and the defaults the user has not changed.
static void update(PnvSubscriptionState &s, PnvConnections &nm, QJsonObject &m, const QJsonObject &server)
{
    const QString uuid = m.value(QStringLiteral("uuid")).toString(), service = server.value(QStringLiteral("service")).toString();
    auto conn = nm.find(uuid);
    const QJsonObject before = m.value(QStringLiteral("written")).toObject();
    QJsonObject written = before;
    NMStringMap data = conn->data, secrets;
    NMStringMap provider = toMap(server.value(QStringLiteral("data")).toObject());
    const NMStringMap defaults = pnvDefaultsData(s.defaults, service);

    provider.remove(QStringLiteral("dns"));
    provider.remove(QStringLiteral("schema"));
    for (const QString &k : DefaultKeys)
        provider.remove(k);
    QSet<QString> keys(provider.keyBegin(), provider.keyEnd());
    for (auto it = written.begin(); it != written.end(); ++it)
        // Where a secret is kept is the user's.
        if (!it.key().startsWith(QLatin1Char('@')) && !it.key().endsWith(QLatin1String("-flags")))
            keys.insert(it.key());
    for (const QString &k : DefaultKeys)
        keys.insert(k);
    for (const QString &k : std::as_const(keys)) {
        const bool isDefault = DefaultKeys.contains(k);
        const QString fresh = isDefault ? defaults.value(k) : provider.value(k), cur = data.value(k);
        const QString was = written.value(k).toString();
        if (isDefault && sameChoice(k, cur, fresh)) {
            // It follows the shared setting, whoever wrote the value.
            if (cur.isEmpty())
                written.remove(k);
            else
                written.insert(k, cur);
            continue;
        }
        if (isDefault ? !sameChoice(k, cur, was) : cur != was || cur == fresh)
            continue; // the user's value, or nothing to do
        if (k == QLatin1String("tls-insecure") && fresh == QLatin1String("yes")) {
            notice(s, uuid, k);
            continue;
        }
        if (HeldKeys.contains(k) && !was.isEmpty()) {
            notice(s, uuid, k);
            continue;
        }
        if (fresh.isEmpty()) {
            data.remove(k);
            written.remove(k);
        } else {
            data.insert(k, fresh);
            written.insert(k, fresh);
        }
    }
    // Credentials follow the provider while the user keeps them stored with the profile.
    const QJsonObject newSecrets = server.value(QStringLiteral("secrets")).toObject();
    for (auto it = newSecrets.begin(); it != newSecrets.end(); ++it)
        if (data.value(it.key() + QStringLiteral("-flags"), QStringLiteral("0")) == QLatin1String("0"))
            secrets.insert(it.key(), it.value().toString());
    const QString print = fingerprint(secrets);
    const bool same = written.value(SecretsKey).toString() == print;
    // The name the subscription gave, while the user keeps it.
    QString label = conn->name;
    const QString newName = name(s, server.value(QStringLiteral("remark")).toString());
    if (label == written.value(QStringLiteral("@name")).toString() && label != newName) {
        label = newName;
        written.insert(QStringLiteral("@name"), newName);
    }
    schema(service, data);
    if (data != conn->data || !same || label != conn->name) {
        QString error;
        if (nm.update(uuid, label, data, same ? NMStringMap() : secrets, &error)) {
            written.insert(SecretsKey, print);
        } else {
            qWarning("cannot update a connection of a subscription: %s", qPrintable(error));
            // Nothing was written: tried again next time, not taken for the user's change.
            written = before;
            s.refused.append(conn->name);
        }
    }
    m.insert(QStringLiteral("written"), written);
}

static void create(PnvSubscriptionState &s, PnvConnections &nm, const QString &identity, const QJsonObject &server)
{
    const QString service = server.value(QStringLiteral("service")).toString();
    NMStringMap data = toMap(server.value(QStringLiteral("data")).toObject());
    const NMStringMap secrets = toMap(server.value(QStringLiteral("secrets")).toObject());
    const NMStringMap defaults = pnvDefaultsData(s.defaults, service);
    QJsonObject written;

    data.remove(QStringLiteral("dns"));
    for (auto it = defaults.cbegin(); it != defaults.cend(); ++it)
        data.insert(it.key(), it.value());
    for (auto it = secrets.cbegin(); it != secrets.cend(); ++it)
        data.insert(it.key() + QStringLiteral("-flags"), QStringLiteral("0"));
    schema(service, data);
    written = toJson(data);
    const QString label = name(s, server.value(QStringLiteral("remark")).toString());
    written.insert(QStringLiteral("@name"), label);
    written.insert(SecretsKey, fingerprint(secrets));
    QString error;
    const QString uuid = nm.create(service, label, data, secrets, &error);
    if (uuid.isEmpty()) {
        qWarning("cannot create a connection of a subscription: %s", qPrintable(error));
        return;
    }
    s.managed.insert(identity, QJsonObject{{QStringLiteral("uuid"), uuid},
                                           {QStringLiteral("written"), written},
                                           {QStringLiteral("missing"), 0},
                                           {QStringLiteral("remark"), server.value(QStringLiteral("remark"))},
                                           {QStringLiteral("service"), service}});
}

void pnvMerge(PnvSubscriptionState &s, PnvConnections &nm, bool first)
{
    QHash<QString, QJsonObject> servers;
    QStringList order;
    for (const QJsonValue &v : std::as_const(s.servers)) {
        const QJsonObject o = v.toObject();
        servers.insert(o.value(QStringLiteral("identity")).toString(), o);
        order.append(o.value(QStringLiteral("identity")).toString());
    }
    // An empty answer is a failed one: nothing is counted missing (never wipe, 9.19).
    if (servers.isEmpty())
        return;
    if (first && s.chosen.isEmpty())
        s.chosen = order.mid(0, PnvFirstPick);

    // A managed server whose identity changed (a credential rotated) under the same name and protocol is the same.
    QSet<QString> taken;
    for (auto it = s.managed.begin(); it != s.managed.end(); ++it)
        taken.insert(it.key());
    const QStringList managedIds = s.managed.keys();
    for (const QString &id : managedIds) {
        if (servers.contains(id))
            continue;
        const QJsonObject m = s.managed.value(id).toObject();
        for (const QString &candidate : std::as_const(order)) {
            const QJsonObject o = servers.value(candidate);
            if (taken.contains(candidate) || o.value(QStringLiteral("remark")) != m.value(QStringLiteral("remark"))
                || o.value(QStringLiteral("service")) != m.value(QStringLiteral("service")))
                continue;
            s.managed.remove(id);
            s.managed.insert(candidate, m);
            s.chosen.replace(s.chosen.indexOf(id), candidate);
            taken.insert(candidate);
            break;
        }
    }
    // Not missing: a server skipped because its package is not installed, or one the provider narrowed to some
    // subnets (AllowedIPs without 0.0.0.0/0), whose connection keeps what it had and shows why (9.19).
    QHash<QString, QString> kept;
    for (const QJsonValue &v : std::as_const(s.skipped)) {
        const QString reason = v.toObject().value(QStringLiteral("reason")).toString();
        if (reason == QLatin1String("not-installed") || reason == QLatin1String("not-default"))
            kept.insert(v.toObject().value(QStringLiteral("remark")).toString(), reason);
    }

    const QStringList chosen = s.chosen;
    for (const QString &id : chosen) {
        QJsonObject m = s.managed.value(id).toObject();
        if (!m.isEmpty() && !nm.find(m.value(QStringLiteral("uuid")).toString())) {
            // The user deleted it: it stays deleted.
            s.managed.remove(id);
            s.chosen.removeAll(id);
            s.tombstones.append(id);
            continue;
        }
        if (!servers.contains(id)) {
            if (m.isEmpty())
                continue;
            if (kept.contains(m.value(QStringLiteral("remark")).toString())) {
                if (kept.value(m.value(QStringLiteral("remark")).toString()) == QLatin1String("not-default"))
                    notice(s, m.value(QStringLiteral("uuid")).toString(), QStringLiteral("allowed-ips"));
                continue;
            }
            const int missing = m.value(QStringLiteral("missing")).toInt() + 1;
            const auto conn = nm.find(m.value(QStringLiteral("uuid")).toString());
            if (missing >= PnvMissingBeforeRemoval && !conn->active) {
                nm.remove(m.value(QStringLiteral("uuid")).toString());
                s.managed.remove(id);
                s.chosen.removeAll(id);
            } else {
                m.insert(QStringLiteral("missing"), missing);
                s.managed.insert(id, m);
            }
            continue;
        }
        if (m.isEmpty()) {
            create(s, nm, id, servers.value(id));
            continue;
        }
        m.insert(QStringLiteral("missing"), 0);
        m.insert(QStringLiteral("remark"), servers.value(id).value(QStringLiteral("remark")));
        update(s, nm, m, servers.value(id));
        s.managed.insert(id, m);
    }
    // New servers are not picked by themselves: the module shows them.
    for (const QString &id : std::as_const(order))
        if (!s.known.contains(id)) {
            s.known.append(id);
            if (!first && !s.chosen.contains(id) && !s.tombstones.contains(id))
                s.fresh.append(id);
        }
}

QJsonArray pnvOverrides(const PnvSubscriptionState &s, PnvConnections &nm)
{
    QList<QPair<PnvConnections::Connection, NMStringMap>> all; // and the shared settings for its protocol
    const auto add = [&](const QString &uuid, const QString &service) {
        if (const auto c = uuid.isEmpty() ? std::nullopt : nm.find(uuid))
            all.append({*c, pnvDefaultsData(s.defaults, service)});
    };
    for (const QJsonValue &m : s.managed)
        add(m[QStringLiteral("uuid")].toString(), m[QStringLiteral("service")].toString());
    if (s.autoChoice)
        add(s.autoUuid, s.autoService);
    QJsonArray out;
    for (const QStringList &setting : SharedSettings) {
        const QString key = setting.first();
        QStringList names;
        for (const auto &[c, shared] : std::as_const(all))
            if (!sameChoice(key, c.data.value(key), shared.value(key)))
                names.append(c.name);
        names.sort();
        if (!names.isEmpty())
            out.append(QJsonObject{{QStringLiteral("key"), key}, {QStringLiteral("connections"), QJsonArray::fromStringList(names)}});
    }
    return out;
}

void pnvFollowShared(PnvSubscriptionState &s, PnvConnections &nm, const QString &key)
{
    QStringList keys;
    for (const QStringList &setting : SharedSettings)
        if (setting.first() == key)
            keys = setting;
    const auto follow = [&](const QString &uuid, const QString &service, const QString &marker) {
        const auto c = keys.isEmpty() || uuid.isEmpty() ? std::nullopt : nm.find(uuid);
        if (!c)
            return false;
        const NMStringMap shared = pnvDefaultsData(s.defaults, service);
        NMStringMap data = c->data;
        QString error;
        for (const QString &k : std::as_const(keys))
            put(data, k, shared.value(k));
        schema(service, data);
        if (data == c->data || nm.update(uuid, c->name, data, {}, &error, marker))
            return true;
        qWarning("cannot update a connection of a subscription: %s", qPrintable(error));
        s.refused.append(c->name);
        return false;
    };
    const QStringList ids = s.managed.keys();
    for (const QString &id : ids) {
        QJsonObject m = s.managed.value(id).toObject(), written = m.value(QStringLiteral("written")).toObject();
        const QString service = m.value(QStringLiteral("service")).toString();
        if (!follow(m.value(QStringLiteral("uuid")).toString(), service, {}))
            continue;
        const NMStringMap shared = pnvDefaultsData(s.defaults, service);
        for (const QString &k : std::as_const(keys))
            if (shared.contains(k))
                written.insert(k, shared.value(k));
            else
                written.remove(k);
        m.insert(QStringLiteral("written"), written);
        s.managed.insert(id, m);
    }
    if (s.autoChoice)
        follow(s.autoUuid, s.autoService, pnvAutoMarker(s));
}

void pnvAutoFollow(PnvSubscriptionState &s, PnvConnections &nm, const QJsonObject &previous)
{
    const auto c = s.autoChoice && !s.autoUuid.isEmpty() ? nm.find(s.autoUuid) : std::nullopt;
    if (!c)
        return;
    const NMStringMap was = pnvDefaultsData(previous, s.autoService), shared = pnvDefaultsData(s.defaults, s.autoService);
    NMStringMap data = c->data;
    QString error;
    for (const QStringList &setting : SharedSettings)
        if (sameChoice(setting.first(), data.value(setting.first()), was.value(setting.first()))
            && !sameChoice(setting.first(), was.value(setting.first()), shared.value(setting.first())))
            for (const QString &k : setting)
                put(data, k, shared.value(k));
    schema(s.autoService, data);
    if (data != c->data && !nm.update(s.autoUuid, c->name, data, {}, &error, pnvAutoMarker(s))) {
        qWarning("cannot update the automatic connection: %s", qPrintable(error));
        s.refused.append(c->name);
    }
}

QString pnvAutoMarker(const PnvSubscriptionState &s)
{
    return QStringLiteral(PNV_AUTO_MARKER) + s.id;
}

bool pnvAutoWrite(PnvSubscriptionState &s, PnvConnections &nm, const QString &identity, const QJsonObject &server,
                  const QString &label, bool underBlock)
{
    const QString service = server.value(QStringLiteral("service")).toString();
    NMStringMap data = toMap(server.value(QStringLiteral("data")).toObject());
    const NMStringMap secrets = toMap(server.value(QStringLiteral("secrets")).toObject());
    const auto found = s.autoUuid.isEmpty() ? std::nullopt : nm.find(s.autoUuid);
    // The user's own keys stay the connection's; the defaults give them only to a new one.
    const NMStringMap own = found ? found->data : pnvDefaultsData(s.defaults, service);
    NMStringMap stored;
    QString error;

    if (found ? found->active || (!underBlock && pnvBlocked(s.autoUuid)) : label.isEmpty())
        return false;
    data.remove(QStringLiteral("dns"));
    data.remove(QStringLiteral("schema"));
    for (const QString &k : DefaultKeys)
        data.remove(k);
    for (const QString &k : OwnKeys)
        if (own.contains(k))
            data.insert(k, own.value(k));
    // The user's choice of where each secret is kept stays; only those kept with the profile are written.
    for (auto it = secrets.cbegin(); it != secrets.cend(); ++it) {
        const QString flags = own.value(it.key() + QStringLiteral("-flags"), QStringLiteral("0"));
        data.insert(it.key() + QStringLiteral("-flags"), flags);
        if (flags == QLatin1String("0"))
            stored.insert(it.key(), it.value());
    }
    // Never weaker than what it has: a relaxed certificate check, or a changed key of the same server, waits for the
    // user, as the merge holds them back.
    if (found) {
        bool held = false;
        if (data.value(QStringLiteral("tls-insecure")) == QLatin1String("yes")
            && found->data.value(QStringLiteral("tls-insecure")) != QLatin1String("yes")) {
            notice(s, s.autoUuid, QStringLiteral("tls-insecure"));
            held = true;
        }
        for (const QString &k : HeldKeys)
            if (identity == s.autoIdentity && !found->data.value(k).isEmpty() && data.value(k) != found->data.value(k)) {
                notice(s, s.autoUuid, k);
                held = true;
            }
        if (held)
            return false;
    }
    schema(service, data);
    if (!pnvCheckSet(service, data, secrets, &error)) {
        qWarning("the automatic connection's new set is refused: %s", qPrintable(error));
        return false;
    }
    const QString print = fingerprint(stored);
    const bool same = s.autoSecrets == print;
    if (found && data == found->data && same && found->userName == pnvAutoMarker(s)) {
        s.autoIdentity = identity;
        return true;
    }
    if (found) {
        if (!nm.update(s.autoUuid, found->name, data, same ? NMStringMap() : stored, &error, pnvAutoMarker(s))) {
            qWarning("cannot rewrite the automatic connection: %s", qPrintable(error));
            return false;
        }
    } else {
        const QString uuid = nm.create(service, label, data, stored, &error, pnvAutoMarker(s));
        if (uuid.isEmpty()) {
            qWarning("cannot create the automatic connection: %s", qPrintable(error));
            return false;
        }
        s.autoUuid = uuid;
    }
    s.autoSecrets = print;
    s.autoIdentity = identity;
    return true;
}
