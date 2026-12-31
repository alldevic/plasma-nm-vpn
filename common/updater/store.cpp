// SPDX-License-Identifier: MIT
#include "store.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>
#include <QRandomGenerator>
#include <QSaveFile>
#include <QStandardPaths>
#include <QUuid>

QString PnvSubscriptionStore::path()
{
    return QStandardPaths::writableLocation(QStandardPaths::GenericStateLocation)
        + QStringLiteral("/plasma-nm-vpn/subscriptions.json");
}

QStringList PnvSubscriptionStore::agents()
{
    return {QStringLiteral("plasma-nm-vpn"), QStringLiteral("sing-box"), QStringLiteral("clash.meta")};
}

QString PnvSubscriptionStore::agentHeader(const QString &preset)
{
    if (preset == QLatin1String("sing-box"))
        return QStringLiteral("sing-box 1.14.7 (plasma-nm-vpn)");
    if (preset == QLatin1String("clash.meta"))
        return QStringLiteral("clash.meta (plasma-nm-vpn)");
    return QStringLiteral("plasma-nm-vpn/" PNV_VERSION);
}

QString PnvSubscriptionStore::newHwid()
{
    quint64 a = QRandomGenerator::system()->generate64(), b = QRandomGenerator::system()->generate64();
    return QStringLiteral("%1%2").arg(a, 16, 16, QLatin1Char('0')).arg(b, 16, 16, QLatin1Char('0'));
}

static QJsonObject toJson(const PnvSubscriptionState &s)
{
    return {{QStringLiteral("id"), s.id},
            {QStringLiteral("url"), s.url},
            {QStringLiteral("hwid"), s.hwid},
            {QStringLiteral("hwid-id"), s.hwidId},
            {QStringLiteral("last-fetch"), s.lastFetch},
            {QStringLiteral("last-success"), s.lastSuccess},
            {QStringLiteral("last-error"), s.lastError},
            {QStringLiteral("failures"), s.failures},
            {QStringLiteral("expiry-notified"), s.expiryNotified},
            {QStringLiteral("traffic-notified"), s.trafficNotified},
            {QStringLiteral("title"), s.title},
            {QStringLiteral("announce"), s.announce},
            {QStringLiteral("support"), s.support},
            {QStringLiteral("web-page"), s.webPage},
            {QStringLiteral("other-urls"), QJsonArray::fromStringList(s.otherUrls)},
            {QStringLiteral("upload"), s.upload},
            {QStringLiteral("download"), s.download},
            {QStringLiteral("total"), s.total},
            {QStringLiteral("expire"), s.expire},
            {QStringLiteral("update-hours"), s.updateHours},
            {QStringLiteral("routing-ignored"), s.routingIgnored},
            {QStringLiteral("servers"), s.servers},
            {QStringLiteral("measured"), s.measured},
            {QStringLiteral("successes"), s.successes},
            {QStringLiteral("auto"), QJsonObject{{QStringLiteral("on"), s.autoChoice}, {QStringLiteral("uuid"), s.autoUuid},
                                                 {QStringLiteral("identity"), s.autoIdentity},
                                                 {QStringLiteral("service"), s.autoService},
                                                 {QStringLiteral("secrets"), s.autoSecrets},
                                                 {QStringLiteral("at"), s.autoAt}}},
            {QStringLiteral("switch"), s.switchServer},
            {QStringLiteral("start"), QJsonObject{{QStringLiteral("server"), s.start}, {QStringLiteral("uuid"), s.startUuid}}},
            {QStringLiteral("skipped"), s.skipped},
            {QStringLiteral("defaults"), s.defaults},
            {QStringLiteral("managed"), s.managed},
            {QStringLiteral("chosen"), QJsonArray::fromStringList(s.chosen)},
            {QStringLiteral("tombstones"), QJsonArray::fromStringList(s.tombstones)},
            {QStringLiteral("fresh"), QJsonArray::fromStringList(s.fresh)},
            {QStringLiteral("known"), QJsonArray::fromStringList(s.known)},
            {QStringLiteral("notices"), s.notices}};
}

static PnvSubscriptionState fromJson(const QJsonObject &o)
{
    PnvSubscriptionState s;
    s.id = o.value(QStringLiteral("id")).toString();
    s.url = o.value(QStringLiteral("url")).toString();
    s.hwid = o.value(QStringLiteral("hwid")).toBool();
    s.hwidId = o.value(QStringLiteral("hwid-id")).toString();
    s.lastFetch = o.value(QStringLiteral("last-fetch")).toInteger();
    s.lastSuccess = o.value(QStringLiteral("last-success")).toInteger();
    s.lastError = o.value(QStringLiteral("last-error")).toString();
    s.failures = o.value(QStringLiteral("failures")).toInt();
    s.expiryNotified = o.value(QStringLiteral("expiry-notified")).toBool();
    s.trafficNotified = o.value(QStringLiteral("traffic-notified")).toInt();
    s.title = o.value(QStringLiteral("title")).toString();
    s.announce = o.value(QStringLiteral("announce")).toString();
    s.support = o.value(QStringLiteral("support")).toString();
    s.webPage = o.value(QStringLiteral("web-page")).toString();
    for (const QJsonValue &v : o.value(QStringLiteral("other-urls")).toArray())
        s.otherUrls.append(v.toString());
    s.upload = o.value(QStringLiteral("upload")).toInteger();
    s.download = o.value(QStringLiteral("download")).toInteger();
    s.total = o.value(QStringLiteral("total")).toInteger();
    s.expire = o.value(QStringLiteral("expire")).toInteger();
    s.updateHours = o.value(QStringLiteral("update-hours")).toInt();
    s.routingIgnored = o.value(QStringLiteral("routing-ignored")).toBool();
    s.servers = o.value(QStringLiteral("servers")).toArray();
    s.measured = o.value(QStringLiteral("measured")).toObject();
    s.successes = o.value(QStringLiteral("successes")).toObject();
    const QJsonObject a = o.value(QStringLiteral("auto")).toObject();
    s.autoChoice = a.value(QStringLiteral("on")).toBool();
    s.autoUuid = a.value(QStringLiteral("uuid")).toString();
    s.autoIdentity = a.value(QStringLiteral("identity")).toString();
    s.autoService = a.value(QStringLiteral("service")).toString();
    s.autoSecrets = a.value(QStringLiteral("secrets")).toString();
    s.autoAt = a.value(QStringLiteral("at")).toInteger();
    s.switchServer = o.value(QStringLiteral("switch")).toBool();
    const QJsonObject start = o.value(QStringLiteral("start")).toObject();
    s.start = start.value(QStringLiteral("server")).toString();
    s.startUuid = start.value(QStringLiteral("uuid")).toString();
    s.skipped = o.value(QStringLiteral("skipped")).toArray();
    s.defaults = o.value(QStringLiteral("defaults")).toObject();
    s.managed = o.value(QStringLiteral("managed")).toObject();
    const auto list = [&o](const char *key) {
        QStringList out;
        for (const QJsonValue &v : o.value(QLatin1String(key)).toArray())
            out.append(v.toString());
        return out;
    };
    s.chosen = list("chosen");
    s.tombstones = list("tombstones");
    s.fresh = list("fresh");
    s.known = list("known");
    s.notices = o.value(QStringLiteral("notices")).toArray();
    if (s.hwidId.isEmpty())
        s.hwidId = PnvSubscriptionStore::newHwid();
    return s;
}

bool PnvSubscriptionStore::load(QString *error)
{
    QFile file(path());

    m_items.clear();
    m_networks = {};
    if (!file.exists())
        return true;
    if (!file.open(QIODevice::ReadOnly)) {
        if (error)
            *error = file.errorString();
        return false;
    }
    const QJsonDocument doc = QJsonDocument::fromJson(file.readAll());
    if (!doc.isObject() || doc.object().value(QStringLiteral("version")).toInt() != 1) {
        if (error)
            *error = QStringLiteral("%1 is not a state file of version 1").arg(path());
        return false;
    }
    for (const QJsonValue &v : doc.object().value(QStringLiteral("subscriptions")).toArray())
        m_items.append(fromJson(v.toObject()));
    const QJsonObject networks = doc.object().value(QStringLiteral("networks")).toObject();
    m_networks.start = networks.value(QStringLiteral("start")).toString();
    m_networks.startUuid = networks.value(QStringLiteral("start-uuid")).toString();
    m_networks.without = networks.value(QStringLiteral("without")).toVariant().toStringList();
    return true;
}

bool PnvSubscriptionStore::save(QString *error) const
{
    QJsonArray array;
    for (const PnvSubscriptionState &s : m_items)
        array.append(toJson(s));
    const QJsonObject networks{{QStringLiteral("start"), m_networks.start}, {QStringLiteral("start-uuid"), m_networks.startUuid},
                               {QStringLiteral("without"), QJsonArray::fromStringList(m_networks.without)}};
    QDir().mkpath(QFileInfo(path()).path());
    QSaveFile file(path());
    if (!file.open(QIODevice::WriteOnly) || !file.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner)
        || file.write(QJsonDocument(QJsonObject{{QStringLiteral("version"), 1}, {QStringLiteral("subscriptions"), array},
                                                {QStringLiteral("networks"), networks}})
                          .toJson(QJsonDocument::Compact))
            < 0
        || !file.commit()) {
        if (error)
            *error = file.errorString();
        return false;
    }
    return true;
}

QList<PnvSubscriptionState> &PnvSubscriptionStore::all()
{
    return m_items;
}

PnvNetworkState &PnvSubscriptionStore::networks()
{
    return m_networks;
}

PnvSubscriptionState *PnvSubscriptionStore::find(const QString &id)
{
    for (PnvSubscriptionState &s : m_items)
        if (s.id == id)
            return &s;
    return nullptr;
}

PnvSubscriptionState &PnvSubscriptionStore::add(const QString &url)
{
    PnvSubscriptionState s;
    s.id = QUuid::createUuid().toString(QUuid::WithoutBraces);
    s.url = url;
    s.hwidId = newHwid();
    m_items.append(s);
    return m_items.last();
}

bool PnvSubscriptionStore::remove(const QString &id)
{
    for (int i = 0; i < m_items.size(); i++)
        if (m_items[i].id == id) {
            m_items.removeAt(i);
            return true;
        }
    return false;
}
