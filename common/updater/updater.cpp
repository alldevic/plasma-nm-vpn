// SPDX-License-Identifier: MIT
#include "updater.h"

#include <KLocalizedString>
#include <KNotification>
#include <QDateTime>
#include <QJsonDocument>
#include <QJsonObject>
#include <QUrl>

#include "explain.h"
#include "parse.h"

// Retried after a failure within this, and notified once this many have failed in a row.
static constexpr qint64 RetryAfter = 30 * 60;
static constexpr int FailingAfter = 3;
static constexpr qint64 ExpiringWithin = 3 * 86400;

static qint64 now()
{
    return QDateTime::currentSecsSinceEpoch();
}

PnvUpdater::PnvUpdater(QObject *parent)
    : QObject(parent)
{
    QString error;
    if (!m_store.load(&error))
        qWarning("%s", qPrintable(error));
    connect(&m_timer, &QTimer::timeout, this, &PnvUpdater::tick);
    // The first round after login waits for the connections that come up by themselves (9.18).
    const int delay = qEnvironmentVariableIsSet("PNV_UPDATER_DELAY") ? qEnvironmentVariableIntValue("PNV_UPDATER_DELAY") : 90;
    QTimer::singleShot(delay * 1000, this, [this] {
        tick();
        m_timer.start(10 * 60 * 1000);
    });
}

PnvSubscriptionState *PnvUpdater::subscription(const QString &id)
{
    PnvSubscriptionState *s = m_store.find(id);
    if (!s && calledFromDBus())
        sendErrorReply(QStringLiteral("io.github.alldevic.PlasmaNmVpn.Error.NoSuch"), QStringLiteral("no such subscription"));
    return s;
}

void PnvUpdater::save()
{
    QString error;
    if (!m_store.save(&error))
        qWarning("cannot save the subscriptions: %s", qPrintable(error));
}

QString PnvUpdater::Add(const QString &url, const QString &agent, bool hwid)
{
    const QString refused = pnvRefuseUrl(url);
    if (!refused.isEmpty()) {
        if (calledFromDBus())
            sendErrorReply(QStringLiteral("io.github.alldevic.PlasmaNmVpn.Error.Refused"), refused);
        return {};
    }
    PnvSubscriptionState &s = m_store.add(url.trimmed());
    if (PnvSubscriptionStore::agents().contains(agent))
        s.agent = agent;
    s.hwid = hwid;
    const QString id = s.id;
    save();
    fetch(id);
    return id;
}

void PnvUpdater::Remove(const QString &id)
{
    if (m_store.remove(id)) {
        save();
        Q_EMIT Changed(id);
    }
}

void PnvUpdater::Update(const QString &id)
{
    if (subscription(id))
        fetch(id);
}

void PnvUpdater::fetch(const QString &id)
{
    PnvSubscriptionState *s = m_store.find(id);
    if (!s || m_running.contains(id))
        return;
    QList<QPair<QString, QString>> headers{{QStringLiteral("User-Agent"), PnvSubscriptionStore::agentHeader(s->agent)}};
    if (s->hwid)
        headers << qMakePair(QStringLiteral("x-hwid"), s->hwidId) << qMakePair(QStringLiteral("x-device-os"), QStringLiteral("Linux"));
    const bool first = s->lastSuccess == 0;
    auto *client = new PnvFetchClient(this);
    m_running.insert(id);
    connect(client, &PnvFetchClient::done, this, [this, client, id, first](const PnvFetchAnswer &answer) {
        client->deleteLater();
        m_running.remove(id);
        fetched(id, first, answer);
    });
    client->fetch(s->url, headers);
}

void PnvUpdater::fetched(const QString &id, bool first, const PnvFetchAnswer &answer)
{
    PnvSubscriptionState *s = m_store.find(id);
    if (!s)
        return;
    QString error = pnvExplainFetch(answer, *s, first);
    s->lastFetch = now();
    if (error.isEmpty() && !pnvApplyResponse(*s, answer.body, answer.headers, &error))
        error = i18nc("@info", "The panel's answer is not a subscription: %1", error);
    if (error.isEmpty()) {
        s->lastSuccess = s->lastFetch;
        s->failures = 0;
        s->lastError.clear();
    } else {
        // Never wiped on a failed fetch: the servers stay as they were (9.19).
        s->lastError = error;
        if (++s->failures == FailingAfter)
            KNotification::event(QStringLiteral("subscriptionFailing"), i18nc("@title", "Subscription not updated"),
                                 i18nc("@info", "%1: %2", s->title.isEmpty() ? QUrl(s->url).host() : s->title, error),
                                 QStringLiteral("network-vpn"), KNotification::Persistent);
    }
    save();
    Q_EMIT Changed(id);
}

void PnvUpdater::tick()
{
    bool changed = false;
    for (PnvSubscriptionState &s : m_store.all()) {
        const qint64 interval = s.failures ? RetryAfter : qint64(s.updateHours > 0 ? s.updateHours : 24) * 3600;
        if (now() - s.lastFetch >= interval)
            fetch(s.id);
        if (s.expire > 0 && s.expire - now() < ExpiringWithin && !s.expiryNotified) {
            KNotification::event(QStringLiteral("subscriptionExpiring"), i18nc("@title", "Subscription expiring"),
                                 i18nc("@info", "%1 expires on %2.", s.title.isEmpty() ? QUrl(s.url).host() : s.title,
                                       QLocale().toString(QDateTime::fromSecsSinceEpoch(s.expire), QLocale::ShortFormat)),
                                 QStringLiteral("network-vpn"));
            s.expiryNotified = true;
            changed = true;
        }
    }
    if (changed)
        save();
}

QString PnvUpdater::List()
{
    QJsonArray list;
    for (const PnvSubscriptionState &s : m_store.all())
        list.append(QJsonObject{{QStringLiteral("id"), s.id},
                                {QStringLiteral("host"), QUrl(s.url).host()},
                                {QStringLiteral("title"), s.title},
                                {QStringLiteral("agent"), s.agent},
                                {QStringLiteral("hwid"), s.hwid},
                                {QStringLiteral("last-fetch"), s.lastFetch},
                                {QStringLiteral("last-success"), s.lastSuccess},
                                {QStringLiteral("last-error"), s.lastError},
                                {QStringLiteral("upload"), s.upload},
                                {QStringLiteral("download"), s.download},
                                {QStringLiteral("total"), s.total},
                                {QStringLiteral("expire"), s.expire},
                                {QStringLiteral("update-hours"), s.updateHours},
                                {QStringLiteral("announce"), s.announce},
                                {QStringLiteral("support"), s.support},
                                {QStringLiteral("web-page"), s.webPage},
                                {QStringLiteral("other-urls"), QJsonArray::fromStringList(s.otherUrls)},
                                {QStringLiteral("routing-ignored"), s.routingIgnored},
                                {QStringLiteral("servers"), s.servers.size()},
                                {QStringLiteral("skipped"), s.skipped.size()}});
    return QString::fromUtf8(QJsonDocument(list).toJson(QJsonDocument::Compact));
}

QString PnvUpdater::Servers(const QString &id)
{
    const PnvSubscriptionState *s = subscription(id);
    if (!s)
        return {};
    QJsonArray servers;
    for (const QJsonValue &v : s->servers) {
        QJsonObject o = v.toObject();
        o.remove(QStringLiteral("secrets"));
        servers.append(o);
    }
    return QString::fromUtf8(QJsonDocument(QJsonObject{{QStringLiteral("servers"), servers}, {QStringLiteral("skipped"), s->skipped}})
                                 .toJson(QJsonDocument::Compact));
}

void PnvUpdater::ImportResponse(const QString &id, const QString &body)
{
    PnvSubscriptionState *s = subscription(id);
    QString error;
    if (!s)
        return;
    if (!pnvApplyResponse(*s, body.toUtf8(), {}, &error)) {
        if (calledFromDBus())
            sendErrorReply(QStringLiteral("io.github.alldevic.PlasmaNmVpn.Error.Refused"), error);
        return;
    }
    s->lastError.clear();
    save();
    Q_EMIT Changed(id);
}

void PnvUpdater::SetHwid(const QString &id, bool on)
{
    if (PnvSubscriptionState *s = subscription(id)) {
        s->hwid = on;
        save();
        Q_EMIT Changed(id);
    }
}

void PnvUpdater::ResetHwid(const QString &id)
{
    if (PnvSubscriptionState *s = subscription(id)) {
        s->hwidId = PnvSubscriptionStore::newHwid();
        save();
        Q_EMIT Changed(id);
    }
}

void PnvUpdater::SetAgent(const QString &id, const QString &agent)
{
    PnvSubscriptionState *s = subscription(id);
    if (!s)
        return;
    if (!PnvSubscriptionStore::agents().contains(agent)) {
        if (calledFromDBus())
            sendErrorReply(QStringLiteral("io.github.alldevic.PlasmaNmVpn.Error.Refused"), QStringLiteral("unknown agent"));
        return;
    }
    s->agent = agent;
    save();
    Q_EMIT Changed(id);
}
