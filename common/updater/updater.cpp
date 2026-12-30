// SPDX-License-Identifier: MIT
#include "updater.h"

#include <KLocalizedString>
#include <KNotification>
#include <NetworkManagerQt/Connection>
#include <NetworkManagerQt/Settings>
#include <NetworkManagerQt/ActiveConnection>
#include <NetworkManagerQt/Ipv4Setting>
#include <NetworkManagerQt/Manager>
#include <NetworkManagerQt/VpnSetting>
#include <QDBusConnection>
#include <QDBusMessage>
#include <QDBusPendingReply>
#include <QDBusReply>
#include <QDateTime>
#include <QJsonArray>
#include <QJsonDocument>
#include <QFile>
#include <QHostAddress>
#include <QJsonObject>
#include <QLocalSocket>
#include <QProcess>
#include <QStandardPaths>
#include <QUrl>
#include <QUuid>

#include <memory>

#include "explain.h"
#include "importlink.h"
#include "merge.h"
#include "parse.h"
#include "pnv-profile.h"
#include "startvpn.h"

// Retried after a failure within this, and notified once this many have failed in a row.
static constexpr qint64 RetryAfter = 30 * 60;
static constexpr int FailingAfter = 3;
static constexpr qint64 ExpiringWithin = 3 * 86400;
// The automatic choice (11.17): a round of probes this often; a result older than FreshS is not applied; a success
// within RecentS ranks a server first.
static constexpr qint64 AutoEveryS = 3 * 3600;
static constexpr qint64 FreshS = 3600;
static constexpr qint64 RecentS = 7 * 86400;

// Provider text in a notification, which shows markup: no control or format characters, at most 64, escaped.
static QString clean(const QString &text)
{
    QList<char32_t> kept;
    for (const char32_t c : text.toUcs4())
        if (QChar::category(c) != QChar::Other_Control && QChar::category(c) != QChar::Other_Format)
            kept.append(c);
    return QString::fromUcs4(kept.constData(), qMin<qsizetype>(kept.size(), 64)).toHtmlEscaped();
}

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
    m_startTimer.setSingleShot(true);
    m_startTimer.setInterval(2000);
    connect(&m_startTimer, &QTimer::timeout, this, &PnvUpdater::placeAtStart);
    connect(NetworkManager::settingsNotifier(), &NetworkManager::SettingsNotifier::connectionAdded, &m_startTimer,
            qOverload<>(&QTimer::start));
    connect(NetworkManager::settingsNotifier(), &NetworkManager::SettingsNotifier::connectionRemoved, &m_startTimer,
            qOverload<>(&QTimer::start));
    m_startTimer.start();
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
    m_startTimer.start();
}

void PnvUpdater::SetStart(const QString &id, const QString &server)
{
    PnvSubscriptionState *s = subscription(id);
    if (!s)
        return;
    for (PnvSubscriptionState &other : m_store.all())
        if (&other != s && !other.start.isEmpty()) {
            other.start.clear();
            Q_EMIT Changed(other.id);
        }
    s->start = server;
    save();
    Q_EMIT Changed(id);
}

void PnvUpdater::placeAtStart()
{
    QSet<QString> ours;
    QString target;
    PnvSubscriptionState *holder = nullptr;
    bool changed = false;
    for (PnvSubscriptionState &s : m_store.all()) {
        if (!s.startUuid.isEmpty())
            ours << s.startUuid;
        if (s.start.isEmpty() || holder)
            continue;
        const QString uuid = s.start == QLatin1String("auto")
            ? (s.autoChoice ? s.autoUuid : QString())
            : s.managed.value(s.start).toObject().value(QStringLiteral("uuid")).toString();
        const std::optional<bool> exists = uuid.isEmpty() ? std::optional<bool>(false) : m_nm.exists(uuid);
        if (!exists)
            return;
        if (!*exists) {
            // Its server unchecked, its connection deleted: no VPN at start.
            s.start.clear();
            changed = true;
            continue;
        }
        target = uuid;
        holder = &s;
    }
    QStringList refused;
    for (const NetworkManager::Connection::Ptr &c : target.isEmpty() && ours.isEmpty() ? NetworkManager::Connection::List() : NetworkManager::listConnections()) {
        const QDBusMessage get = QDBusMessage::createMethodCall(QStringLiteral("org.freedesktop.NetworkManager"), c->path(),
                                                                QStringLiteral("org.freedesktop.NetworkManager.Settings.Connection"),
                                                                QStringLiteral("GetSettings"));
        const QDBusReply<NMVariantMapMap> reply = QDBusConnection::systemBus().call(get, QDBus::Block, 10000);
        if (!reply.isValid())
            continue;
        NMVariantMapMap settings = reply.value();
        const std::optional<QStringList> next = pnvStartSecondaries(settings, target, ours);
        QVariantMap connection = settings.value(QStringLiteral("connection"));
        if (!next || *next == connection.value(QStringLiteral("secondaries")).toStringList())
            continue;
        // Unchanged otherwise, secrets left out: NM keeps the stored ones.
        connection.insert(QStringLiteral("secondaries"), *next);
        settings.insert(QStringLiteral("connection"), connection);
        QDBusPendingReply<> update = c->update(settings);
        update.waitForFinished();
        if (update.isError()) {
            refused << connection.value(QStringLiteral("id")).toString();
            qWarning("the VPN at start not set on %s: %s", qPrintable(c->uuid()), qPrintable(update.error().message()));
        }
    }
    changed = changed || refused != m_startRefused;
    m_startRefused = refused;
    for (PnvSubscriptionState &s : m_store.all()) {
        const QString placed = &s == holder ? target : QString();
        if (s.startUuid != placed) {
            s.startUuid = placed;
            changed = true;
        }
    }
    if (!changed)
        return;
    QString error;
    if (!m_store.save(&error))
        qWarning("cannot save the subscriptions: %s", qPrintable(error));
    for (const PnvSubscriptionState &s : m_store.all())
        Q_EMIT Changed(s.id);
}

QString PnvUpdater::Add(const QString &url, bool hwid)
{
    const QString refused = pnvRefuseUrl(url);
    if (!refused.isEmpty()) {
        if (calledFromDBus())
            sendErrorReply(QStringLiteral("io.github.alldevic.PlasmaNmVpn.Error.Refused"), refused);
        return {};
    }
    PnvSubscriptionState &s = m_store.add(url.trimmed());
    s.hwid = hwid;
    const QString id = s.id;
    save();
    fetch(id);
    return id;
}

void PnvUpdater::Remove(const QString &id, bool withConnections)
{
    PnvSubscriptionState *s = m_store.find(id);
    // Its VPN at start out of the networks first: the state that remembers it goes.
    if (s && !s->startUuid.isEmpty()) {
        s->start.clear();
        placeAtStart();
        s = m_store.find(id);
    }
    if (s && withConnections) {
        for (auto it = s->managed.begin(); it != s->managed.end(); ++it)
            m_nm.remove(it.value().toObject().value(QStringLiteral("uuid")).toString());
        if (!s->autoUuid.isEmpty())
            m_nm.remove(s->autoUuid);
    }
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
    const QStringList agents = PnvSubscriptionStore::agents();
    const bool first = s->lastSuccess == 0;
    auto answers = std::make_shared<QList<PnvFetchAnswer>>(agents.size());
    auto left = std::make_shared<qsizetype>(agents.size());
    m_running.insert(id);
    // Every format at once: panels give some servers in one format only.
    for (qsizetype i = 0; i < agents.size(); i++) {
        QList<QPair<QString, QString>> headers{{QStringLiteral("User-Agent"), PnvSubscriptionStore::agentHeader(agents[i])}};
        if (s->hwid)
            headers << qMakePair(QStringLiteral("x-hwid"), s->hwidId) << qMakePair(QStringLiteral("x-device-os"), QStringLiteral("Linux"));
        auto *client = new PnvFetchClient(this);
        connect(client, &PnvFetchClient::done, this, [this, client, id, first, answers, left, i](const PnvFetchAnswer &answer) {
            client->deleteLater();
            (*answers)[i] = answer;
            if (--*left)
                return;
            m_running.remove(id);
            fetched(id, first, *answers);
        });
        client->fetch(s->url, headers);
    }
}

void PnvUpdater::fetched(const QString &id, bool first, const QList<PnvFetchAnswer> &answers)
{
    PnvSubscriptionState *s = m_store.find(id);
    if (!s)
        return;
    // The servers may have changed: their latency is measured again on demand.
    m_latency.remove(id);
    if (PnvSubscriptionState *changed = subscription(id))
        changed->measured = {};
    QString error;
    QList<PnvSubscriptionState> parsed;
    for (const PnvFetchAnswer &answer : answers) {
        PnvSubscriptionState part = *s;
        QString reason = pnvExplainFetch(answer, *s, first);
        if (reason.isEmpty() && !pnvApplyResponse(part, answer.body, answer.headers, &reason))
            reason = i18nc("@info", "The panel's answer is not a subscription: %1", reason);
        if (reason.isEmpty())
            parsed << part;
        else if (error.isEmpty())
            error = reason;
    }
    s->lastFetch = now();
    if (!parsed.isEmpty()) {
        pnvCombine(*s, parsed);
        s->lastSuccess = s->lastFetch;
        s->failures = 0;
        s->lastError.clear();
        merge(*s, first);
    } else {
        // Never wiped on a failed fetch: the servers stay as they were (9.19).
        s->lastError = error;
        if (++s->failures == FailingAfter)
            KNotification::event(QStringLiteral("subscriptionFailing"), i18nc("@title", "Subscription not updated"),
                                 i18nc("@info", "%1: %2", clean(s->title.isEmpty() ? QUrl(s->url).host() : s->title),
                                       error.toHtmlEscaped()),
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
                                 i18nc("@info", "%1 expires on %2.", clean(s.title.isEmpty() ? QUrl(s.url).host() : s.title),
                                       QLocale().toString(QDateTime::fromSecsSinceEpoch(s.expire), QLocale::ShortFormat)),
                                 QStringLiteral("network-vpn"));
            s.expiryNotified = true;
            changed = true;
        }
        if (s.autoChoice && m_nm.exists(s.autoUuid) == false) {
            // The user deleted the "(auto)" connection: the choice is off.
            s.autoChoice = false;
            s.autoUuid.clear();
            s.autoIdentity.clear();
            changed = true;
            Q_EMIT Changed(s.id);
        } else if (s.autoChoice && now() - s.autoAt >= AutoEveryS) {
            autoRound(s);
        }
    }
    if (changed)
        save();
}

QString PnvUpdater::Version()
{
    return QStringLiteral(PNV_VERSION);
}

QString PnvUpdater::ImportLink(const QString &text, const QString &name, const QString &defaults)
{
    const auto answer = [](const QJsonObject &o) {
        return QString::fromUtf8(QJsonDocument(o).toJson(QJsonDocument::Compact));
    };
    const PnvImportedLink link = pnvImportLink(text, name, defaults);
    if (!link.error.isEmpty())
        return answer({{QStringLiteral("error"), link.error}, {QStringLiteral("detail"), link.detail}});
    QJsonObject out{{QStringLiteral("service"), link.service}, {QStringLiteral("warnings"), QJsonArray::fromStringList(link.warnings)}};
    if (const auto found = m_nm.findServer(link.service, link.data)) {
        out.insert(QStringLiteral("uuid"), found->first);
        out.insert(QStringLiteral("name"), found->second);
        out.insert(QStringLiteral("exists"), true);
        return answer(out);
    }
    QString error;
    const QString uuid = m_nm.create(link.service, link.name, link.data, link.secrets, &error);
    if (uuid.isEmpty()) {
        // NM's message names no secret: it refuses the settings, it does not echo them.
        qWarning("cannot create an imported connection: %s", qPrintable(error));
        return answer({{QStringLiteral("error"), QStringLiteral("not-created")}, {QStringLiteral("detail"), error}});
    }
    out.insert(QStringLiteral("uuid"), uuid);
    out.insert(QStringLiteral("name"), link.name);
    out.insert(QStringLiteral("exists"), false);
    return answer(out);
}

static bool ownProxySession(const QString &probed = {});
static bool anyBlock();

// The choice waits for a session of the user's to probe through (design.md, "The choice paused").
static bool autoPaused(const PnvSubscriptionState &s)
{
    return s.autoChoice && s.autoService != QLatin1String(PNV_SERVICE_AMNEZIAWG) && (!ownProxySession(s.autoService) || anyBlock());
}

QString PnvUpdater::List()
{
    QJsonArray list;
    for (const PnvSubscriptionState &s : m_store.all())
        list.append(QJsonObject{{QStringLiteral("id"), s.id},
                                {QStringLiteral("host"), QUrl(s.url).host()},
                                {QStringLiteral("title"), s.title},
                                {QStringLiteral("hwid"), s.hwid},
                                {QStringLiteral("start"), s.start},
                                {QStringLiteral("switch"), s.switchServer},
                                {QStringLiteral("start-refused"), QJsonArray::fromStringList(s.start.isEmpty() ? QStringList() : m_startRefused)},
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
                                {QStringLiteral("defaults"), s.defaults},
                                {QStringLiteral("servers"), s.servers.size()},
                                {QStringLiteral("skipped"), s.skipped.size()},
                                {QStringLiteral("auto"), QJsonObject{{QStringLiteral("on"), s.autoChoice},
                                                                     {QStringLiteral("uuid"), s.autoUuid},
                                                                     {QStringLiteral("identity"), s.autoIdentity},
                                                                     {QStringLiteral("at"), s.autoAt},
                                                                     {QStringLiteral("paused"), autoPaused(s)}}}});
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
        const QString identity = o.value(QStringLiteral("identity")).toString();
        o.remove(QStringLiteral("secrets"));
        o.insert(QStringLiteral("chosen"), s->chosen.contains(identity));
        o.insert(QStringLiteral("new"), s->fresh.contains(identity));
        o.insert(QStringLiteral("uuid"), s->managed.value(identity).toObject().value(QStringLiteral("uuid")));
        // The server in use (11.16): its connection is up.
        const QString uuid = s->managed.value(identity).toObject().value(QStringLiteral("uuid")).toString();
        const QString automatic = s->autoChoice && s->autoIdentity == identity ? s->autoUuid : QString();
        for (const NetworkManager::ActiveConnection::Ptr &ac : NetworkManager::activeConnections())
            if (((!uuid.isEmpty() && ac->uuid() == uuid) || (!automatic.isEmpty() && ac->uuid() == automatic))
                && ac->state() == NetworkManager::ActiveConnection::Activated)
                o.insert(QStringLiteral("inUse"), true);
        if (s->successes.contains(identity))
            o.insert(QStringLiteral("lastSuccess"), s->successes.value(identity));
        if (m_latency.value(id).contains(identity))
            o.insert(QStringLiteral("latency"), m_latency.value(id).value(identity));
        else if (s->measured.contains(identity))
            o.insert(QStringLiteral("latency"), s->measured.value(identity));
        servers.append(o);
    }
    QJsonArray before;
    for (const NetworkManager::ActiveConnection::Ptr &ac : outdated(*s))
        before.append(ac->id());
    return QString::fromUtf8(QJsonDocument(QJsonObject{{QStringLiteral("servers"), servers},
                                                       {QStringLiteral("overrides"), pnvOverrides(*s, m_nm)},
                                                       {QStringLiteral("outdated"), before},
                                                       {QStringLiteral("skipped"), s->skipped},
                                                       {QStringLiteral("notices"), s->notices}})
                                 .toJson(QJsonDocument::Compact));
}

#define PROBES 8
// Through a session: the fetch socket takes four connections per user (MaxConnectionsPerSource), one left for a fetch.
#define PROBES_THROUGH 3
#define PROBE_MS 15000

/* A connection of ours that routes by a mode while it carries the default route: a probe follows the routing table,
 * and such a session sends a server's address directly (0.4.1). Its name, or nothing. */
static QString splitSession()
{
    for (const NetworkManager::ActiveConnection::Ptr &ac : NetworkManager::activeConnections()) {
        if (!ac->vpn() || !ac->connection())
            continue;
        const auto settings = ac->connection()->settings();
        const auto vpn = settings->setting(NetworkManager::Setting::Vpn).staticCast<NetworkManager::VpnSetting>();
        const auto ip4 = settings->setting(NetworkManager::Setting::Ipv4).staticCast<NetworkManager::Ipv4Setting>();
        if (vpn && vpn->serviceType().startsWith(QLatin1String("org.freedesktop.NetworkManager.pnv."))
            && !vpn->data().value(QStringLiteral("routing")).isEmpty() && !(ip4 && ip4->neverDefault()))
            return settings->id();
    }
    return {};
}

/* A proxy core's session of this user's, up: its fetch inbound carries the probes, by the fetch service, which runs
 * them where they reach nothing else (11.15). For a QUIC server's probes, sing-box's only: xray's inbound takes no
 * UDP (11.18). */
static bool ownProxySession(const QString &probed)
{
    const bool quic = probed == QLatin1String(PNV_SERVICE_HYSTERIA2) || probed == QLatin1String(PNV_SERVICE_TUIC);
    const QString me = qEnvironmentVariable("USER");
    for (const NetworkManager::ActiveConnection::Ptr &ac : NetworkManager::activeConnections()) {
        if (!ac->vpn() || !ac->connection() || ac->state() != NetworkManager::ActiveConnection::Activated)
            continue;
        const auto settings = ac->connection()->settings();
        const auto vpn = settings->setting(NetworkManager::Setting::Vpn).staticCast<NetworkManager::VpnSetting>();
        const QStringList owners = settings->permissions().keys();
        if (vpn && vpn->serviceType().startsWith(QLatin1String("org.freedesktop.NetworkManager.pnv."))
            && vpn->serviceType() != QLatin1String(PNV_SERVICE_AMNEZIAWG)
            && !(quic && vpn->serviceType() == QLatin1String(PNV_SERVICE_VLESS)) && owners == QStringList{me})
            return true;
    }
    return false;
}

void PnvUpdater::Measure(const QString &id)
{
    const PnvSubscriptionState *s = subscription(id);
    if (!s)
        return;
    const bool through = ownProxySession();
    if (const QString split = splitSession(); !split.isEmpty() && !through) {
        if (calledFromDBus())
            sendErrorReply(QStringLiteral("io.github.alldevic.PlasmaNmVpn.Error.Refused"),
                           i18nc("@info", "Not measured while “%1” routes by a mode: the probes would go past the VPN. "
                                          "Choose “All traffic through the VPN” for it, or disconnect it, to measure.",
                                 split));
        return;
    }
    measure(id, {}, through);
}

// The subscription's servers (only these, when given) probed, in parallel.
void PnvUpdater::measure(const QString &id, const QStringList &only, bool through)
{
    const PnvSubscriptionState *s = m_store.find(id);
    QHash<QString, QJsonObject> &results = m_latency[id];
    results.clear();
    for (const QJsonValue &v : s->servers) {
        const QJsonObject server = v.toObject();
        const QString identity = server.value(QStringLiteral("identity")).toString();
        const QString service = server.value(QStringLiteral("service")).toString();
        if (!only.isEmpty() && !only.contains(identity))
            continue;
        // AmneziaWG's core needs a TUN and the privilege to make one: not measured (10.7).
        if (service == QLatin1String(PNV_SERVICE_AMNEZIAWG)) {
            results.insert(identity, {{QStringLiteral("error"), QStringLiteral("not measured")}});
            continue;
        }
        QJsonObject data = server.value(QStringLiteral("data")).toObject();
        const QString dns = s->defaults.value(QStringLiteral("dns")).toString();
        if (!dns.isEmpty() && !data.contains(QStringLiteral("dns")))
            data.insert(QStringLiteral("dns"), dns);
        const QJsonObject input{{QStringLiteral("service"), service}, {QStringLiteral("data"), data},
                                {QStringLiteral("secrets"), server.value(QStringLiteral("secrets"))}};
        const QString program = service == QLatin1String(PNV_SERVICE_VLESS)
            ? QStringLiteral("/usr/lib/plasma-nm-vpn/plasma-nm-vpn-service-xray")
            : QStringLiteral("/usr/lib/plasma-nm-vpn/plasma-nm-vpn-service-sb");
        results.insert(identity, {{QStringLiteral("measuring"), true}});
        m_probes.append({id, identity, program, QJsonDocument(input).toJson(QJsonDocument::Compact), through});
    }
    Q_EMIT Changed(id);
    while (m_probing < (through ? PROBES_THROUGH : PROBES) && !m_probes.isEmpty())
        probeNext();
}

/* One probe: the protocol's daemon in --probe mode as the user, in a scope of its own, which the watcher of the
 * applications that go directly never matches (its name is not an app-…). */
void PnvUpdater::probeDone(const Probe &p, const QJsonObject &out)
{
    m_probing--;
    if (m_latency.contains(p.id) && m_latency[p.id].contains(p.identity)) {
        QJsonObject result = out.contains(QStringLiteral("ms")) || out.contains(QStringLiteral("error"))
            ? out
            : QJsonObject{{QStringLiteral("error"), QStringLiteral("no answer")}};
        result.insert(QStringLiteral("at"), QDateTime::currentSecsSinceEpoch());
        result.insert(QStringLiteral("through"), p.through);
        m_latency[p.id][p.identity] = result;
        if (PnvSubscriptionState *s = subscription(p.id)) {
            s->measured.insert(p.identity, result);
            save();
        }
    }
    if (!m_probes.isEmpty())
        probeNext();
    bool done = true;
    for (const QJsonObject &r : std::as_const(m_latency[p.id]))
        done = done && !r.contains(QStringLiteral("measuring"));
    if (done) {
        Q_EMIT Changed(p.id);
        if (m_autoRounds.remove(p.id))
            autoChoose(p.id);
    }
}

/* Through a session (11.15): one request on the fetch socket, whose answer is the probe's own line. */
void PnvUpdater::probeThrough(const Probe &p)
{
    auto *socket = new QLocalSocket(this);
    auto *answer = new QByteArray;
    connect(socket, &QLocalSocket::connected, socket, [socket, p] {
        socket->write("{\"probe\":" + p.input + "}\n");
    });
    connect(socket, &QLocalSocket::readyRead, socket, [socket, answer] {
        answer->append(socket->readAll());
        if (answer->contains('\n') || answer->size() > 64 * 1024)
            socket->disconnectFromServer();
    });
    connect(socket, &QLocalSocket::disconnected, this, [this, socket, answer, p] {
        const QJsonObject out = QJsonDocument::fromJson(answer->split('\n').value(0)).object();
        delete answer;
        socket->deleteLater();
        // The fetch service's refusal: its sentence, else its reason.
        probeDone(p, out.contains(QStringLiteral("reason"))
                         ? QJsonObject{{QStringLiteral("error"),
                                        out.value(QStringLiteral("error")).toString(out.value(QStringLiteral("reason")).toString())}}
                         : out);
    });
    connect(socket, &QLocalSocket::errorOccurred, socket, [socket](QLocalSocket::LocalSocketError e) {
        if (e != QLocalSocket::PeerClosedError)
            socket->disconnectFromServer();
    });
    QTimer::singleShot(PROBE_MS, socket, [socket] { socket->abort(); });
    socket->connectToServer(QStringLiteral("/run/plasma-nm-vpn-fetch.sock"));
}

void PnvUpdater::probeNext()
{
    const Probe p = m_probes.takeFirst();
    if (p.through) {
        m_probing++;
        probeThrough(p);
        return;
    }
    auto *process = new QProcess(this);
    const QString run = QStandardPaths::findExecutable(QStringLiteral("systemd-run"));
    // The user's systemd, as in a Plasma session; without it the probe runs in the updater's own unit.
    const bool manager = QFile::exists(qEnvironmentVariable("XDG_RUNTIME_DIR") + QStringLiteral("/systemd/private"));
    m_probing++;
    if (!run.isEmpty() && manager)
        process->start(run, {QStringLiteral("--user"), QStringLiteral("--scope"), QStringLiteral("--quiet"),
                             QStringLiteral("--collect"),
                             QStringLiteral("--unit=plasma-nm-vpn-probe-%1").arg(QUuid::createUuid().toString(QUuid::Id128)),
                             QStringLiteral("--"), p.program, QStringLiteral("--probe")});
    else
        process->start(p.program, {QStringLiteral("--probe")});
    process->write(p.input);
    process->closeWriteChannel();
    QTimer::singleShot(PROBE_MS, process, [process] { process->kill(); });
    connect(process, &QProcess::finished, this, [this, process, p] {
        const QJsonObject out = QJsonDocument::fromJson(process->readAllStandardOutput().trimmed()).object();
        process->deleteLater();
        probeDone(p, out);
    });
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

void PnvUpdater::merge(PnvSubscriptionState &s, bool first)
{
    const QString held = s.managed.value(s.autoIdentity).toObject().value(QStringLiteral("uuid")).toString();
    pnvMerge(s, m_nm, first);
    if (!s.autoChoice)
        return;
    // A credential rotated: the same server under its new identity, as the merge found it.
    if (!held.isEmpty() && !s.managed.contains(s.autoIdentity))
        for (auto it = s.managed.constBegin(); it != s.managed.constEnd(); ++it)
            if (it.value().toObject().value(QStringLiteral("uuid")).toString() == held)
                s.autoIdentity = it.key();
    autoChoose(s.id);
}

void PnvUpdater::SetChosen(const QString &id, const QString &identities)
{
    PnvSubscriptionState *s = subscription(id);
    if (!s)
        return;
    QStringList chosen;
    for (const QJsonValue &v : QJsonDocument::fromJson(identities.toUtf8()).array())
        chosen.append(v.toString());
    // Unpicked: its connection goes. Picked again after a delete: the user's choice now.
    for (const QString &old : std::as_const(s->chosen))
        if (!chosen.contains(old) && s->managed.contains(old)) {
            m_nm.remove(s->managed.value(old).toObject().value(QStringLiteral("uuid")).toString());
            s->managed.remove(old);
        }
    for (const QString &c : std::as_const(chosen))
        s->tombstones.removeAll(c);
    s->chosen = chosen;
    s->fresh.clear();
    merge(*s, false);
    save();
    Q_EMIT Changed(id);
}

static bool active(const QString &uuid)
{
    for (const NetworkManager::ActiveConnection::Ptr &ac : NetworkManager::activeConnections())
        if (ac->uuid() == uuid)
            return true;
    return false;
}

static QStringList connectionsOf(const PnvSubscriptionState &s)
{
    QStringList uuids;
    for (const QJsonValue &m : s.managed)
        uuids.append(m[QStringLiteral("uuid")].toString());
    if (s.autoChoice && !s.autoUuid.isEmpty())
        uuids.append(s.autoUuid);
    return uuids;
}

QString PnvUpdater::share(PnvSubscriptionState &s, const std::function<void()> &change)
{
    const QString id = s.id;
    QHash<QString, NMStringMap> before; // of the active ones, by their active connection's path
    QHash<QString, QString> uuids;
    const QStringList all = connectionsOf(s);
    for (const NetworkManager::ActiveConnection::Ptr &ac : NetworkManager::activeConnections())
        if (const auto c = all.contains(ac->uuid()) ? m_nm.find(ac->uuid()) : std::nullopt) {
            before.insert(ac->path(), c->data);
            uuids.insert(ac->path(), ac->uuid());
        }
    s.refused.clear();
    change();
    for (auto it = before.cbegin(); it != before.cend(); ++it)
        if (const auto c = m_nm.find(uuids.value(it.key())); c && c->data != it.value())
            m_outdated.insert(uuids.value(it.key()), it.key());
    save();
    Q_EMIT Changed(id);
    return QString::fromUtf8(QJsonDocument(QJsonObject{{QStringLiteral("connections"), connectionsOf(s).size()},
                                                       {QStringLiteral("refused"), QJsonArray::fromStringList(s.refused)}})
                                 .toJson(QJsonDocument::Compact));
}

QString PnvUpdater::SetDefaults(const QString &id, const QString &defaults)
{
    PnvSubscriptionState *s = subscription(id);
    if (!s)
        return {};
    return share(*s, [&] {
        const QJsonObject previous = s->defaults;
        s->defaults = QJsonDocument::fromJson(defaults.toUtf8()).object();
        pnvAutoFollow(*s, m_nm, previous);
        merge(*s, false);
    });
}

QString PnvUpdater::UseShared(const QString &id, const QString &key)
{
    PnvSubscriptionState *s = subscription(id);
    if (!s)
        return {};
    return share(*s, [&] {
        pnvFollowShared(*s, m_nm, key);
    });
}

QList<NetworkManager::ActiveConnection::Ptr> PnvUpdater::outdated(const PnvSubscriptionState &s) const
{
    const QStringList all = connectionsOf(s);
    QList<NetworkManager::ActiveConnection::Ptr> out;
    for (const NetworkManager::ActiveConnection::Ptr &ac : NetworkManager::activeConnections())
        if (all.contains(ac->uuid()) && m_outdated.value(ac->uuid()) == ac->path()
            && ac->state() <= NetworkManager::ActiveConnection::Activated)
            out.append(ac);
    return out;
}

void PnvUpdater::Reconnect(const QString &id)
{
    const PnvSubscriptionState *s = subscription(id);
    if (!s)
        return;
    for (const NetworkManager::ActiveConnection::Ptr &ac : outdated(*s)) {
        // NM refuses to connect a VPN that is up.
        QDBusPendingReply<> reply = NetworkManager::deactivateConnection(ac->path());
        reply.waitForFinished();
        if (!reply.isError())
            connectAgain(ac->uuid(), 80);
        else if (calledFromDBus())
            sendErrorReply(QStringLiteral("io.github.alldevic.PlasmaNmVpn.Error.Refused"), reply.error().message());
    }
}

void PnvUpdater::connectAgain(const QString &uuid, int tries)
{
    QTimer::singleShot(250, this, [this, uuid, tries] {
        if (active(uuid) && tries > 0) {
            connectAgain(uuid, tries - 1);
            return;
        }
        const NetworkManager::Connection::Ptr c = NetworkManager::findConnectionByUuid(uuid);
        if (!c)
            return;
        auto *call = new QDBusPendingCallWatcher(NetworkManager::activateConnection(c->path(), QString(), QString()), this);
        connect(call, &QDBusPendingCallWatcher::finished, this, [this, call, uuid, name = c->name()] {
            call->deleteLater();
            if (call->isError())
                connectionFailed(uuid, name, false);
        });
    });
}

bool PnvUpdater::managing(const QString &service, const QString &server, const QString &port, QString *id, QString *identity)
{
    for (const PnvSubscriptionState &s : m_store.all())
        for (auto it = s.managed.begin(); it != s.managed.end(); ++it) {
            const QJsonObject m = it.value().toObject(), w = m.value(QStringLiteral("written")).toObject();
            const QString p = w.value(QStringLiteral("port")).toString(w.value(QStringLiteral("ports")).toString());
            if (m.value(QStringLiteral("service")).toString() == service && w.value(QStringLiteral("server")).toString() == server
                && (port.isEmpty() || p == port)) {
                *id = s.id;
                *identity = it.key();
                return true;
            }
        }
    return false;
}

QString PnvUpdater::ManagedBy(const QString &service, const QString &server, const QString &port)
{
    QString id, identity;
    if (!managing(service, server, port, &id, &identity))
        return {};
    const PnvSubscriptionState *s = m_store.find(id);
    return QString::fromUtf8(QJsonDocument(QJsonObject{{QStringLiteral("id"), id},
                                                       {QStringLiteral("title"), s->title.isEmpty() ? QUrl(s->url).host() : s->title}})
                                 .toJson(QJsonDocument::Compact));
}

void PnvUpdater::Detach(const QString &service, const QString &server, const QString &port)
{
    QString id, identity;
    if (!managing(service, server, port, &id, &identity))
        return;
    PnvSubscriptionState *s = m_store.find(id);
    s->managed.remove(identity);
    s->chosen.removeAll(identity);
    s->tombstones.append(identity);
    save();
    Q_EMIT Changed(id);
}

/* The automatic choice (11.17, design.md, "The automatic choice"). */
static QJsonObject serverOf(const PnvSubscriptionState &s, const QString &identity)
{
    for (const QJsonValue &v : s.servers)
        if (v.toObject().value(QStringLiteral("identity")).toString() == identity)
            return v.toObject();
    return {};
}

static bool insecure(const QJsonObject &server)
{
    return server.value(QStringLiteral("data")).toObject().value(QStringLiteral("tls-insecure")).toString()
        == QLatin1String("yes");
}

static bool anyBlock()
{
    QFile status(QStringLiteral("/run/plasma-nm-vpn/guard-status"));
    return status.open(QIODevice::ReadOnly) && status.readAll().contains('[');
}

static bool blockedProfile(const QString &uuid);

// The checked servers that may stand in: of the service type (any, when empty), without a held-back notice, and
// with a certificate check unless weaker is allowed.
static QStringList candidates(const PnvSubscriptionState &s, const QString &service, bool weaker)
{
    QStringList out;
    for (const QString &identity : s.chosen) {
        const QJsonObject server = serverOf(s, identity);
        const QString uuid = s.managed.value(identity).toObject().value(QStringLiteral("uuid")).toString();
        bool held = false;
        for (const QJsonValue &n : s.notices)
            held = held || (!uuid.isEmpty() && n.toObject().value(QStringLiteral("uuid")).toString() == uuid);
        if (server.isEmpty() || held || (!service.isEmpty() && server.value(QStringLiteral("service")).toString() != service)
            || (!weaker && insecure(server)))
            continue;
        out.append(identity);
    }
    return out;
}

struct Rank {
    bool failed, recent;
    qint64 ms; // -1: unknown
};

// By a probe through a session, fresh, and the last success.
static Rank rank(const PnvSubscriptionState &s, const QString &identity)
{
    const qint64 at = now();
    const QJsonObject m = s.measured.value(identity).toObject();
    const bool fresh = m.value(QStringLiteral("through")).toBool() && at - m.value(QStringLiteral("at")).toInteger() <= FreshS;
    return {fresh && m.contains(QStringLiteral("error")),
            s.successes.contains(identity) && at - s.successes.value(identity).toInteger() <= RecentS,
            fresh && m.contains(QStringLiteral("ms")) ? m.value(QStringLiteral("ms")).toInteger() : -1};
}

static bool ahead(const Rank &a, const Rank &b)
{
    if (a.failed != b.failed)
        return b.failed;
    if (a.recent != b.recent)
        return a.recent;
    return a.ms >= 0 && (b.ms < 0 || a.ms < b.ms);
}

// Ahead by enough to switch: two close servers do not alternate.
static bool clearlyAhead(const Rank &a, const Rank &b)
{
    if (a.failed != b.failed || a.recent != b.recent || b.ms < 0)
        return ahead(a, b);
    return a.ms >= 0 && a.ms * 4 < b.ms * 3 && b.ms - a.ms >= 30;
}

static QString best(const PnvSubscriptionState &s, const QStringList &among)
{
    QString out;
    for (const QString &c : among)
        if (out.isEmpty() || ahead(rank(s, c), rank(s, out)))
            out = c;
    return out;
}

void PnvUpdater::SetAuto(const QString &id, bool on)
{
    PnvSubscriptionState *s = subscription(id);
    if (!s || on == s->autoChoice)
        return;
    if (!on) {
        if (!s->autoUuid.isEmpty())
            m_nm.remove(s->autoUuid);
        s->autoChoice = false;
        s->autoUuid.clear();
        s->autoIdentity.clear();
        s->autoService.clear();
        s->autoSecrets.clear();
        save();
        Q_EMIT Changed(id);
        return;
    }
    QStringList among = candidates(*s, {}, false);
    if (among.isEmpty())
        among = candidates(*s, {}, true);
    const QString first = best(*s, among);
    const QJsonObject server = serverOf(*s, first);
    const QString title = s->title.isEmpty() ? QUrl(s->url).host() : s->title;
    s->autoUuid.clear();
    if (first.isEmpty() || !pnvAutoWrite(*s, m_nm, first, server, i18nc("@item a connection's name", "%1 (auto)", title))) {
        if (calledFromDBus())
            sendErrorReply(QStringLiteral("io.github.alldevic.PlasmaNmVpn.Error.Refused"),
                           first.isEmpty() ? i18nc("@info", "Check at least one server of the subscription first.")
                                           : i18nc("@info", "The automatic connection could not be made."));
        return;
    }
    s->autoChoice = true;
    s->autoService = server.value(QStringLiteral("service")).toString();
    s->autoAt = 0;
    save();
    Q_EMIT Changed(id);
    autoRound(*s);
}

void PnvUpdater::SetSwitch(const QString &id, bool on)
{
    PnvSubscriptionState *s = subscription(id);
    if (!s || on == s->switchServer)
        return;
    s->switchServer = on;
    save();
    Q_EMIT Changed(id);
}

// A round: the candidates probed through a session of the user's, never directly; AmneziaWG's ranked by their last
// success alone. Paused while no such session is up or a block stands.
void PnvUpdater::autoRound(PnvSubscriptionState &s)
{
    const bool awg = s.autoService == QLatin1String(PNV_SERVICE_AMNEZIAWG);
    if (m_autoRounds.contains(s.id) || (!awg && (!ownProxySession(s.autoService) || anyBlock())))
        return;
    s.autoAt = now();
    save();
    if (awg) {
        autoChoose(s.id);
        return;
    }
    const QStringList among = candidates(s, s.autoService, autoWeaker(s));
    if (among.isEmpty()) {
        autoChoose(s.id);
        return;
    }
    m_autoRounds.insert(s.id);
    measure(s.id, among, true);
}

// The "(auto)" connection's own certificate check is relaxed: only then may a candidate's be.
bool PnvUpdater::autoWeaker(const PnvSubscriptionState &s)
{
    const auto c = m_nm.find(s.autoUuid);
    return c && c->data.value(QStringLiteral("tls-insecure")) == QLatin1String("yes");
}

// The "(auto)" connection to the best candidate, when it is clearly ahead of its server or that one is gone or
// unchecked; else kept in step with its own server's entry.
void PnvUpdater::autoChoose(const QString &id)
{
    PnvSubscriptionState *s = m_store.find(id);
    if (!s || !s->autoChoice || blockedProfile(s->autoUuid))
        return;
    // Its own server stays while it is still a candidate (checked, no held-back notice, no weaker) and no other is
    // clearly ahead.
    const QStringList among = candidates(*s, s->autoService, autoWeaker(*s));
    QString next = best(*s, among);
    if (among.contains(s->autoIdentity) && !clearlyAhead(rank(*s, next), rank(*s, s->autoIdentity)))
        next = s->autoIdentity;
    if (next.isEmpty() || !pnvAutoWrite(*s, m_nm, next, serverOf(*s, next), {}))
        return;
    save();
    Q_EMIT Changed(id);
}

// "(auto)" itself failed: the offer names the next candidate, and its action rewrites the connection to it first.
bool PnvUpdater::autoFailed(PnvSubscriptionState &s, const QString &name)
{
    QStringList among = candidates(s, s.autoService, autoWeaker(s));
    among.removeAll(s.autoIdentity);
    const QString next = best(s, among);
    if (next.isEmpty())
        return false;
    const QJsonObject server = serverOf(s, next);
    m_offered.insert(s.autoUuid, now());
    // Rewritten only once the block is gone: Clear first under one.
    offer(s.autoUuid, name, s.autoUuid, server.value(QStringLiteral("remark")).toString(), blockedProfile(s.autoUuid),
          s.id, next);
    return true;
}

/* The offer (11.16, design.md, "The offer"). */
static const qint64 OfferS = 600; // its rate limit per connection and the life of its action

// The subscription and server whose connection this is.
static bool managedBy(PnvSubscriptionStore &store, const QString &uuid, PnvSubscriptionState **sub, QString *identity)
{
    for (PnvSubscriptionState &s : store.all())
        for (auto it = s.managed.constBegin(); it != s.managed.constEnd(); ++it)
            if (it.value().toObject().value(QStringLiteral("uuid")).toString() == uuid) {
                *sub = &s;
                *identity = it.key();
                return true;
            }
    return false;
}

PnvSubscriptionState *PnvUpdater::ownerOf(const QString &uuid, QString *identity)
{
    PnvSubscriptionState *s = nullptr;
    for (PnvSubscriptionState &a : m_store.all())
        if (a.autoChoice && a.autoUuid == uuid) {
            *identity = a.autoIdentity;
            return &a;
        }
    return managedBy(m_store, uuid, &s, identity) ? s : nullptr;
}

void PnvUpdater::connectionUp(const QString &uuid)
{
    QString identity;
    PnvSubscriptionState *s = ownerOf(uuid, &identity);
    if (!s)
        return;
    s->successes.insert(identity, now());
    save();
    connectionDown(uuid); // the previous one, if its end was missed
}

void PnvUpdater::connectionDown(const QString &uuid)
{
    QString identity;
    // The module's note on the previous settings goes.
    if (m_outdated.remove(uuid))
        if (const PnvSubscriptionState *s = ownerOf(uuid, &identity))
            Q_EMIT Changed(s->id);
}

// The user's own keys a candidate must share with the connection that failed (11.4).
static const char *const OwnKeys[] = {"routing", "routing-lists", "kill-switch", "allow-lan", "lan-discovery",
                                      "private-direct", "proxied-udp", "run-apps", "ipv6", "direct-apps", "proxied-apps"};

static NMStringMap dataOf(const QString &uuid)
{
    const NetworkManager::Connection::Ptr c = NetworkManager::findConnectionByUuid(uuid);
    if (!c)
        return {};
    const auto vpn = c->settings()->setting(NetworkManager::Setting::Vpn).staticCast<NetworkManager::VpnSetting>();
    return vpn ? vpn->data() : NMStringMap{};
}

static bool blockedProfile(const QString &uuid)
{
    return pnvBlocked(uuid);
}

void PnvUpdater::connectionFailed(const QString &uuid, const QString &name, bool serverSide)
{
    QString identity;
    PnvSubscriptionState *s = ownerOf(uuid, &identity);
    if (!s)
        return;
    if (!s->switchServer || !serverSide) {
        offerNext(uuid, name);
        return;
    }
    m_failed.insert(s->id + identity, now());
    if (m_switching.contains(uuid))
        return;
    m_switching.insert(uuid);
    // NM's state and the block's record settle first.
    QTimer::singleShot(3000, this, [this, uuid, name] {
        m_switching.remove(uuid);
        switchServer(uuid, name);
    });
}

QString PnvUpdater::nextConnection(const PnvSubscriptionState &s, const QString &identity, const QString &uuid,
                                   bool switching, QString *remark, QString *server)
{
    const NMStringMap failed = dataOf(uuid);
    const bool blocked = blockedProfile(uuid);
    QString best;
    qint64 bestSuccess = -1, bestMs = 0;
    for (const QString &other : s.chosen) {
        const QJsonObject managed = s.managed.value(other).toObject();
        const QString candidate = managed.value(QStringLiteral("uuid")).toString();
        // The same protocol: the text names the server only.
        if (other == identity || candidate.isEmpty() || active(candidate) || (switching && failedLately(s, other))
            || managed.value(QStringLiteral("service"))
                   != s.managed.value(identity).toObject().value(QStringLiteral("service")))
            continue;
        const NMStringMap data = dataOf(candidate);
        const qint64 success = s.successes.value(other).toInteger(-1);
        bool same = !data.isEmpty();
        for (const char *key : OwnKeys)
            same = same && data.value(QLatin1String(key)) == failed.value(QLatin1String(key));
        // Protection no weaker: a server whose certificate is not checked never stands in for one whose is.
        same = same && !(data.value(QStringLiteral("tls-insecure")) == QLatin1String("yes")
                         && failed.value(QStringLiteral("tls-insecure")) != QLatin1String("yes"));
        for (const QJsonValue &n : s.notices)
            same = same && n.toObject().value(QStringLiteral("uuid")).toString() != candidate;
        // Without asking nothing is cleared: under the block a name is found only from an earlier success's address.
        if (!same || (switching && blocked && success < 0 && QHostAddress(data.value(QStringLiteral("server"))).isNull()))
            continue;
        const QJsonObject m = s.measured.value(other).toObject();
        const qint64 ms = m.contains(QStringLiteral("ms")) ? m.value(QStringLiteral("ms")).toInteger() : 1 << 30;
        if (best.isEmpty() || success > bestSuccess || (success == bestSuccess && ms < bestMs)) {
            best = candidate;
            bestSuccess = success;
            bestMs = ms;
            *server = data.value(QStringLiteral("server"));
            *remark = serverOf(s, other).value(QStringLiteral("remark")).toString();
        }
    }
    return best;
}

bool PnvUpdater::offerNext(const QString &uuid, const QString &name)
{
    QString identity, remark, server;
    PnvSubscriptionState *s = ownerOf(uuid, &identity);
    if (!s || now() - m_offered.value(uuid) < OfferS)
        return false;
    if (s->autoChoice && s->autoUuid == uuid)
        return autoFailed(*s, name);
    const QString next = nextConnection(*s, identity, uuid, false, &remark, &server);
    if (next.isEmpty())
        return false;
    m_offered.insert(uuid, now());
    // Under its kill switch's block a core still reaches its server by address; a name needs DNS, which the block
    // stops, so the block is cleared first then (design.md, "The offer under a block").
    offer(uuid, name, next, remark, blockedProfile(uuid) && QHostAddress(server).isNull());
    return true;
}

/* The switch without asking (0.8.0, design.md, "Decided for 0.8.0"): each server once in OfferS, so a chain of failures
 * ends; nothing is cleared, and nothing happens without a network or once the user has connected by themselves. */
bool PnvUpdater::failedLately(const PnvSubscriptionState &s, const QString &identity) const
{
    return now() - m_failed.value(s.id + identity) < OfferS;
}

void PnvUpdater::switchServer(const QString &uuid, const QString &name)
{
    QString identity, remark, server, next;
    PnvSubscriptionState *s = ownerOf(uuid, &identity);
    if (!s || !s->switchServer || active(s->autoUuid) || NetworkManager::status() < NetworkManager::ConnectedLinkLocal)
        return;
    for (const QJsonValue &m : std::as_const(s->managed))
        if (active(m.toObject().value(QStringLiteral("uuid")).toString()))
            return;
    if (s->autoChoice && s->autoUuid == uuid) {
        const bool blocked = blockedProfile(uuid);
        QStringList among = candidates(*s, s->autoService, autoWeaker(*s));
        among.removeIf([&](const QString &c) {
            const QString host = serverOf(*s, c).value(QStringLiteral("data")).toObject().value(QStringLiteral("server")).toString();
            return failedLately(*s, c) || (blocked && QHostAddress(host).isNull());
        });
        const QString to = best(*s, among);
        if (!to.isEmpty() && pnvAutoWrite(*s, m_nm, to, serverOf(*s, to), {}, true)) {
            next = uuid;
            remark = serverOf(*s, to).value(QStringLiteral("remark")).toString();
            save();
            Q_EMIT Changed(s->id);
        }
    } else {
        next = nextConnection(*s, identity, uuid, true, &remark, &server);
    }
    const NetworkManager::Connection::Ptr c = next.isEmpty() ? nullptr : NetworkManager::findConnectionByUuid(next);
    if (!c) {
        // Under the block the offer can still clear it; else the user learns that this was the last one.
        if (!blockedProfile(uuid) || !offerNext(uuid, name))
            KNotification::event(QStringLiteral("offer"), i18nc("@title", "Connection failed"),
                                 i18nc("@info", "“%1” failed, and there is no other checked server to try now.", clean(name)),
                                 QStringLiteral("network-vpn"));
        return;
    }
    KNotification::event(QStringLiteral("switched"), i18nc("@title", "Another server"),
                         i18nc("@info", "“%1” failed. Connecting to “%2”.", clean(name), clean(remark)),
                         QStringLiteral("network-vpn"));
    auto *call = new QDBusPendingCallWatcher(NetworkManager::activateConnection(c->path(), QString(), QString()), this);
    connect(call, &QDBusPendingCallWatcher::finished, this, [this, call, next, id = c->name()] {
        call->deleteLater();
        // Refused before it became active: no state change will tell.
        if (call->isError())
            connectionFailed(next, id, true);
    });
}

void PnvUpdater::offer(const QString &failed, const QString &name, const QString &candidate, const QString &remark,
                       bool clearFirst, const QString &subscription, const QString &rewriteTo)
{
    auto *n = new KNotification(QStringLiteral("offer"), KNotification::Persistent);
    const qint64 made = QDateTime::currentSecsSinceEpoch();
    n->setTitle(i18nc("@title", "Connection failed"));
    n->setText(clearFirst ? i18nc("@info", "“%1” failed. Connect to “%2” instead? Clear also releases the applications "
                                           "you send through the VPN: they go directly until a connection is up.",
                                  clean(name), clean(remark))
                          : i18nc("@info", "“%1” failed. Connect to “%2” instead?", clean(name), clean(remark)));
    n->setIconName(QStringLiteral("network-vpn"));
    KNotificationAction *action = n->addAction(clearFirst ? i18nc("@action:button", "Clear and Connect")
                                                          : i18nc("@action:button", "Connect"));
    connect(action, &KNotificationAction::activated, this, [this, failed, candidate, clearFirst, made, subscription, rewriteTo] {
        // Checked again when pressed, and only while it is fresh; it connects nothing by itself.
        const NetworkManager::Connection::Ptr c = NetworkManager::findConnectionByUuid(candidate);
        if (!c || active(candidate) || QDateTime::currentSecsSinceEpoch() - made > OfferS)
            return;
        // Checked again after Clear too, which may have waited for the password; "(auto)"'s server again by the rules.
        auto connectIt = [this, c, candidate, made, subscription, rewriteTo] {
            if (active(candidate) || QDateTime::currentSecsSinceEpoch() - made > OfferS)
                return;
            if (!rewriteTo.isEmpty()) {
                PnvSubscriptionState *s = m_store.find(subscription);
                if (!s || !s->autoChoice || s->autoUuid != c->uuid()
                    || !candidates(*s, s->autoService, autoWeaker(*s)).contains(rewriteTo)
                    || !pnvAutoWrite(*s, m_nm, rewriteTo, serverOf(*s, rewriteTo), {}))
                    return;
                save();
                Q_EMIT Changed(subscription);
            }
            NetworkManager::activateConnection(c->path(), QString(), QString());
        };
        if (!clearFirst) {
            connectIt();
            return;
        }
        auto *guard = new QProcess;
        QObject::connect(guard, &QProcess::finished, guard, [guard, connectIt](int code) {
            guard->deleteLater();
            if (code == 0)
                connectIt();
        });
        guard->start(QStringLiteral("/usr/bin/plasma-nm-vpn-guard"), {QStringLiteral("--clear"), failed});
    });
    n->sendEvent();
}
