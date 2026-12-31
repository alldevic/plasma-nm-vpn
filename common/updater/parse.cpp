// SPDX-License-Identifier: MIT
#include "parse.h"

#include <QDir>
#include <QHash>
#include <QJsonObject>
#include <QSet>

#include <utility>

#include "pnv-profile.h"
#include "store.h"

namespace
{
struct Lists {
    QString shareDir;
    QHash<QString, PnvList *> loaded;
    ~Lists()
    {
        for (PnvList *l : std::as_const(loaded))
            if (l)
                pnv_list_free(l);
    }
};

// Each service's list files under its core's data directory, by prefix; a service whose directory is missing
// counts as not installed.
const struct {
    const char *service, *core, *prefix, *file;
} files[] = {
    {PNV_SERVICE_HYSTERIA2, "sb", "extra/", "hysteria2-extra.list"},
    {PNV_SERVICE_TUIC, "sb", "extra/", "tuic-extra.list"},
    {PNV_SERVICE_TUIC, "sb", "congestion-control/", "tuic-congestion-control.list"},
    {PNV_SERVICE_TUIC, "sb", "udp-relay-mode/", "tuic-udp-relay-mode.list"},
    {PNV_SERVICE_ANYTLS, "sb", "extra/", "anytls-extra.list"},
    {PNV_SERVICE_ANYTLS, "sb", "tls-fingerprint/", "tls-fingerprint.list"},
    {PNV_SERVICE_SHADOWTLS, "sb", "extra/", "shadowtls-extra.list"},
    {PNV_SERVICE_SHADOWTLS, "sb", "tls-fingerprint/", "tls-fingerprint.list"},
    {PNV_SERVICE_SHADOWTLS, "sb", "ss-method/", "shadowtls-ss-method.list"},
    {PNV_SERVICE_TROJAN, "sb", "extra/", "trojan-extra.list"},
    {PNV_SERVICE_TROJAN, "sb", "tls-fingerprint/", "tls-fingerprint.list"},
    {PNV_SERVICE_SHADOWSOCKS, "sb", "extra/", "shadowsocks-extra.list"},
    {PNV_SERVICE_SHADOWSOCKS, "sb", "ss-method/", "shadowtls-ss-method.list"},
    {PNV_SERVICE_VMESS, "sb", "extra/", "vmess-extra.list"},
    {PNV_SERVICE_VMESS, "sb", "tls-fingerprint/", "tls-fingerprint.list"},
    {PNV_SERVICE_VLESS, "xray", "extra/", "vless-extra.list"},
    {PNV_SERVICE_VLESS, "xray", "xhttp-extra/", "xhttp-extra.list"},
    {PNV_SERVICE_VLESS, "xray", "tls-fingerprint/", "tls-fingerprint.list"},
    {PNV_SERVICE_VLESS, "xray", "xhttp-mode/", "xhttp-mode.list"},
    {PNV_SERVICE_AMNEZIAWG, "amneziawg", "awg/", "amneziawg-params.list"},
};

const PnvList *listsFor(const char *service, gpointer data)
{
    auto *lists = static_cast<Lists *>(data);
    const QString key = QString::fromLatin1(service);
    if (!lists->loaded.contains(key))
        lists->loaded.insert(key, pnvServiceLists(service, lists->shareDir));
    return lists->loaded.value(key);
}

} // namespace

bool pnvExpiryDue(PnvSubscriptionState &s, qint64 now)
{
    if (s.expire <= 0)
        return false;
    const bool soon = s.expire - now < 3 * 86400, told = std::exchange(s.expiryNotified, soon);
    return soon && !told;
}

int pnvTrafficDue(PnvSubscriptionState &s)
{
    if (s.total <= 0)
        return 0;
    const double used = (double(s.upload) + double(s.download)) / double(s.total);
    const int level = used >= 0.95 ? 95 : used >= 0.8 ? 80 : 0;
    return level > std::exchange(s.trafficNotified, level) ? level : 0;
}

PnvList *pnvServiceLists(const char *service, const QString &shareDir)
{
    // vpn:// may become either of its two services; each must be installed for its own servers (subscription.c).
    const bool amnezia = g_str_equal(service, PNV_IMPORT_AMNEZIA);
    PnvList *all = pnv_list_new();
    bool any = false;
    for (const auto &f : files) {
        const bool wanted = amnezia ? (g_str_equal(f.service, PNV_SERVICE_AMNEZIAWG) || g_str_equal(f.service, PNV_SERVICE_VLESS))
                                    : g_str_equal(f.service, service);
        const QString dir = shareDir + QLatin1Char('/') + QLatin1String(f.core);
        if (!wanted || !QDir(dir).exists())
            continue;
        const QByteArray path = (dir + QLatin1Char('/') + QLatin1String(f.file)).toUtf8();
        any = pnv_list_merge_file(all, path.constData(), f.prefix, nullptr) || any;
    }
    if (!any) {
        pnv_list_free(all);
        return nullptr;
    }
    return all;
}

namespace
{
QJsonObject table(GHashTable *t)
{
    QJsonObject o;
    GHashTableIter it;
    gpointer k, v;
    g_hash_table_iter_init(&it, t);
    while (g_hash_table_iter_next(&it, &k, &v))
        o.insert(QString::fromUtf8(static_cast<const char *>(k)), QString::fromUtf8(static_cast<const char *>(v)));
    return o;
}

const char *const reasons[] = {"protocol", "unsupported", "not-installed", "not-default", "happ", "limit"};
}

bool pnvApplyResponse(PnvSubscriptionState &s, const QByteArray &body, const QMap<QString, QString> &headers,
                      QString *error, const QString &shareDir)
{
    Lists lists{shareDir, {}};
    QList<QByteArray> raw;
    QList<const char *> pairs;
    g_auto(PnvProblem) problem = {};

    for (auto it = headers.cbegin(); it != headers.cend(); ++it) {
        raw << it.key().toUtf8() << it.value().toUtf8();
    }
    for (const QByteArray &b : std::as_const(raw))
        pairs << b.constData();
    pairs << nullptr;
    g_autoptr(PnvSubscription) sub = pnv_subscription_parse(body.constData(), body.size(), pairs.constData(), listsFor,
                                                             &lists, &problem);
    if (!sub) {
        if (error) {
            g_autofree char *reason = pnv_problem_describe(&problem);
            *error = QString::fromUtf8(reason);
        }
        return false;
    }
    QJsonArray servers, skipped;
    for (guint i = 0; i < sub->servers->len; i++) {
        const auto *v = static_cast<const PnvSubServer *>(sub->servers->pdata[i]);
        servers.append(QJsonObject{{QStringLiteral("identity"), QString::fromUtf8(v->identity)},
                                   {QStringLiteral("remark"), QString::fromUtf8(v->remark ? v->remark : "")},
                                   {QStringLiteral("service"), QString::fromUtf8(v->import->service)},
                                   {QStringLiteral("data"), table(v->import->data)},
                                   {QStringLiteral("secrets"), table(v->import->secrets)}});
    }
    for (guint i = 0; i < sub->skipped->len; i++) {
        const PnvSubSkipped *k = &g_array_index(sub->skipped, PnvSubSkipped, i);
        skipped.append(QJsonObject{{QStringLiteral("reason"), QString::fromLatin1(reasons[k->reason])},
                                   {QStringLiteral("what"), QString::fromUtf8(k->what ? k->what : "")},
                                   {QStringLiteral("remark"), QString::fromUtf8(k->remark ? k->remark : "")}});
    }
    s.servers = servers;
    s.skipped = skipped;
    s.routingIgnored = sub->routing_ignored;
    s.title = QString::fromUtf8(sub->title ? sub->title : "");
    s.announce = QString::fromUtf8(sub->announce ? sub->announce : "");
    s.support = QString::fromUtf8(sub->support ? sub->support : "");
    s.webPage = QString::fromUtf8(sub->web_page ? sub->web_page : "");
    s.upload = sub->has_usage ? qint64(sub->upload) : 0;
    s.download = sub->has_usage ? qint64(sub->download) : 0;
    s.total = sub->has_usage ? qint64(sub->total) : 0;
    s.expire = sub->expire;
    s.updateHours = int(sub->update_hours);
    s.otherUrls.clear();
    // Headers that name another URL for the subscription: shown, never followed (9.18).
    for (auto it = headers.cbegin(); it != headers.cend(); ++it)
        if (it.key().startsWith(QLatin1String("profile-")) && it.key().endsWith(QLatin1String("-url"))
            && it.key() != QLatin1String("profile-web-page-url") && it.value().startsWith(QLatin1String("https://"))
            && it.value().size() <= 512
            && std::all_of(it.value().cbegin(), it.value().cend(), [](QChar c) { return c.unicode() > 0x20 && c.unicode() < 0x7f; }))
            s.otherUrls << it.value();
    return true;
}

void pnvCombine(PnvSubscriptionState &s, const QList<PnvSubscriptionState> &parsed)
{
    const PnvSubscriptionState &first = parsed.first();
    QSet<QString> identities, taken, seen;
    QJsonArray servers, skipped, over;

    s.title = first.title;
    s.announce = first.announce;
    s.support = first.support;
    s.webPage = first.webPage;
    s.upload = first.upload;
    s.download = first.download;
    s.total = first.total;
    s.expire = first.expire;
    s.updateHours = first.updateHours;
    // A Mihomo configuration nearly always has rules: only the first format's routing is worth a note.
    s.routingIgnored = first.routingIgnored;
    s.otherUrls.clear();
    for (const PnvSubscriptionState &p : parsed) {
        for (const QString &url : p.otherUrls)
            if (!s.otherUrls.contains(url))
                s.otherUrls << url;
        for (const QJsonValue &v : p.servers) {
            const QJsonObject o = v.toObject();
            const QString identity = o.value(QStringLiteral("identity")).toString(), remark = o.value(QStringLiteral("remark")).toString();
            if (identities.contains(identity))
                continue;
            identities.insert(identity);
            if (servers.size() >= PNV_SUB_MAX_SERVERS) {
                over.append(QJsonObject{{QStringLiteral("reason"), QStringLiteral("limit")}, {QStringLiteral("what"), QString()},
                                        {QStringLiteral("remark"), remark}});
                continue;
            }
            taken.insert(remark);
            servers.append(o);
        }
    }
    QList<QJsonArray> lists;
    for (const PnvSubscriptionState &p : parsed)
        lists << p.skipped;
    lists << over;
    for (const QJsonArray &list : std::as_const(lists))
        for (const QJsonValue &v : list) {
            const QJsonObject o = v.toObject();
            const QString remark = o.value(QStringLiteral("remark")).toString();
            const QString key = o.value(QStringLiteral("reason")).toString() + QLatin1Char('\n')
                + o.value(QStringLiteral("what")).toString() + QLatin1Char('\n') + remark;
            if ((!remark.isEmpty() && taken.contains(remark)) || seen.contains(key))
                continue;
            seen.insert(key);
            skipped.append(o);
        }
    s.servers = servers;
    s.skipped = skipped;
}

bool pnvCheckSet(const QString &service, const NMStringMap &data, const NMStringMap &secrets, QString *error,
                 const QString &shareDir)
{
    Lists lists{shareDir, {}};
    g_auto(PnvProblem) problem = {};
    g_autoptr(GHashTable) d = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
    g_autoptr(GHashTable) x = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
    const QByteArray type = service.toUtf8();

    for (auto it = data.cbegin(); it != data.cend(); ++it)
        g_hash_table_insert(d, g_strdup(it.key().toUtf8().constData()), g_strdup(it.value().toUtf8().constData()));
    for (auto it = secrets.cbegin(); it != secrets.cend(); ++it)
        g_hash_table_insert(x, g_strdup(it.key().toUtf8().constData()), g_strdup(it.value().toUtf8().constData()));
    if (pnv_profile_check(type.constData(), d, x, listsFor(type.constData(), &lists), &problem))
        return true;
    g_autofree char *reason = pnv_problem_describe(&problem);
    if (error)
        *error = QString::fromUtf8(reason);
    return false;
}

