// SPDX-License-Identifier: MIT
#include "importlink.h"

#include <KLocalizedString>
#include <QJsonDocument>
#include <QUrl>

#include "merge.h"
#include "messages.h"
#include "parse.h"
#include "pnv-profile.h"

static QString protocolName(const QString &service)
{
    static const QHash<QString, QString> names{{QStringLiteral(PNV_SERVICE_HYSTERIA2), QStringLiteral("Hysteria2")},
                                               {QStringLiteral(PNV_SERVICE_VLESS), QStringLiteral("VLESS")},
                                               {QStringLiteral(PNV_SERVICE_AMNEZIAWG), QStringLiteral("AmneziaWG")},
                                               {QStringLiteral(PNV_SERVICE_TUIC), QStringLiteral("TUIC")},
                                               {QStringLiteral(PNV_SERVICE_ANYTLS), QStringLiteral("AnyTLS")},
                                               {QStringLiteral(PNV_SERVICE_SHADOWTLS), QStringLiteral("ShadowTLS")},
                                               {QStringLiteral(PNV_SERVICE_TROJAN), QStringLiteral("Trojan")},
                                               {QStringLiteral(PNV_SERVICE_SHADOWSOCKS), QStringLiteral("Shadowsocks")},
                                               {QStringLiteral(PNV_SERVICE_VMESS), QStringLiteral("VMess")}};
    return names.value(service, service);
}

// No controls or bidi marks, at most 64 characters: a name others' links give.
static QString clean(const QString &text)
{
    QString out;
    for (const QChar c : text)
        if (c.category() != QChar::Other_Control && c.category() != QChar::Other_Format && c != QChar::LineSeparator
            && c != QChar::ParagraphSeparator)
            out.append(c);
    return out.trimmed().left(64);
}

// A share link's own name: its #fragment, or a v2rayN vmess link's "ps".
static QString linkName(const QString &text)
{
    const QString link = text.trimmed();
    if (!link.contains(QLatin1String("://")) || link.contains(QLatin1Char('\n')))
        return {};
    if (link.startsWith(QLatin1String("vmess://"), Qt::CaseInsensitive) && !link.contains(QLatin1Char('#'))) {
        const QByteArray json = QByteArray::fromBase64(link.mid(8).toLatin1(), QByteArray::AbortOnBase64DecodingErrors);
        return clean(QJsonDocument::fromJson(json).object().value(QStringLiteral("ps")).toString());
    }
    const qsizetype hash = link.lastIndexOf(QLatin1Char('#'));
    return hash < 0 ? QString() : clean(QUrl::fromPercentEncoding(link.mid(hash + 1).toUtf8()));
}

static NMStringMap toMap(GHashTable *t)
{
    NMStringMap m;
    GHashTableIter it;
    gpointer k, v;
    g_hash_table_iter_init(&it, t);
    while (g_hash_table_iter_next(&it, &k, &v))
        m.insert(QString::fromUtf8(static_cast<const char *>(k)), QString::fromUtf8(static_cast<const char *>(v)));
    return m;
}

static PnvImportedLink failed(const PnvProblem &p)
{
    PnvImportedLink r;
    r.error = QString::fromLatin1(pnv_code_name(p.code));
    r.detail = pnvProblemMessage(p);
    return r;
}

static PnvImportedLink notInstalled(const QString &service)
{
    PnvImportedLink r;
    r.error = QStringLiteral("not-installed");
    r.detail = i18nc("@info", "%1 is not installed: its connections need the package %2.", protocolName(service),
                     pnvServicePackage(service));
    return r;
}

PnvImportedLink pnvImportLink(const QString &text, const QString &name, const QString &defaults, const QString &shareDir)
{
    const QByteArray utf8 = text.toUtf8();
    const char *form = pnv_import_service(utf8.constData());
    g_auto(PnvProblem) problem = {};
    QString service;

    if (!form) {
        PnvProblem p{PNV_E_IMPORT_FORMAT, nullptr, nullptr, 0, 0, 0};
        return failed(p);
    }
    // vpn:// and client JSON name their service only once parsed: a service none can have reveals it, before any
    // list is looked at.
    if (g_str_equal(form, PNV_IMPORT_AMNEZIA) || g_str_equal(form, PNV_IMPORT_JSON)) {
        g_autoptr(PnvImport) probe = pnv_import(utf8.constData(), "-", nullptr, &problem);
        if (problem.code != PNV_E_IMPORT_OTHER_SERVICE || !problem.detail)
            return failed(problem);
        service = QString::fromUtf8(problem.detail);
        pnv_problem_clear(&problem);
    } else {
        service = QString::fromLatin1(form);
    }
    g_autoptr(PnvList) lists = pnvServiceLists(service.toUtf8().constData(), shareDir);
    if (!lists)
        return notInstalled(service);
    g_autoptr(PnvImport) import = pnv_import(utf8.constData(), service.toUtf8().constData(), lists, &problem);
    if (!import)
        return failed(problem);

    PnvImportedLink r;
    r.service = service;
    r.data = toMap(import->data);
    r.secrets = toMap(import->secrets);
    for (guint i = 0; i < import->warnings->len; i++)
        r.warnings << pnvProblemMessage(g_array_index(import->warnings, PnvProblem, i));
    if (!defaults.trimmed().isEmpty()) {
        const QJsonDocument doc = QJsonDocument::fromJson(defaults.toUtf8());
        if (!doc.isObject()) {
            PnvImportedLink bad;
            bad.error = QStringLiteral("bad-defaults");
            bad.detail = i18nc("@info", "The defaults are not a JSON object.");
            return bad;
        }
        // The import's DNS (an AmneziaWG config's) stays unless the defaults name their own.
        const NMStringMap d = pnvDefaultsData(doc.object(), service);
        for (auto it = d.cbegin(); it != d.cend(); ++it)
            r.data.insert(it.key(), it.value());
    }
    // Stored with the connection, as a subscription's: nothing to ask at Connect.
    for (auto it = r.secrets.cbegin(); it != r.secrets.cend(); ++it)
        r.data.insert(it.key() + QStringLiteral("-flags"), QStringLiteral("0"));
    {
        g_autoptr(GHashTable) t = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
        r.data.remove(QStringLiteral("schema"));
        for (auto it = r.data.cbegin(); it != r.data.cend(); ++it)
            g_hash_table_insert(t, g_strdup(it.key().toUtf8().constData()), g_strdup(it.value().toUtf8().constData()));
        const guint needed = pnv_profile_schema_needed(service.toUtf8().constData(), t);
        if (needed > 1)
            r.data.insert(QStringLiteral("schema"), QString::number(needed));
    }
    QString error;
    if (!pnvCheckSet(service, r.data, r.secrets, &error, shareDir)) {
        PnvImportedLink bad;
        bad.error = QStringLiteral("invalid");
        bad.detail = error;
        return bad;
    }
    r.name = clean(name);
    if (r.name.isEmpty())
        r.name = linkName(text);
    if (r.name.isEmpty())
        r.name = protocolName(service) + QLatin1Char(' ') + r.data.value(QStringLiteral("server"));
    return r;
}

bool pnvSameServer(const QString &service, const NMStringMap &data, const QString &otherService, const NMStringMap &other)
{
    const auto port = [](const NMStringMap &d) {
        return d.value(QStringLiteral("port"), d.value(QStringLiteral("ports")));
    };
    return service == otherService && !data.value(QStringLiteral("server")).isEmpty()
        && data.value(QStringLiteral("server")).compare(other.value(QStringLiteral("server")), Qt::CaseInsensitive) == 0
        && port(data) == port(other);
}
