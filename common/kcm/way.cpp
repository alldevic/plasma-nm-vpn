// SPDX-License-Identifier: MIT
#include "way.h"

#include <QUrl>

#include "pnv-profile.h"

static QString domainEntry(const QStringList &suffixes, const QString &name)
{
    for (const QString &s : suffixes)
        if (!name.isEmpty() && !s.isEmpty() && (name == s || name.endsWith(QLatin1Char('.') + s)))
            return s;
    return {};
}

static QString subnetEntry(const QStringList &subnets, const QHostAddress &address)
{
    for (const QString &s : subnets) {
        const QString cidr = s.contains(QLatin1Char('/')) ? s : s + (s.contains(QLatin1Char(':')) ? QLatin1String("/128") : QLatin1String("/32"));
        if (!s.isEmpty() && address.isInSubnet(QHostAddress::parseSubnet(cidr)))
            return s;
    }
    return {};
}

static QStringList strings(const char *const *list)
{
    QStringList out;
    for (; *list; list++)
        out << QString::fromLatin1(*list);
    return out;
}

QString pnvListOf(const NMStringMap &data)
{
    const QString mode = data.value(QStringLiteral("routing"));
    return mode.isEmpty() ? QString() : mode == QLatin1String("except-ru") ? QStringLiteral("ru") : QStringLiteral("blocked");
}

PnvWay pnvWay(const NMStringMap &data, bool amneziaWg, const QString &name, const QHostAddress &address, bool ipv6, const PnvListed &listed)
{
    if (address.protocol() == QAbstractSocket::IPv6Protocol && !ipv6)
        return {PnvWay::Refused, PnvWay::NoIpv6, {}};
    const QString list = pnvListOf(data);
    if (list.isEmpty())
        return {PnvWay::Through, PnvWay::All, {}};
    if (!domainEntry(strings(pnv_doh_names), name).isEmpty() || !subnetEntry(strings(pnv_doh_ips), address).isEmpty())
        return {PnvWay::Through, PnvWay::PublicDns, {}};
    const auto entries = [&data](const char *key) {
        return data.value(QLatin1String(key)).split(QLatin1Char(','), Qt::SkipEmptyParts);
    };
    const QString proxiedName = domainEntry(entries("proxied-domains"), name), proxiedSubnet = subnetEntry(entries("proxied-subnets"), address),
                  directName = domainEntry(entries("direct-domains"), name), directSubnet = subnetEntry(entries("direct-subnets"), address);
    const bool exceptRu = list == QLatin1String("ru");

    if (!proxiedName.isEmpty())
        return {PnvWay::Through, PnvWay::Yours, proxiedName};
    if (amneziaWg) {
        if (listed.blockedName)
            return {PnvWay::Through, PnvWay::Blocked, {}};
        if (!proxiedSubnet.isEmpty())
            return {PnvWay::Through, PnvWay::Yours, proxiedSubnet};
        if (!exceptRu && listed.address)
            return {PnvWay::Through, PnvWay::Blocked, {}};
    } else if (!proxiedSubnet.isEmpty()) {
        return {PnvWay::Through, PnvWay::Yours, proxiedSubnet};
    }
    if (!directName.isEmpty() || !directSubnet.isEmpty())
        return {PnvWay::Past, PnvWay::Yours, directName.isEmpty() ? directSubnet : directName};
    if (exceptRu && !amneziaWg && !domainEntry({QStringLiteral("ru"), QStringLiteral("su"), QStringLiteral("xn--p1ai")}, name).isEmpty())
        return {PnvWay::Past, PnvWay::RussianName, {}};
    const bool in = listed.address || (listed.name && !amneziaWg);
    if (exceptRu)
        return in ? PnvWay{PnvWay::Past, PnvWay::Russian, {}} : PnvWay{PnvWay::Through, PnvWay::NotRussian, {}};
    return in ? PnvWay{PnvWay::Through, PnvWay::Blocked, {}} : PnvWay{PnvWay::Past, PnvWay::NotBlocked, {}};
}

QString pnvHostOf(const QString &typed)
{
    const QString text = typed.trimmed();
    if (const QHostAddress address(text); !address.isNull())
        return address.toString();
    const QUrl url(text.contains(QStringLiteral("://")) ? text : QStringLiteral("https://") + text);
    QString host = url.host(QUrl::FullyEncoded).toLower();
    if (host.endsWith(QLatin1Char('.')))
        host.chop(1);
    return host;
}

QPair<QString, QString> pnvTraceOf(const QByteArray &body)
{
    QPair<QString, QString> out;
    for (const QByteArray &line : body.split('\n')) {
        if (line.startsWith("ip=") && !QHostAddress(QString::fromLatin1(line.mid(3).trimmed())).isNull())
            out.first = QString::fromLatin1(line.mid(3).trimmed());
        else if (line.startsWith("loc=") && line.trimmed().size() == 6)
            out.second = QString::fromLatin1(line.mid(4).trimmed());
    }
    return out;
}
