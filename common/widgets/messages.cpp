// SPDX-License-Identifier: MIT
#include "messages.h"

#include <KLazyLocalizedString>
#include <KLocalizedString>
#include <QRegularExpression>

#include "pnv-banners.h"

namespace
{
// args, in placeholder order: k the field, d the detail, p a 0-based position or list index (shown from 1),
// l a line number, n and x the limits.
struct Message {
    PnvCode code;
    KLazyLocalizedString text;
    const char *args;
};

constexpr Message messages[] = {
    // The validators (2.2).
    {PNV_E_UNKNOWN_SERVICE, kli18nc("@info", "The VPN type %1 is not known"), "d"},
    {PNV_E_SCHEMA_TOO_NEW, kli18nc("@info", "The profile is from a newer version of plasma-nm-vpn (this one knows schema %1)"), "x"},
    {PNV_E_UNKNOWN_KEY, kli18nc("@info", "Unknown setting %1"), "k"},
    {PNV_E_UNKNOWN_SECRET, kli18nc("@info", "Unknown secret %1"), "k"},
    {PNV_E_MISSING, kli18nc("@info", "%1: required"), "k"},
    {PNV_E_NOT_UTF8, kli18nc("@info", "%1: invalid text at position %2"), "kp"},
    {PNV_E_CONTROL_CHAR, kli18nc("@info", "%1: control character at position %2"), "kp"},
    {PNV_E_TOO_LONG, kli18nc("@info", "%1: longer than %2 bytes"), "kx"},
    {PNV_E_EMPTY, kli18nc("@info", "%1: empty"), "k"},
    {PNV_E_BAD_HOST, kli18nc("@info", "%1: not a host name or IP address (position %2)"), "kp"},
    {PNV_E_BAD_PORT, kli18nc("@info", "%1: not a port from %2 to %3"), "knx"},
    {PNV_E_BAD_PORTS, kli18nc("@info", "%1: not a list of ports and port ranges (position %2)"), "kp"},
    {PNV_E_BAD_PORT_RANGE, kli18nc("@info", "%1: a port range starts after its end (position %2)"), "kp"},
    {PNV_E_BAD_NUMBER, kli18nc("@info", "%1: not a number"), "k"},
    {PNV_E_OUT_OF_RANGE, kli18nc("@info", "%1: not from %2 to %3"), "knx"},
    {PNV_E_BAD_BOOL, kli18nc("@info", "%1: must be yes or no"), "k"},
    {PNV_E_BAD_ENUM, kli18nc("@info", "%1: not one of the choices"), "k"},
    {PNV_E_BAD_BASE64, kli18nc("@info", "%1: not valid base64 (position %2)"), "kp"},
    {PNV_E_BAD_HEX, kli18nc("@info", "%1: not valid hex (position %2)"), "kp"},
    {PNV_E_BAD_LENGTH, kli18nc("@info", "%1: must be %2 bytes long"), "kx"},
    {PNV_E_BAD_IP, kli18nc("@info", "%1: entry %2 is not an IP address"), "kp"},
    {PNV_E_BAD_CIDR, kli18nc("@info", "%1: entry %2 is not an IP address or subnet"), "kp"},
    {PNV_E_TOO_MANY, kli18nc("@info", "%1: more than %2 entries"), "kx"},
    {PNV_E_BAD_ALPN, kli18nc("@info", "%1: entry %2 is not an ALPN protocol name"), "kp"},
    {PNV_E_BAD_FLAGS, kli18nc("@info", "%1: the secret flags must be from %2 to %3"), "knx"},
    {PNV_E_BAD_JSON, kli18nc("@info", "%1: not valid JSON"), "k"},
    {PNV_E_JSON_NOT_OBJECT, kli18nc("@info", "%1: must be a JSON object"), "k"},
    {PNV_E_JSON_TOO_DEEP, kli18nc("@info", "%1: nested deeper than %2 levels"), "kx"},
    {PNV_E_EXTRA_FORBIDDEN, kli18nc("@info", "%1: %2 is never allowed"), "kd"},
    {PNV_E_EXTRA_NOT_ALLOWED, kli18nc("@info", "%1: %2 is not supported with this core version"), "kd"},
    {PNV_E_EXTRA_BAD_VALUE, kli18nc("@info", "%1: %2 has a value of a kind that is not allowed"), "kd"},
    {PNV_E_LIST_FILE, kli18nc("@info", "Cannot read %1 of the core package"), "d"},
    {PNV_E_LIST_ENTRY, kli18nc("@info", "%1 of the core package has a bad entry on line %2"), "dl"},
    {PNV_E_BAD_PATH, kli18nc("@info", "%1: must start with / and have no spaces"), "k"},
    {PNV_E_BAD_ENCRYPTION, kli18nc("@info", "%1: must be none or a VLESS Encryption key"), "k"},
    {PNV_E_BAD_CHAIN, kli18nc("@info", "%1: a tag chain cannot hold the characters # = [ ] or control characters"), "k"},
    // The import parsers (6.6).
    {PNV_E_IMPORT_FORMAT, kli18nc("@info", "This is not a hysteria2://, hy2://, vless://, tuic://, anytls://, trojan://, ss:// or vpn:// link nor an AmneziaWG, xray or sing-box configuration"), ""},
    {PNV_E_IMPORT_TOO_LARGE, kli18nc("@info", "The text to import is larger than %1 bytes"), "x"},
    {PNV_E_IMPORT_UNSUPPORTED, kli18nc("@info", "%1 is not supported in this version"), "d"},
    {PNV_E_IMPORT_BAD_LINK, kli18nc("@info the part of a link: host, port, path…", "The link has a malformed %1"), "d"},
    {PNV_E_IMPORT_NOT_REALITY, kli18nc("@info", "The link's %1 is not supported: VLESS takes Reality over TCP, XHTTP or gRPC, or TLS over XHTTP, WebSocket, gRPC or HTTPUpgrade"), "k"},
    {PNV_E_IMPORT_PEERS, kli18nc("@info", "The configuration has more than one [Peer]; only one is supported"), ""},
    {PNV_E_IMPORT_BAD_LINE, kli18nc("@info", "The configuration has a malformed line %1"), "l"},
    {PNV_E_IMPORT_DUPLICATE, kli18nc("@info", "%1 is given twice"), "k"},
    {PNV_W_DROPPED, kli18nc("@info", "%1 is not supported here and was dropped"), "k"},
    {PNV_W_WG_QUICK, kli18nc("@info", "%1 is a wg-quick setting and was dropped"), "k"},
    {PNV_W_EXTRA_ADDRESS, kli18nc("@info", "%1: entry %2 was dropped, only the first address of each family is used"), "kp"},
    {PNV_W_IPV6, kli18nc("@info", "%1: entry %2 is IPv6 and was dropped"), "kp"},
    {PNV_W_DNS_NAME, kli18nc("@info", "%1: entry %2 is not an IP address and was dropped"), "kp"},
    {PNV_W_TO_EXTRA, kli18nc("@info", "%1 was carried into the additional parameters"), "k"},
    // The export (6.8).
    {PNV_W_EXPORT_LOST, kli18nc("@info", "%1 is not carried by this format and is left out"), "k"},
    {PNV_W_EXPORT_NO_SECRET, kli18nc("@info", "%1 is asked for every time, so it is not in the export"), "k"},
    {PNV_E_DNS_NO_IP4, kli18nc("@info", "%1: add at least one IPv4 server, the connection check needs one"), "k"},
    // AmneziaVPN's vpn:// (8.18).
    {PNV_E_IMPORT_FORMAT_VERSION, kli18nc("@info", "The AmneziaVPN configuration is from a newer version of AmneziaVPN (format %1 is the newest known)"), "x"},
    {PNV_E_IMPORT_NO_CONTAINER, kli18nc("@info %1: AmneziaVPN container names", "The link has no protocol this version supports (it has: %1)"), "d"},
    {PNV_E_IMPORT_OTHER_SERVICE, kli18nc("@info", "The link is for another VPN type (%1)"), "d"},
    {PNV_W_CONTAINER_SKIPPED, kli18nc("@info %1: an AmneziaVPN container name", "The link's %1 was not imported"), "d"},
    {PNV_E_IMPORT_FULL_ACCESS, kli18nc("@info", "This link gives full access to an AmneziaVPN server. In AmneziaVPN, share a connection to the server instead and import that link"), ""},
    {PNV_E_IMPORT_API_KEY, kli18nc("@info", "This is an AmneziaVPN subscription key, which works only through Amnezia's own service"), ""},
    {PNV_E_IMPORT_BACKUP, kli18nc("@info", "This is an AmneziaVPN backup or a list of servers: import one connection link instead"), ""},
    // Client JSON (8.20).
    {PNV_E_IMPORT_CHAIN, kli18nc("@info %1: an outbound's tag", "The connection goes on through %1: a chain of servers is not supported"), "d"},
    {PNV_E_IMPORT_SEVERAL, kli18nc("@info %1: an outbound's tag", "%1 picks the server itself among several: import a configuration with one server"), "d"},
    {PNV_W_OUTBOUND_SKIPPED, kli18nc("@info %1: an outbound's tag", "%1 was not imported, only the server the configuration uses by default"), "d"},
    {PNV_E_NOT_FOR_TRANSPORT, kli18nc("@info", "%1 is not used with the transport this connection has"), "k"},
    {PNV_E_BAD_DOMAIN, kli18nc("@info", "%1: entry %2 is not a domain name such as example.com"), "kp"},
    {PNV_E_PUBLIC_SUFFIX, kli18nc("@info", "%1: entry %2 is a public suffix such as co.uk, which would take in other people's sites"), "kp"},
    {PNV_E_WHOLE_FAMILY, kli18nc("@info", "%1: entry %2 covers all addresses; choose the mode instead"), "kp"},
    {PNV_E_BAD_GRPC_SERVICE, kli18nc("@info", "%1 is not a gRPC service name: letters, digits and punctuation without spaces, not starting with /"), "k"},
    {PNV_E_ADDRESSES_ONLY, kli18nc("@info", "%1: AmneziaWG routes by address only; list subnets instead"), "k"},
    {PNV_E_SUB_ENCRYPTED, kli18nc("@info", "The subscription is encrypted, which this version cannot read yet"), ""},
    {PNV_E_SUB_HAPP, kli18nc("@info", "The subscription has only Happ's own encrypted links, which only Happ can read"), ""},
    {PNV_E_NOT_FOR_SECURITY, kli18nc("@info", "%1 is not used with the security this connection has"), "k"},
    {PNV_E_BAD_APP, kli18nc("@info", "%1: entry %2 is not an application's desktop id"), "kp"},
    {PNV_E_IMPORT_INSECURE, kli18nc("@info", "%1: the server's certificate would not be checked, which Xray no longer allows. Ask the provider for a server with a valid certificate"), "k"},
    {PNV_E_APP_BOTH, kli18nc("@info", "%1: %2 cannot go both directly and through the VPN"), "kd"},
    {PNV_W_ROUTING_NOT_IMPORTED, kli18nc("@info", "The provider's routing rules were not imported: choose the mode and your lists under Routing"), ""},
};

const Message *find(PnvCode code)
{
    for (const auto &m : messages)
        if (m.code == code)
            return &m;
    return nullptr;
}

// Names come from the profile: cut short like the daemon does for the journal.
QString name(const char *s)
{
    const QString text = QString::fromUtf8(s ? s : "");
    return text.size() > 64 ? text.left(64) + QStringLiteral("…") : text;
}
}

QString pnvProblemMessage(const PnvProblem &p, const QString &label)
{
    const Message *m = find(p.code);
    if (!m)
        return QString::fromLatin1(pnv_code_name(p.code));
    KLocalizedString text = m->text;
    for (const char *a = m->args; *a; a++) {
        switch (*a) {
        case 'k':
            text = text.subs(label.isEmpty() ? name(p.key) : label);
            break;
        case 'd':
            text = text.subs(name(p.detail));
            break;
        case 'p':
            text = text.subs(p.position + 1);
            break;
        case 'l':
            text = text.subs(p.position);
            break;
        case 'n':
            text = text.subs(p.min);
            break;
        case 'x':
            text = text.subs(p.max);
            break;
        }
    }
    return text.toString();
}

bool pnvHasMessage(PnvCode code)
{
    return find(code);
}

QString pnvBannerText(const QString &line)
{
    if (line == QLatin1String(PNV_BANNER_IPV6_OFF))
        return i18nc("@info", "IPv6 is off for this connection: the VPN server does not reach IPv6.");
    if (line == QLatin1String(PNV_BANNER_ROUTING_FULL))
        return i18nc("@info", "Routing is off for now: the list is not ready, so all traffic goes through the VPN.");
    if (line == QLatin1String(PNV_BANNER_RESOLVER_DOWN))
        return i18nc("@info", "Domain rules are off for now: all traffic goes through the VPN, with the profile's DNS.");
    if (line == QLatin1String(PNV_BANNER_NO_QUERIES))
        return i18nc("@info", "Domain rules see no DNS queries: sites an application resolves by itself follow the "
                              "address lists only.");
    if (line == QLatin1String(PNV_BANNER_APPS_SHARED))
        return i18nc("@info", "Applications in your lists are ignored: this connection is for all users.");
    if (line == QLatin1String(PNV_BANNER_APPS_CAP))
        return i18nc("@info", "Too many applications to follow: new ones follow the routing mode.");
    if (line == QLatin1String(PNV_BANNER_FORCED_UNSURE))
        return i18nc("@info", "For now it is not possible to tell applications apart: every application you started "
                              "goes through the VPN, even to sites that normally go directly.");
    if (line == QLatin1String(PNV_BANNER_FORCED_BLOCKED))
        return i18nc("@info", "Applications you send through the VPN stay blocked until you connect again or press "
                              "Clear.");
    if (line.startsWith(QLatin1String(PNV_BANNER_STATUS))) {
        QStringList out;
        for (const QString &entry : line.mid(QLatin1String(PNV_BANNER_STATUS).size()).split(QStringLiteral("; "))) {
            const qsizetype colon = entry.lastIndexOf(QStringLiteral(": "));
            const QString id = entry.left(colon), state = entry.mid(colon + 2);
            static const QRegularExpression followed(QStringLiteral("^followed \\((\\d+)\\)$"));
            const QRegularExpressionMatch m = followed.match(state);
            if (colon < 0)
                out << entry;
            else if (m.hasMatch())
                out << i18ncp("@info %2 an application's id", "%2: followed (%1 unit)", "%2: followed (%1 units)",
                              m.captured(1).toInt(), id);
            else if (state == QLatin1String("not running"))
                out << i18nc("@info %1 an application's id", "%1: not running", id);
            else if (state == QLatin1String("cannot be followed"))
                out << i18nc("@info %1 an application's id", "%1: cannot be followed", id);
            else
                out << entry;
        }
        return i18nc("@info %1 each application's status", "Applications: %1", out.join(QStringLiteral("; ")));
    }
    if (line.startsWith(QLatin1String(PNV_BANNER_UNFOLLOWED)))
        return i18nc("@info %1 applications' ids", "Not followed, so they follow the routing mode: %1",
                     line.mid(QLatin1String(PNV_BANNER_UNFOLLOWED).size()));
    if (line.startsWith(QLatin1String(PNV_BANNER_NEWLY_DIRECT)))
        return i18nc("@info %1 applications' ids", "Followed into a unit of another name, so they now go directly for "
                                                   "every site: %1",
                     line.mid(QLatin1String(PNV_BANNER_NEWLY_DIRECT).size()));
    if (line == QLatin1String(PNV_BANNER_SET_FULL))
        return i18nc("@info", "Too many addresses for the domain rules: all traffic goes through the VPN until you "
                              "reconnect.");
    return line;
}
