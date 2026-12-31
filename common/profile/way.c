/* SPDX-License-Identifier: MIT */
#include "pnv-way.h"

#include <string.h>

#include "pnv-profile.h"

static gboolean domain_holds(const char *suffix, const char *name)
{
    gsize s = strlen(suffix), n = name ? strlen(name) : 0;

    return s && n >= s && g_str_equal(name + n - s, suffix) && (n == s || name[n - s - 1] == '.');
}

static gboolean subnet_holds(const char *subnet, GInetAddress *address)
{
    g_autoptr(GArray) v4 = NULL, v6 = NULL;
    g_auto(PnvProblem) problem = {0};
    const guint8 *bytes = g_inet_address_to_bytes(address);

    if (!pnv_parse_subnet_list("direct-subnets", subnet, 1, &v4, &v6, &problem))
        return FALSE;
    if (g_inet_address_get_family(address) == G_SOCKET_FAMILY_IPV4) {
        const PnvCidr4 *c = v4 && v4->len ? &g_array_index(v4, PnvCidr4, 0) : NULL;
        guint32 a = (guint32)bytes[0] << 24 | bytes[1] << 16 | bytes[2] << 8 | bytes[3];
        return c && !((a ^ c->address) & (~0u << (32 - c->prefix)));
    } else {
        const PnvCidr6 *c = v6 && v6->len ? &g_array_index(v6, PnvCidr6, 0) : NULL;
        guint whole = c ? c->prefix / 8 : 0, rest = c ? c->prefix % 8 : 0;
        return c && !memcmp(bytes, c->address, whole) &&
               (!rest || !((bytes[whole] ^ c->address[whole]) >> (8 - rest)));
    }
}

/* The entry of a comma-separated list that holds the name (address NULL) or the address. */
static char *entry(const char *list, const char *name, GInetAddress *address)
{
    g_auto(GStrv) entries = g_strsplit(list ? list : "", ",", -1);

    for (char **e = entries; *e; e++) {
        g_strstrip(*e);
        if (address ? subnet_holds(*e, address) : domain_holds(*e, name))
            return g_strdup(*e);
    }
    return NULL;
}

static gboolean public_dns(const char *name, GInetAddress *address)
{
    for (const char *const *n = pnv_doh_names; *n; n++)
        if (domain_holds(*n, name))
            return TRUE;
    for (const char *const *ip = pnv_doh_ips; *ip; ip++)
        if (subnet_holds(*ip, address))
            return TRUE;
    return FALSE;
}

const char *pnv_way_list(const char *routing)
{
    return !routing || !*routing ? NULL : g_str_equal(routing, "except-ru") ? "ru" : "blocked";
}

PnvWay pnv_way(const PnvWayRules *r, const char *name, GInetAddress *address, const PnvWayListed *listed)
{
    const char *list = pnv_way_list(r->routing);
    gboolean except_ru = g_strcmp0(list, "ru") == 0, in = listed->address || (listed->name && !r->amneziawg);
    char *yours;

    if (g_inet_address_get_family(address) == G_SOCKET_FAMILY_IPV6 && !r->ipv6)
        return (PnvWay){PNV_WAY_NOWHERE, PNV_WAY_NO_IPV6};
    if (!list)
        return (PnvWay){PNV_WAY_THROUGH, PNV_WAY_ALL};
    if (public_dns(name, address))
        return (PnvWay){PNV_WAY_THROUGH, PNV_WAY_PUBLIC_DNS};
    if ((yours = entry(r->proxied_domains, name, NULL)))
        return (PnvWay){PNV_WAY_THROUGH, PNV_WAY_YOURS, yours};
    if (r->amneziawg && listed->blocked_name)
        return (PnvWay){PNV_WAY_THROUGH, PNV_WAY_BLOCKED};
    if ((yours = entry(r->proxied_subnets, name, address)))
        return (PnvWay){PNV_WAY_THROUGH, PNV_WAY_YOURS, yours};
    if (r->amneziawg && !except_ru && listed->address)
        return (PnvWay){PNV_WAY_THROUGH, PNV_WAY_BLOCKED};
    if ((yours = entry(r->direct_domains, name, NULL)) || (yours = entry(r->direct_subnets, name, address)))
        return (PnvWay){PNV_WAY_PAST, PNV_WAY_YOURS, yours};
    if (except_ru && !r->amneziawg &&
        (domain_holds("ru", name) || domain_holds("su", name) || domain_holds("xn--p1ai", name)))
        return (PnvWay){PNV_WAY_PAST, PNV_WAY_RUSSIAN_NAME};
    if (except_ru)
        return in ? (PnvWay){PNV_WAY_PAST, PNV_WAY_RUSSIAN} : (PnvWay){PNV_WAY_THROUGH, PNV_WAY_NOT_RUSSIAN};
    return in ? (PnvWay){PNV_WAY_THROUGH, PNV_WAY_BLOCKED} : (PnvWay){PNV_WAY_PAST, PNV_WAY_NOT_BLOCKED};
}

char *pnv_way_host(const char *typed)
{
    g_autofree char *text = g_strstrip(g_strdup(typed)), *link = NULL, *host = NULL, *ascii = NULL;
    g_autoptr(GInetAddress) address = g_inet_address_new_from_string(text);
    gsize length;

    if (address)
        return g_inet_address_to_string(address);
    link = strstr(text, "://") ? g_strdup(text) : g_strconcat("https://", text, NULL);
    if (!g_uri_split(link, G_URI_FLAGS_PARSE_RELAXED, NULL, NULL, &host, NULL, NULL, NULL, NULL, NULL) || !host)
        return NULL;
    if ((address = g_inet_address_new_from_string(host)))
        return g_inet_address_to_string(address);
    ascii = g_hostname_to_ascii(host);
    if (!ascii)
        return NULL;
    length = strlen(ascii);
    if (length && ascii[length - 1] == '.')
        ascii[--length] = '\0';
    for (char *c = ascii; *c; c++) {
        *c = g_ascii_tolower(*c);
        if (!g_ascii_isalnum(*c) && !strchr("-_.", *c))
            return NULL;
    }
    return length && *ascii != '.' && *ascii != '-' ? g_steal_pointer(&ascii) : NULL;
}
