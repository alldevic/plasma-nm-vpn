/* SPDX-License-Identifier: MIT */
#include "pnv-resrules.h"

#include <arpa/inet.h>
#include <string.h>
#include <sys/socket.h>

/* Never in any set (10.3): private, shared and local ranges, our TUN pool, multicast and reserved; the NAT64
 * prefixes, IPv4-mapped, 6to4 and Teredo, so embedded IPv4 never counts. */
static const char *const never_ranges[] = {
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
    "198.18.0.0/15", "224.0.0.0/3", "::/8", "64:ff9b::/96", "64:ff9b:1::/48", "2001::/32", "2002::/16", "fc00::/7",
    "fe80::/10", "ff00::/8", NULL,
};

PnvResRules *pnv_res_rules_new(void)
{
    PnvResRules *r = g_new0(PnvResRules, 1);
    g_autofree char *ranges = g_strjoinv(", ", (char **)never_ranges);
    g_autoptr(GArray) v4 = NULL, v6 = NULL;

    r->direct_names = g_ptr_array_new_with_free_func(g_free);
    r->proxied_names = g_ptr_array_new_with_free_func(g_free);
    /* A browser's own resolver never goes direct (10.27). */
    for (const char *const *n = pnv_doh_names; *n; n++)
        g_ptr_array_add(r->proxied_names, g_strdup(*n));
    r->proxied4 = g_array_new(FALSE, FALSE, sizeof(PnvCidr4));
    r->proxied6 = g_array_new(FALSE, FALSE, sizeof(PnvCidr6));
    r->live = g_hash_table_new_full(g_bytes_hash, g_bytes_equal, (GDestroyNotify)g_bytes_unref, g_free);
    pnv_parse_cidr_list("never", ranges, 64, &v4, &v6, NULL);
    r->never4 = g_steal_pointer(&v4);
    r->never6 = g_steal_pointer(&v6);
    return r;
}

void pnv_res_rules_free(PnvResRules *r)
{
    if (!r)
        return;
    g_ptr_array_unref(r->direct_names);
    g_ptr_array_unref(r->proxied_names);
    g_array_unref(r->never4);
    g_array_unref(r->never6);
    g_array_unref(r->proxied4);
    g_array_unref(r->proxied6);
    g_hash_table_unref(r->live);
    g_free(r);
}

gboolean pnv_res_rules_never(PnvResRules *r, const char *address)
{
    PnvCidr4 c4 = {.prefix = 32};
    PnvCidr6 c6 = {.prefix = 128};
    struct in_addr a;

    if (inet_pton(AF_INET, address, &a) == 1) {
        c4.address = ntohl(a.s_addr);
        g_array_append_val(r->never4, c4);
        return TRUE;
    }
    if (inet_pton(AF_INET6, address, c6.address) == 1) {
        g_array_append_val(r->never6, c6);
        return TRUE;
    }
    return FALSE;
}

gboolean pnv_reslink_parse(const void *data, gsize length, PnvResRecord *r)
{
    if (length != sizeof *r)
        return FALSE;
    memcpy(r, data, sizeof *r);
    if (r->version != PNV_RESLINK_VERSION || (r->flags & ~PNV_RESLINK_BLOCKED) || r->reserved[0] || r->reserved[1] ||
        r->reserved[2] || !r->count || r->count > PNV_RESLINK_MAX_ADDRESSES || !r->name_length ||
        r->name_length > 253 || r->name[0] == '.' || r->name[r->name_length - 1] == '.')
        return FALSE;
    for (guint i = 0; i < r->name_length; i++)
        if (!(g_ascii_islower(r->name[i]) || g_ascii_isdigit(r->name[i]) || strchr("-_.", r->name[i])) || !r->name[i])
            return FALSE;
    for (guint i = 0; i < r->count; i++) {
        const PnvResAddress *a = &r->addresses[i];
        if ((a->family != AF_INET && a->family != AF_INET6) || a->ttl < PNV_RESLINK_TTL_MIN ||
            a->ttl > PNV_RESLINK_TTL_MAX)
            return FALSE;
    }
    return TRUE;
}

gboolean pnv_res_name_under(const char *name, gsize length, const GPtrArray *listed)
{
    for (guint i = 0; i < listed->len; i++) {
        const char *n = listed->pdata[i];
        gsize l = strlen(n);
        if (l == length ? memcmp(name, n, l) == 0
                        : l < length && name[length - l - 1] == '.' && memcmp(name + length - l, n, l) == 0)
            return TRUE;
    }
    return FALSE;
}

static gboolean in4(const GArray *list, guint32 address)
{
    for (guint i = 0; i < list->len; i++) {
        const PnvCidr4 *c = &g_array_index(list, PnvCidr4, i);
        guint32 mask = c->prefix ? ~0u << (32 - c->prefix) : 0;
        if ((address & mask) == (c->address & mask))
            return TRUE;
    }
    return FALSE;
}

static gboolean in6(const GArray *list, const guint8 *address)
{
    for (guint i = 0; list && i < list->len; i++) {
        const PnvCidr6 *c = &g_array_index(list, PnvCidr6, i);
        guint full = c->prefix / 8, rest = c->prefix % 8;
        if (memcmp(c->address, address, full) == 0 &&
            (!rest || ((c->address[full] ^ address[full]) & (0xff << (8 - rest))) == 0))
            return TRUE;
    }
    return FALSE;
}

static GBytes *key(const PnvResAddress *a)
{
    guint8 k[17] = {a->family};
    memcpy(k + 1, a->address, 16);
    return g_bytes_new(k, sizeof k);
}

static gboolean live(PnvResRules *r, GBytes *k, gint64 now)
{
    gint64 *expiry = g_hash_table_lookup(r->live, k);

    if (expiry && *expiry <= now) {
        g_hash_table_remove(r->live, k);
        return FALSE;
    }
    return expiry != NULL;
}

PnvResVerdict pnv_res_decide(PnvResRules *r, const PnvResRecord *record, guint index, gint64 now)
{
    const PnvResAddress *a = &record->addresses[index];
    gboolean v4 = a->family == AF_INET;
    guint32 address4 = v4 ? (guint32)a->address[0] << 24 | a->address[1] << 16 | a->address[2] << 8 | a->address[3] : 0;
    g_autoptr(GBytes) k = key(a);

    if (v4 ? in4(r->never4, address4) : in6(r->never6, a->address))
        return PNV_RES_NEVER;
    /* Proxied may be filled freely: it only sends more through the tunnel. */
    if ((record->flags & PNV_RESLINK_BLOCKED) || pnv_res_name_under(record->name, record->name_length, r->proxied_names)) {
        gint64 *expiry = g_new(gint64, 1);
        *expiry = now + (gint64)(a->ttl + 60) * G_USEC_PER_SEC;
        g_hash_table_replace(r->live, g_bytes_ref(k), expiry);
        return PNV_RES_PROXIED;
    }
    if (!pnv_res_name_under(record->name, record->name_length, r->direct_names))
        return PNV_RES_LISTS;
    if ((v4 ? in4(r->proxied4, address4) : in6(r->proxied6, a->address)) || live(r, k, now))
        return PNV_RES_HELD;
    return PNV_RES_DIRECT;
}
