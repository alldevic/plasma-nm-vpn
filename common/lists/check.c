/* SPDX-License-Identifier: MIT */
/* The bounds of a list (9.11): what a valid but hostile list could still do is limited by these, shipped in the
 * package (lists.conf) and checked before a list replaces the last good one. */
#include <string.h>

#include "pnv-lists.h"

static gboolean fail(GError **error, const char *fmt, ...) G_GNUC_PRINTF(2, 3);

static gboolean fail(GError **error, const char *fmt, ...)
{
    va_list args;

    va_start(args, fmt);
    if (error)
        *error = g_error_new_valist(PNV_LISTS_ERROR, 0, fmt, args);
    va_end(args);
    return FALSE;
}

/* [<name>] in lists.conf; a missing key fails, so that a list is never checked against a default. */
gboolean pnv_lists_load_caps(const char *path, const char *name, PnvListCaps *caps, GError **error)
{
    g_autoptr(GKeyFile) file = g_key_file_new();
    static const struct {
        const char *key;
        gsize offset;
        gboolean real;
    } keys[] = {
        {"domains-min", G_STRUCT_OFFSET(PnvListCaps, domains_min)},
        {"domains-max", G_STRUCT_OFFSET(PnvListCaps, domains_max)},
        {"ipv4-min", G_STRUCT_OFFSET(PnvListCaps, v4_min)},
        {"ipv4-max", G_STRUCT_OFFSET(PnvListCaps, v4_max)},
        {"ipv6-min", G_STRUCT_OFFSET(PnvListCaps, v6_min)},
        {"ipv6-max", G_STRUCT_OFFSET(PnvListCaps, v6_max)},
        {"cover4-min", G_STRUCT_OFFSET(PnvListCaps, cover4_min), TRUE},
        {"cover4-max", G_STRUCT_OFFSET(PnvListCaps, cover4_max), TRUE},
        {"prefix4-min", G_STRUCT_OFFSET(PnvListCaps, prefix4_min)},
        {"prefix6-min", G_STRUCT_OFFSET(PnvListCaps, prefix6_min)},
        {"change-max", G_STRUCT_OFFSET(PnvListCaps, change_max), TRUE},
        {"age-max-days", G_STRUCT_OFFSET(PnvListCaps, age_max_days)},
    };

    if (!g_key_file_load_from_file(file, path, G_KEY_FILE_NONE, error))
        return FALSE;
    for (gsize i = 0; i < G_N_ELEMENTS(keys); i++) {
        g_autoptr(GError) e = NULL;
        guint8 *at = (guint8 *)caps + keys[i].offset;

        if (keys[i].real) {
            gdouble v = g_key_file_get_double(file, name, keys[i].key, &e);
            if (!e && v >= 0)
                memcpy(at, &v, sizeof v);
        } else {
            gint v = g_key_file_get_integer(file, name, keys[i].key, &e);
            if (!e && v >= 0)
                *(guint *)at = v;
        }
        if (e)
            return fail(error, "%s: [%s] %s: %s", path, name, keys[i].key, e->message);
    }
    if (caps->change_max < 1)
        return fail(error, "%s: [%s] change-max is below 1", path, name);
    return TRUE;
}

static int compare4(gconstpointer a, gconstpointer b)
{
    const PnvCidr4 *x = a, *y = b;
    return x->address != y->address ? (x->address < y->address ? -1 : 1) : (int)x->prefix - (int)y->prefix;
}

/* Sorted, with the prefixes another one holds removed. */
static void normalize4(GArray *v4)
{
    guint kept = 0;

    g_array_sort(v4, compare4);
    for (guint i = 0; i < v4->len; i++) {
        PnvCidr4 c = g_array_index(v4, PnvCidr4, i);
        if (kept) {
            const PnvCidr4 *last = &g_array_index(v4, PnvCidr4, kept - 1);
            guint32 mask = last->prefix ? ~0u << (32 - last->prefix) : 0;
            if ((c.address & mask) == last->address)
                continue;
        }
        g_array_index(v4, PnvCidr4, kept++) = c;
    }
    g_array_set_size(v4, kept);
}

static int compare6(gconstpointer a, gconstpointer b)
{
    const PnvCidr6 *x = a, *y = b;
    int c = memcmp(x->address, y->address, 16);
    return c ? c : (int)x->prefix - (int)y->prefix;
}

static gboolean holds6(const PnvCidr6 *outer, const PnvCidr6 *inner)
{
    guint full = outer->prefix / 8, rest = outer->prefix % 8;

    if (memcmp(outer->address, inner->address, full) != 0)
        return FALSE;
    return !rest || ((outer->address[full] ^ inner->address[full]) & (0xff << (8 - rest))) == 0;
}

static void normalize6(GArray *v6)
{
    guint kept = 0;

    g_array_sort(v6, compare6);
    for (guint i = 0; i < v6->len; i++) {
        PnvCidr6 c = g_array_index(v6, PnvCidr6, i);
        if (kept && holds6(&g_array_index(v6, PnvCidr6, kept - 1), &c))
            continue;
        g_array_index(v6, PnvCidr6, kept++) = c;
    }
    g_array_set_size(v6, kept);
}

gdouble pnv_lists_cover4(const GArray *v4)
{
    gdouble addresses = 0;

    for (guint i = 0; i < v4->len; i++)
        addresses += (gdouble)(1ull << (32 - g_array_index(v4, PnvCidr4, i).prefix));
    return addresses / 4294967296.0;
}

/* Only global unicast space may go into a list: no private, shared, loopback, link-local or multicast prefix, and
 * no prefix that holds one (9.7: a direct prefix over the management network once cut an ssh session). */
static gboolean global4(const PnvCidr4 *c)
{
    static const PnvCidr4 reserved[] = {
        {0x00000000, 8},  {0x0a000000, 8},  {0x64400000, 10}, {0x7f000000, 8}, {0xa9fe0000, 16},
        {0xac100000, 12}, {0xc0000000, 24}, {0xc0a80000, 16}, {0xc6120000, 15}, {0xe0000000, 3},
    };

    for (gsize i = 0; i < G_N_ELEMENTS(reserved); i++) {
        guint p = MIN(c->prefix, reserved[i].prefix);
        guint32 mask = p ? ~0u << (32 - p) : 0;
        if ((c->address & mask) == (reserved[i].address & mask))
            return FALSE;
    }
    return TRUE;
}

static gboolean global6(const PnvCidr6 *c)
{
    /* 2000::/3 only, which holds none of the local ranges. */
    return c->prefix >= 3 && (c->address[0] & 0xe0) == 0x20;
}

static gboolean within_change(guint now, guint before, gdouble change_max)
{
    if (!before)
        return TRUE;
    return now <= before * change_max && now * change_max >= before;
}

gboolean pnv_lists_check(const PnvRuleList *list, const PnvListCaps *caps, const guint previous[3], GError **error)
{
    gdouble cover;

    normalize4(list->v4);
    normalize6(list->v6);
    if (list->domains->len < caps->domains_min || list->domains->len > caps->domains_max)
        return fail(error, "%u domains, outside %u-%u", list->domains->len, caps->domains_min, caps->domains_max);
    if (list->v4->len < caps->v4_min || list->v4->len > caps->v4_max)
        return fail(error, "%u IPv4 prefixes, outside %u-%u", list->v4->len, caps->v4_min, caps->v4_max);
    if (list->v6->len < caps->v6_min || list->v6->len > caps->v6_max)
        return fail(error, "%u IPv6 prefixes, outside %u-%u", list->v6->len, caps->v6_min, caps->v6_max);
    for (guint i = 0; i < list->v4->len; i++) {
        const PnvCidr4 *c = &g_array_index(list->v4, PnvCidr4, i);
        if (c->prefix < caps->prefix4_min)
            return fail(error, "an IPv4 prefix /%u is broader than /%u", c->prefix, caps->prefix4_min);
        if (!global4(c))
            return fail(error, "an IPv4 prefix is not in the global unicast space");
    }
    for (guint i = 0; i < list->v6->len; i++) {
        const PnvCidr6 *c = &g_array_index(list->v6, PnvCidr6, i);
        if (c->prefix < caps->prefix6_min)
            return fail(error, "an IPv6 prefix /%u is broader than /%u", c->prefix, caps->prefix6_min);
        if (!global6(c))
            return fail(error, "an IPv6 prefix is not in the global unicast space");
    }
    cover = pnv_lists_cover4(list->v4);
    if (list->v4->len && (cover < caps->cover4_min || cover > caps->cover4_max))
        return fail(error, "the IPv4 prefixes cover %.4f%% of the space, outside %.4f%%-%.4f%%", cover * 100,
                    caps->cover4_min * 100, caps->cover4_max * 100);
    if (previous && (!within_change(list->domains->len, previous[0], caps->change_max) ||
                     !within_change(list->v4->len, previous[1], caps->change_max) ||
                     !within_change(list->v6->len, previous[2], caps->change_max)))
        return fail(error, "the list changed by more than %gx against the last good one", caps->change_max);
    return TRUE;
}
