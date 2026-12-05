/* SPDX-License-Identifier: MIT */
#include "pnv-names.h"

#include <string.h>

guint64 pnv_names_hash(const char *name, gsize length)
{
    guint64 h = 0xcbf29ce484222325ull;

    for (gsize i = 0; i < length; i++)
        h = (h ^ (guint8)name[i]) * 0x100000001b3ull;
    return h;
}

static int ascending(gconstpointer a, gconstpointer b)
{
    guint64 x = *(const guint64 *)a, y = *(const guint64 *)b;
    return x < y ? -1 : x > y;
}

GBytes *pnv_names_compile(const GPtrArray *names)
{
    g_autoptr(GArray) hashes = g_array_sized_new(FALSE, FALSE, sizeof(guint64), names->len);
    GByteArray *out = g_byte_array_sized_new(PNV_NAMES_HEADER + names->len * 8);
    guint kept = 0;
    guint32 version = GUINT32_TO_LE(PNV_NAMES_VERSION), reserved = 0;
    guint64 count;

    for (guint i = 0; i < names->len; i++) {
        guint64 h = pnv_names_hash(names->pdata[i], strlen(names->pdata[i]));
        g_array_append_val(hashes, h);
    }
    g_array_sort(hashes, ascending);
    for (guint i = 0; i < hashes->len; i++)
        if (!kept || g_array_index(hashes, guint64, i) != g_array_index(hashes, guint64, kept - 1))
            g_array_index(hashes, guint64, kept++) = GUINT64_TO_LE(g_array_index(hashes, guint64, i));
    count = GUINT64_TO_LE(kept);
    g_byte_array_append(out, (const guint8 *)PNV_NAMES_MAGIC, 8);
    g_byte_array_append(out, (const guint8 *)&version, 4);
    g_byte_array_append(out, (const guint8 *)&reserved, 4);
    g_byte_array_append(out, (const guint8 *)&count, 8);
    g_byte_array_append(out, (const guint8 *)hashes->data, kept * 8);
    return g_byte_array_free_to_bytes(out);
}

gboolean pnv_names_check(const guint8 *data, gsize size, const guint64 **hashes, guint64 *count)
{
    guint32 version;
    guint64 n;
    const guint64 *h;

    if (size < PNV_NAMES_HEADER || memcmp(data, PNV_NAMES_MAGIC, 8) != 0 || (gsize)data % 8)
        return FALSE;
    memcpy(&version, data + 8, 4);
    memcpy(&n, data + 16, 8);
    n = GUINT64_FROM_LE(n);
    if (GUINT32_FROM_LE(version) != PNV_NAMES_VERSION || n > PNV_NAMES_MAX || size != PNV_NAMES_HEADER + n * 8)
        return FALSE;
    h = (const guint64 *)(data + PNV_NAMES_HEADER);
    for (guint64 i = 1; i < n; i++)
        if (GUINT64_FROM_LE(h[i - 1]) >= GUINT64_FROM_LE(h[i]))
            return FALSE;
    *hashes = h;
    *count = n;
    return TRUE;
}

static gboolean has(const guint64 *hashes, guint64 count, guint64 h)
{
    guint64 lo = 0, hi = count;

    while (lo < hi) {
        guint64 mid = lo + (hi - lo) / 2;
        if (GUINT64_FROM_LE(hashes[mid]) < h)
            lo = mid + 1;
        else
            hi = mid;
    }
    return lo < count && GUINT64_FROM_LE(hashes[lo]) == h;
}

gboolean pnv_names_match(const guint64 *hashes, guint64 count, const char *name, gsize length)
{
    /* From the whole name down to its last two labels. */
    for (gsize start = 0; start < length;) {
        const char *dot = memchr(name + start, '.', length - start);
        if (!dot)
            return FALSE;
        if (has(hashes, count, pnv_names_hash(name + start, length - start)))
            return TRUE;
        start = dot - name + 1;
    }
    return FALSE;
}
