/* SPDX-License-Identifier: MIT */
#include "pnv-apps.h"

#include <string.h>

char *pnv_app_escape(const char *desktop_id)
{
    GString *out = g_string_new(NULL);

    for (const char *c = desktop_id; *c; c++)
        if (*c == '-')
            g_string_append(out, "\\x2d");
        else
            g_string_append_c(out, *c);
    return g_string_free(out, FALSE);
}

/* Checked in the VM: KIO starts the application, and its browser process moves itself into the alias's scope. */
static const struct {
    const char *id;
    const char *const aliases[2];
} aliases[] = {
    {"chromium", {"org.chromium.Chromium", NULL}},
};

const char *const *pnv_app_aliases(const char *desktop_id)
{
    static const char *const none[] = {NULL};

    for (gsize i = 0; i < G_N_ELEMENTS(aliases); i++)
        if (g_str_equal(aliases[i].id, desktop_id))
            return aliases[i].aliases;
    return none;
}

gboolean pnv_app_unit_matches(const char *unit, gsize length, const char *escaped)
{
    gsize n = strlen(escaped), at = 4 + n;

    if (length <= at + 1 || memcmp(unit, "app-", 4) != 0 || memcmp(unit + 4, escaped, n) != 0)
        return FALSE;
    if (unit[at] == '@') {
        /* A non-empty instance and the suffix, nothing else: a unit name holds no '/'. */
        return length > at + 1 + 8 && memcmp(unit + length - 8, ".service", 8) == 0 &&
               !memchr(unit + at + 1, '/', length - at - 9);
    }
    if (unit[at] == '-' && length > at + 1 + 6 && memcmp(unit + length - 6, ".scope", 6) == 0) {
        for (gsize i = at + 1; i < length - 6; i++)
            if (!g_ascii_isdigit(unit[i]))
                return FALSE;
        return TRUE;
    }
    return FALSE;
}
