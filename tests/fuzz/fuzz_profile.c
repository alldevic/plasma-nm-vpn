/* SPDX-License-Identifier: MIT */
/* vpn.data + vpn.secrets → profile or problem, for each service type. Input: records separated by NUL, each 'd'
 * (data) or 's' (secret), then key=value. */
#include <string.h>

#include "pnv-profile.h"

int LLVMFuzzerTestOneInput(const guint8 *bytes, size_t size);

int LLVMFuzzerTestOneInput(const guint8 *bytes, size_t size)
{
    g_autoptr(GHashTable) data = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
    g_autoptr(GHashTable) secrets = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
    g_autoptr(PnvList) one = pnv_list_parse("up_mbps\ndown_mbps\ntls\ntls.fragment\n", "fuzz", NULL);
    g_autoptr(PnvList) allowed = pnv_list_new();
    const char *end = (const char *)bytes + size;
    static const char *const services[] = {PNV_SERVICE_HYSTERIA2, PNV_SERVICE_AMNEZIAWG, PNV_SERVICE_VLESS,
                                           PNV_SERVICE_TUIC, PNV_SERVICE_ANYTLS, PNV_SERVICE_SHADOWTLS};

    for (const char *r = (const char *)bytes; r < end;) {
        gsize n = strnlen(r, end - r);
        g_autofree char *record = g_strndup(r, n);
        const char *eq = strchr(record, '=');

        r += n + 1;
        if (!eq || (record[0] != 'd' && record[0] != 's'))
            continue;
        g_hash_table_replace(record[0] == 'd' ? data : secrets, g_strndup(record + 1, eq - record - 1),
                             g_strdup(eq + 1));
    }
    pnv_list_merge(allowed, one, "extra/");
    for (gsize i = 0; i < G_N_ELEMENTS(services); i++) {
        g_auto(PnvProblem) problem = {0};
        g_autoptr(PnvProfile) profile = pnv_profile_parse(services[i], data, secrets, allowed, &problem);

        if (!profile) {
            g_autofree char *reason = pnv_problem_describe(&problem);
            g_assert(!strchr(reason, '\n'));
        }
        pnv_profile_schema_needed(services[i], data);
    }
    return 0;
}
