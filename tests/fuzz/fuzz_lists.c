/* SPDX-License-Identifier: MIT */
/* The rule lists' parsers (9.11), fed what a hostile source could serve. The first byte picks the parser: 0 a direct
 * and 1 a proxied domain list, 2 a geoip .dat, 3 a .sha256sum, 4 a release's JSON, 5 the manifest, 6 a CIDR file. */
#include <string.h>

#include "pnv-lists.h"

int LLVMFuzzerTestOneInput(const guint8 *data, size_t size)
{
    g_autoptr(PnvRuleList) list = pnv_rule_list_new();
    g_autoptr(GArray) v4 = g_array_new(FALSE, FALSE, sizeof(PnvCidr4));
    g_autoptr(GArray) v6 = g_array_new(FALSE, FALSE, sizeof(PnvCidr6));
    g_autoptr(PnvManifest) manifest = NULL;
    const char *text;
    char sha256[65];
    gint64 published;

    if (size < 1)
        return 0;
    text = (const char *)data + 1;
    size--;
    switch (data[0] % 7) {
    case 0:
    case 1:
        if (pnv_lists_parse_domains(text, size, data[0] % 7 == 0, list, NULL))
            for (guint i = 0; i < list->domains->len; i++)
                g_assert(strlen(list->domains->pdata[i]) <= 253 && strchr(list->domains->pdata[i], '.'));
        break;
    case 2:
        pnv_lists_parse_geoip((const guint8 *)text, size, "RU", list, NULL);
        break;
    case 3:
        if (pnv_lists_parse_sha256sum(text, size, sha256, NULL))
            g_assert(strlen(sha256) == 64);
        break;
    case 4:
        pnv_lists_parse_release(text, size, "geoip.dat", &published, sha256, NULL);
        break;
    case 5:
        manifest = pnv_manifest_parse(text, size, NULL);
        if (manifest)
            g_free(pnv_manifest_to_string(manifest));
        break;
    case 6:
        pnv_lists_parse_cidr_file(text, size, 1000, v4, v6, NULL);
        break;
    }
    return 0;
}
