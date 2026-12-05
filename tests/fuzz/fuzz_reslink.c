/* SPDX-License-Identifier: MIT */
/* reslink (10.15): a record off the resolver's link, as a compromised resolver could send it, and root's verdict on
 * each of its addresses. */
#include <string.h>

#include "pnv-resrules.h"

int LLVMFuzzerTestOneInput(const guint8 *bytes, size_t size);

int LLVMFuzzerTestOneInput(const guint8 *bytes, size_t size)
{
    static PnvResRules *rules;
    PnvResRecord record;

    if (!rules) {
        rules = pnv_res_rules_new();
        g_ptr_array_add(rules->direct_names, g_strdup("bank.example"));
        g_ptr_array_add(rules->proxied_names, g_strdup("blocked.example"));
        pnv_res_rules_never(rules, "198.51.100.1");
    }
    if (!pnv_reslink_parse(bytes, size, &record))
        return 0;
    g_assert(record.count >= 1 && record.count <= PNV_RESLINK_MAX_ADDRESSES && record.name_length <= 253);
    for (guint i = 0; i < record.count; i++) {
        PnvResVerdict v = pnv_res_decide(rules, &record, i, 0);
        g_assert(v != PNV_RES_DIRECT || pnv_res_name_under(record.name, record.name_length, rules->direct_names));
    }
    return 0;
}
