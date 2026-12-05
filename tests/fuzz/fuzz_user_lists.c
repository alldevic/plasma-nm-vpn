/* SPDX-License-Identifier: MIT */
/* user-lists (10.13): an exported lists file, as another machine or another person could hand it over. */
#include <string.h>

#include "pnv-profile.h"

int LLVMFuzzerTestOneInput(const guint8 *bytes, size_t size);

int LLVMFuzzerTestOneInput(const guint8 *bytes, size_t size)
{
    g_auto(PnvUserListsVerdict) verdict = {0};
    g_autoptr(GPtrArray) lists = pnv_user_lists_parse((const char *)bytes, size, &verdict);
    g_autoptr(GStrvBuilder) subnets = g_strv_builder_new();
    g_auto(GStrv) all = NULL;
    gdouble cover;
    guint prefix4, prefix6;

    if (!lists) {
        g_assert(verdict.error != PNV_USER_LISTS_OK);
        return 0;
    }
    g_assert(lists->len <= PNV_USER_LISTS_MAX);
    for (guint i = 0; i < lists->len; i++) {
        const PnvUserList *list = lists->pdata[i];
        g_assert(*list->name && !strchr(list->name, ','));
        g_strv_builder_addv(subnets, (const char **)list->subnets);
    }
    all = g_strv_builder_end(subnets);
    pnv_user_lists_reach((const char *const *)all, &cover, &prefix4, &prefix6);
    g_assert(cover >= 0 && cover <= 1 && prefix4 >= 1 && prefix4 <= 33 && prefix6 >= 1 && prefix6 <= 129);
    return 0;
}
