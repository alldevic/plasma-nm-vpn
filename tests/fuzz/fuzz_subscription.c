/* SPDX-License-Identifier: MIT */
/* A provider's response → servers or a refusal (9.16). Every service counts as installed, with empty allowlists:
 * what the parser keeps passed the validators all the same. */
#include <string.h>

#include "pnv-profile.h"

int LLVMFuzzerTestOneInput(const guint8 *bytes, size_t size);

static const PnvList *lists(const char *service G_GNUC_UNUSED, gpointer data)
{
    return data;
}

int LLVMFuzzerTestOneInput(const guint8 *bytes, size_t size)
{
    static PnvList *empty;
    static const char *const headers[] = {"profile-title", "base64:8J+HsyDQotC10YHRgg==", "support-url",
                                          "https://t.me/x", NULL};
    g_auto(PnvProblem) problem = {0};
    g_autoptr(PnvSubscription) sub = NULL;

    if (!empty)
        empty = pnv_list_new();
    sub = pnv_subscription_parse((const char *)bytes, size, headers, lists, empty, &problem);
    if (!sub) {
        g_autofree char *reason = pnv_problem_describe(&problem);
        g_assert(!strchr(reason, '\n'));
        return 0;
    }
    g_assert(sub->servers->len <= PNV_SUB_MAX_SERVERS);
    for (guint i = 0; i < sub->servers->len; i++) {
        const PnvSubServer *s = sub->servers->pdata[i];
        g_assert(!g_hash_table_contains(s->import->data, "dns"));
        g_assert(!s->remark || (g_utf8_validate(s->remark, -1, NULL) && !strchr(s->remark, '\n')));
    }
    for (char *const *t = (char *const[]){sub->title, sub->announce, sub->web_page, sub->support}, *const *end = t + 4;
         t < end; t++)
        g_assert(!*t || (g_utf8_validate(*t, -1, NULL) && !strchr(*t, '\n') && !strstr(*t, "\xe2\x80\xae")));
    return 0;
}
