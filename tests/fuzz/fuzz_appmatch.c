/* SPDX-License-Identifier: MIT */
/* appmatch (10.19): a unit name a user's processes chose, against a listed desktop id. The input is the id, a NUL,
 * then the unit name. */
#include <string.h>

#include "pnv-apps.h"

int LLVMFuzzerTestOneInput(const guint8 *bytes, size_t size);

int LLVMFuzzerTestOneInput(const guint8 *bytes, size_t size)
{
    const guint8 *nul = memchr(bytes, 0, size);
    g_autofree char *id = NULL, *escaped = NULL;

    if (!nul)
        return 0;
    id = g_strndup((const char *)bytes, nul - bytes);
    escaped = pnv_app_escape(id);
    g_assert(!strchr(escaped, '-'));
    if (pnv_app_unit_matches((const char *)nul + 1, size - (nul - bytes) - 1, escaped))
        g_assert(size - (nul - bytes) - 1 > 4 + strlen(escaped) && memcmp(nul + 1, "app-", 4) == 0);
    return 0;
}
