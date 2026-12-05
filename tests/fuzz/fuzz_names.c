/* SPDX-License-Identifier: MIT */
/* names (10.16): a compiled names file as the session resolver maps it, then matched. */
#include <string.h>

#include "pnv-names.h"

int LLVMFuzzerTestOneInput(const guint8 *bytes, size_t size);

int LLVMFuzzerTestOneInput(const guint8 *bytes, size_t size)
{
    /* As a mapping would be: aligned. */
    g_autofree guint8 *copy = g_memdup2(bytes, size);
    const guint64 *hashes;
    guint64 count;

    if (!pnv_names_check(copy, size, &hashes, &count))
        return 0;
    g_assert(PNV_NAMES_HEADER + count * 8 == size);
    pnv_names_match(hashes, count, "cdn.blocked-svc.stand.test", 26);
    pnv_names_match(hashes, count, "a.b", 3);
    pnv_names_match(hashes, count, "..", 2);
    return 0;
}
