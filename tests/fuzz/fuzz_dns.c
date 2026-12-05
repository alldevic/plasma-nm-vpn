/* SPDX-License-Identifier: MIT */
/* dns (10.14): an upstream's answer as the session resolver reads it, then the same bytes as a client's query. */
#include <string.h>
#include <sys/socket.h>

#include "dns.h"

int LLVMFuzzerTestOneInput(const guint8 *bytes, size_t size);

int LLVMFuzzerTestOneInput(const guint8 *bytes, size_t size)
{
    g_autofree guint8 *message = g_memdup2(bytes, size);
    PnvResAddress addresses[PNV_RESLINK_MAX_ADDRESSES];
    PnvDnsQuestion question;
    guint8 reply[512];
    guint count;

    if (pnv_dns_answer(message, size, PNV_RESLINK_TTL_MIN, PNV_RESLINK_TTL_MAX, addresses, G_N_ELEMENTS(addresses),
                       &count)) {
        g_assert(count <= PNV_RESLINK_MAX_ADDRESSES);
        for (guint i = 0; i < count; i++)
            g_assert((addresses[i].family == AF_INET || addresses[i].family == AF_INET6) &&
                     addresses[i].ttl >= PNV_RESLINK_TTL_MIN && addresses[i].ttl <= PNV_RESLINK_TTL_MAX);
    }
    if (pnv_dns_question(bytes, size, &question)) {
        g_assert(question.end <= size && question.name_length == strlen(question.name) && question.name_length <= 253);
        if (pnv_dns_reply(bytes, &question, 3, reply, sizeof reply))
            g_assert(pnv_dns_question(reply, question.end, &question));
    }
    pnv_dns_matches(bytes, size, message, size);
    return 0;
}
