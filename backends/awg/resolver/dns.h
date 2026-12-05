/* SPDX-License-Identifier: MIT */
/* What the session resolver reads of DNS messages and what it rewrites (10.14). The upstream's answers come through
 * the tunnel from servers the profile names, so they are parsed as hostile: every offset is bounded, compression
 * pointers are followed a limited number of times, and a malformed message is refused as a whole. */
#ifndef PNV_RESOLVER_DNS_H
#define PNV_RESOLVER_DNS_H

#include <glib.h>

#include "pnv-reslink.h"

#define PNV_DNS_HEADER 12
#define PNV_DNS_MAX_UDP 4096
#define PNV_DNS_CANARY "use-application-dns.net"

typedef struct {
    char name[256];     /* lowercase, dotted, no final dot; "" for the root */
    guint name_length;
    gboolean reportable; /* only letters, digits, '-' and '_' in its labels: a name root may be told */
    guint16 type, klass;
    gsize end;          /* the offset after the question */
} PnvDnsQuestion;

/* A query or an answer with exactly one question. */
gboolean pnv_dns_question(const guint8 *message, gsize length, PnvDnsQuestion *question);
/* An upstream answer to query: a response with the query's ID and question. */
gboolean pnv_dns_matches(const guint8 *query, gsize query_length, const guint8 *answer, gsize answer_length);
gboolean pnv_dns_truncated(const guint8 *message, gsize length);
/* Clamps the TTL of every record of the answer section into [ttl_min, ttl_max] in place and collects the addresses
 * of its A and AAAA records and of the ipv4hint and ipv6hint of its HTTPS and SVCB records, whatever their owner
 * name, at most max of them (the rest are dropped, not an error). Only a NOERROR answer has addresses. FALSE for a
 * malformed message, which is not answered. */
gboolean pnv_dns_answer(guint8 *message, gsize length, guint ttl_min, guint ttl_max, PnvResAddress *addresses,
                        guint max, guint *count);
/* A reply to query with rcode (3 NXDOMAIN for the canary, 2 SERVFAIL when no server answered): its header and
 * question, no records. Returns its length, 0 if out is too small. */
gsize pnv_dns_reply(const guint8 *query, const PnvDnsQuestion *question, guint rcode, guint8 *out, gsize size);

#endif
