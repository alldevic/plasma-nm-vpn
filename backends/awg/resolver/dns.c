/* SPDX-License-Identifier: MIT */
#include "dns.h"

#include <string.h>
#include <sys/socket.h>

#define MAX_JUMPS 32
#define TYPE_A 1
#define TYPE_AAAA 28
#define TYPE_SVCB 64
#define TYPE_HTTPS 65
#define CLASS_IN 1
#define KEY_IPV4HINT 4
#define KEY_IPV6HINT 6

static guint16 u16(const guint8 *p)
{
    return (guint16)(p[0] << 8 | p[1]);
}

static guint32 u32(const guint8 *p)
{
    return (guint32)p[0] << 24 | (guint32)p[1] << 16 | (guint32)p[2] << 8 | p[3];
}

/* A name at offset, with compression up to max_jumps pointers; *next is the offset after it where it started. out
 * (256 bytes) gets it lowercased and dotted when not NULL. */
static gboolean read_name(const guint8 *m, gsize length, gsize offset, guint max_jumps, gsize *next, char *out,
                          guint *out_length, gboolean *reportable)
{
    gsize at = offset, total = 0;
    guint jumps = 0;
    gboolean jumped = FALSE;

    if (reportable)
        *reportable = TRUE;
    for (;;) {
        guint8 n;
        if (at >= length)
            return FALSE;
        n = m[at];
        if ((n & 0xc0) == 0xc0) {
            if (at + 1 >= length || ++jumps > max_jumps)
                return FALSE;
            if (!jumped)
                *next = at + 2;
            jumped = TRUE;
            at = (gsize)(n & 0x3f) << 8 | m[at + 1];
            continue;
        }
        if (n & 0xc0)
            return FALSE;
        if (n == 0) {
            if (!jumped)
                *next = at + 1;
            if (out) {
                out[total] = '\0';
                *out_length = total;
            }
            return TRUE;
        }
        if (at + 1 + n > length || total + n + (total ? 1 : 0) > 253)
            return FALSE;
        if (out) {
            if (total)
                out[total] = '.';
            for (guint i = 0; i < n; i++) {
                /* A byte past printable ASCII (a NUL among them) stands as '?': the name stays a string. */
                char c = g_ascii_isprint(m[at + 1 + i]) ? g_ascii_tolower(m[at + 1 + i]) : '?';
                out[total + (total ? 1 : 0) + i] = c;
                if (reportable && !(g_ascii_isalnum(c) || c == '-' || c == '_'))
                    *reportable = FALSE;
            }
        }
        total += n + (total ? 1 : 0);
        at += 1 + n;
    }
}

gboolean pnv_dns_question(const guint8 *m, gsize length, PnvDnsQuestion *q)
{
    gsize at;

    memset(q, 0, sizeof *q);
    if (length < PNV_DNS_HEADER || u16(m + 4) != 1)
        return FALSE;
    /* Nothing precedes the question for a pointer to point at: a reply copies it whole. */
    if (!read_name(m, length, PNV_DNS_HEADER, 0, &at, q->name, &q->name_length, &q->reportable) || at + 4 > length)
        return FALSE;
    q->reportable = q->reportable && q->name_length > 0;
    q->type = u16(m + at);
    q->klass = u16(m + at + 2);
    q->end = at + 4;
    return TRUE;
}

gboolean pnv_dns_matches(const guint8 *query, gsize query_length, const guint8 *answer, gsize answer_length)
{
    PnvDnsQuestion asked, answered;

    return pnv_dns_question(query, query_length, &asked) && pnv_dns_question(answer, answer_length, &answered) &&
           u16(query) == u16(answer) && (answer[2] & 0x80) && asked.type == answered.type &&
           asked.klass == answered.klass && g_str_equal(asked.name, answered.name);
}

gboolean pnv_dns_truncated(const guint8 *m, gsize length)
{
    return length >= PNV_DNS_HEADER && (m[2] & 0x02);
}

static void add(PnvResAddress *out, guint max, guint *count, int family, const guint8 *address, guint32 ttl)
{
    if (*count >= max)
        return;
    memset(&out[*count], 0, sizeof out[*count]);
    out[*count].family = family;
    out[*count].ttl = ttl;
    memcpy(out[*count].address, address, family == AF_INET ? 4 : 16);
    (*count)++;
}

/* HTTPS and SVCB (RFC 9460): priority, target name (not compressed), then key, length, value. */
static gboolean hints(const guint8 *m, gsize start, gsize end, guint32 ttl, PnvResAddress *out, guint max,
                      guint *count)
{
    gsize at;

    if (start + 2 > end || !read_name(m, end, start + 2, MAX_JUMPS, &at, NULL, NULL, NULL))
        return FALSE;
    while (at < end) {
        guint16 key, size;
        if (at + 4 > end)
            return FALSE;
        key = u16(m + at);
        size = u16(m + at + 2);
        at += 4;
        if (at + size > end)
            return FALSE;
        if (key == KEY_IPV4HINT && size % 4 == 0)
            for (guint i = 0; i < size; i += 4)
                add(out, max, count, AF_INET, m + at + i, ttl);
        else if (key == KEY_IPV6HINT && size % 16 == 0)
            for (guint i = 0; i < size; i += 16)
                add(out, max, count, AF_INET6, m + at + i, ttl);
        at += size;
    }
    return TRUE;
}

gboolean pnv_dns_answer(guint8 *m, gsize length, guint ttl_min, guint ttl_max, PnvResAddress *out, guint max,
                        guint *count)
{
    PnvDnsQuestion q;
    gsize at;
    guint answers;
    gboolean noerror;

    *count = 0;
    if (!pnv_dns_question(m, length, &q))
        return FALSE;
    answers = u16(m + 6);
    noerror = (m[3] & 0x0f) == 0;
    at = q.end;
    for (guint i = 0; i < answers; i++) {
        guint16 type, klass, size;
        guint32 ttl;
        if (!read_name(m, length, at, MAX_JUMPS, &at, NULL, NULL, NULL) || at + 10 > length)
            return FALSE;
        type = u16(m + at);
        klass = u16(m + at + 2);
        ttl = CLAMP(u32(m + at + 4), ttl_min, ttl_max);
        size = u16(m + at + 8);
        if (at + 10 + size > length)
            return FALSE;
        m[at + 4] = ttl >> 24;
        m[at + 5] = ttl >> 16;
        m[at + 6] = ttl >> 8;
        m[at + 7] = ttl;
        at += 10;
        if (noerror && klass == CLASS_IN) {
            if (type == TYPE_A && size == 4)
                add(out, max, count, AF_INET, m + at, ttl);
            else if (type == TYPE_AAAA && size == 16)
                add(out, max, count, AF_INET6, m + at, ttl);
            else if ((type == TYPE_HTTPS || type == TYPE_SVCB) && !hints(m, at, at + size, ttl, out, max, count))
                return FALSE;
        }
        at += size;
    }
    return TRUE;
}

gsize pnv_dns_reply(const guint8 *query, const PnvDnsQuestion *q, guint rcode, guint8 *out, gsize size)
{
    if (q->end > size)
        return 0;
    memcpy(out, query, q->end);
    /* QR, the opcode and RD kept, RA; the rcode; one question, no records. */
    out[2] = 0x80 | (query[2] & 0x79);
    out[3] = 0x80 | (rcode & 0x0f);
    memset(out + 6, 0, 6);
    return q->end;
}
