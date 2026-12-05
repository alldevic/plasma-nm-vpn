/* SPDX-License-Identifier: MIT */
/* The session resolver's DNS handling (10.14): the question, the match of an answer to its query, the addresses of
 * an answer and its clamped TTLs, the canary's and SERVFAIL's replies, and malformed messages refused. */
#include <arpa/inet.h>
#include <string.h>

#include "dns.h"

static void put16(GByteArray *m, guint v)
{
    guint8 b[2] = {v >> 8, v & 0xff};
    g_byte_array_append(m, b, 2);
}

static void put32(GByteArray *m, guint32 v)
{
    put16(m, v >> 16);
    put16(m, v & 0xffff);
}

static void name(GByteArray *m, const char *dotted)
{
    g_auto(GStrv) labels = g_strsplit(dotted, ".", -1);
    for (guint i = 0; labels[i]; i++) {
        guint8 n = strlen(labels[i]);
        g_byte_array_append(m, &n, 1);
        g_byte_array_append(m, (const guint8 *)labels[i], n);
    }
    g_byte_array_append(m, (const guint8 *)"", 1);
}

static GByteArray *message(guint id, guint flags, const char *qname, guint qtype, guint answers)
{
    GByteArray *m = g_byte_array_new();
    put16(m, id);
    put16(m, flags);
    put16(m, 1);
    put16(m, answers);
    put16(m, 0);
    put16(m, 0);
    name(m, qname);
    put16(m, qtype);
    put16(m, 1);
    return m;
}

/* A record whose owner is the question's name (a pointer to offset 12). */
static void record(GByteArray *m, guint type, guint32 ttl, const guint8 *data, guint size)
{
    put16(m, 0xc00c);
    put16(m, type);
    put16(m, 1);
    put32(m, ttl);
    put16(m, size);
    g_byte_array_append(m, data, size);
}

static guint32 ttl_at(const GByteArray *m, guint offset)
{
    return (guint32)m->data[offset] << 24 | m->data[offset + 1] << 16 | m->data[offset + 2] << 8 | m->data[offset + 3];
}

static void test_question(void)
{
    g_autoptr(GByteArray) q = message(7, 0x0100, "WWW.Example.ORG", 1, 0);
    g_autoptr(GByteArray) odd = message(7, 0x0100, "a b.example", 1, 0);
    g_autoptr(GByteArray) loop = g_byte_array_new();
    PnvDnsQuestion question;

    g_assert_true(pnv_dns_question(q->data, q->len, &question));
    g_assert_cmpstr(question.name, ==, "www.example.org");
    g_assert_cmpuint(question.name_length, ==, 15);
    g_assert_true(question.reportable);
    g_assert_cmpuint(question.type, ==, 1);
    g_assert_cmpuint(question.end, ==, q->len);
    g_assert_true(pnv_dns_question(odd->data, odd->len, &question));
    g_assert_false(question.reportable);
    odd->data[14] = 0;
    g_assert_true(pnv_dns_question(odd->data, odd->len, &question));
    g_assert_cmpstr(question.name, ==, "a?b.example");
    g_assert_false(pnv_dns_question(q->data, q->len - 1, &question));
    q->data[5] = 2;
    g_assert_false(pnv_dns_question(q->data, q->len, &question));

    /* A pointer in the question, here to itself. */
    put16(loop, 1);
    put16(loop, 0x0100);
    put16(loop, 1);
    put16(loop, 0);
    put32(loop, 0);
    put16(loop, 0xc00c);
    put32(loop, 0x00010001);
    g_assert_false(pnv_dns_question(loop->data, loop->len, &question));
}

static void test_matches(void)
{
    g_autoptr(GByteArray) q = message(7, 0x0100, "www.example.org", 1, 0);
    g_autoptr(GByteArray) a = message(7, 0x8180, "WWW.EXAMPLE.org", 1, 0);
    g_autoptr(GByteArray) other = message(8, 0x8180, "www.example.org", 1, 0);
    g_autoptr(GByteArray) type = message(7, 0x8180, "www.example.org", 28, 0);

    g_assert_true(pnv_dns_matches(q->data, q->len, a->data, a->len));
    g_assert_false(pnv_dns_matches(q->data, q->len, other->data, other->len));
    g_assert_false(pnv_dns_matches(q->data, q->len, type->data, type->len));
    g_assert_false(pnv_dns_matches(q->data, q->len, q->data, q->len));
    g_assert_false(pnv_dns_truncated(a->data, a->len));
    a->data[2] |= 0x02;
    g_assert_true(pnv_dns_truncated(a->data, a->len));
}

static void test_answer(void)
{
    g_autoptr(GByteArray) a = message(7, 0x8180, "cdn.example.org", 1, 5);
    const guint8 v4[4] = {192, 0, 2, 7}, v6[16] = {0x20, 0x01, 0x0d, 0xb8, [15] = 9};
    g_autoptr(GByteArray) cname = g_byte_array_new(), https = g_byte_array_new();
    PnvResAddress out[PNV_RESLINK_MAX_ADDRESSES];
    guint count, first_ttl, last_ttl;
    char text[INET6_ADDRSTRLEN];

    name(cname, "edge.example.net");
    put16(https, 1);
    name(https, "");
    put16(https, 1); /* alpn */
    put16(https, 3);
    g_byte_array_append(https, (const guint8 *)"\x02h2", 3);
    put16(https, 4); /* ipv4hint */
    put16(https, 8);
    g_byte_array_append(https, (const guint8 *)"\xc6\x33\x64\x01\xc6\x33\x64\x02", 8);
    put16(https, 6); /* ipv6hint */
    put16(https, 16);
    g_byte_array_append(https, v6, 16);

    first_ttl = a->len + 6;
    record(a, 5, 30, cname->data, cname->len);
    record(a, 1, 30, v4, 4);
    record(a, 28, 86400, v6, 16);
    record(a, 15, 600, (const guint8 *)"\x00\x0a\x00", 3); /* MX: kept, no address */
    last_ttl = a->len + 6;
    record(a, 65, 1000, https->data, https->len);

    g_assert_true(pnv_dns_answer(a->data, a->len, 300, 3600, out, G_N_ELEMENTS(out), &count));
    g_assert_cmpuint(count, ==, 5);
    g_assert_cmpuint(out[0].family, ==, AF_INET);
    g_assert_cmpstr(inet_ntop(AF_INET, out[0].address, text, sizeof text), ==, "192.0.2.7");
    g_assert_cmpuint(out[0].ttl, ==, 300);
    g_assert_cmpuint(out[1].family, ==, AF_INET6);
    g_assert_cmpstr(inet_ntop(AF_INET6, out[1].address, text, sizeof text), ==, "2001:db8::9");
    g_assert_cmpuint(out[1].ttl, ==, 3600);
    g_assert_cmpstr(inet_ntop(AF_INET, out[2].address, text, sizeof text), ==, "198.51.100.1");
    g_assert_cmpstr(inet_ntop(AF_INET, out[3].address, text, sizeof text), ==, "198.51.100.2");
    g_assert_cmpuint(out[3].ttl, ==, 1000);
    g_assert_cmpuint(out[4].family, ==, AF_INET6);
    /* The clamped TTLs are written into the answer the client gets. */
    g_assert_cmpuint(ttl_at(a, first_ttl), ==, 300);
    g_assert_cmpuint(ttl_at(a, last_ttl), ==, 1000);

    /* At most max addresses, the rest dropped. */
    g_assert_true(pnv_dns_answer(a->data, a->len, 300, 3600, out, 2, &count));
    g_assert_cmpuint(count, ==, 2);

    /* An NXDOMAIN carries no addresses, whatever it holds. */
    a->data[3] = 0x83;
    g_assert_true(pnv_dns_answer(a->data, a->len, 300, 3600, out, G_N_ELEMENTS(out), &count));
    g_assert_cmpuint(count, ==, 0);

    /* A record past the end, and a hint past its record. */
    a->data[3] = 0x80;
    g_assert_false(pnv_dns_answer(a->data, a->len - 1, 300, 3600, out, G_N_ELEMENTS(out), &count));
    /* The ipv6hint's length, 25 bytes into the HTTPS record's data. */
    a->data[last_ttl + 6 + 25] = 17;
    g_assert_false(pnv_dns_answer(a->data, a->len, 300, 3600, out, G_N_ELEMENTS(out), &count));
}

static void test_reply(void)
{
    g_autoptr(GByteArray) q = message(0x1234, 0x0120, PNV_DNS_CANARY, 1, 0);
    PnvDnsQuestion question;
    guint8 out[512];
    gsize length;

    put32(q, 0); /* trailing bytes, as an OPT record would add */
    q->data[11] = 1;
    g_assert_true(pnv_dns_question(q->data, q->len, &question));
    length = pnv_dns_reply(q->data, &question, 3, out, sizeof out);
    g_assert_cmpuint(length, ==, question.end);
    g_assert_cmpuint(out[0] << 8 | out[1], ==, 0x1234);
    g_assert_cmpuint(out[2], ==, 0x81);
    g_assert_cmpuint(out[3], ==, 0x83);
    g_assert_cmpuint(out[5], ==, 1);
    g_assert_cmpuint(out[7] | out[9] | out[11], ==, 0);
    g_assert_cmpuint(pnv_dns_reply(q->data, &question, 2, out, 10), ==, 0);
}

int main(int argc, char **argv)
{
    g_test_init(&argc, &argv, NULL);
    g_test_add_func("/resolver/question", test_question);
    g_test_add_func("/resolver/matches", test_matches);
    g_test_add_func("/resolver/answer", test_answer);
    g_test_add_func("/resolver/reply", test_reply);
    return g_test_run();
}
