/* SPDX-License-Identifier: MIT */
/* Root's rules for the session resolver's records (10.15): the record's form, the names under a listed one, the
 * ranges never added, direct only for a direct name and never at an address the tunnel holds, proxied freely. */
#include <arpa/inet.h>
#include <string.h>

#include "pnv-resrules.h"

static PnvResRecord record(const char *name, const char *const *addresses)
{
    PnvResRecord r = {.version = PNV_RESLINK_VERSION, .name_length = strlen(name)};

    memcpy(r.name, name, r.name_length);
    for (; *addresses; addresses++, r.count++) {
        PnvResAddress *a = &r.addresses[r.count];
        a->family = strchr(*addresses, ':') ? AF_INET6 : AF_INET;
        a->ttl = 300;
        inet_pton(a->family, *addresses, a->address);
    }
    return r;
}

static void test_parse(void)
{
    PnvResRecord r = record("www.bank.example", (const char *const[]){"192.0.2.7", "2001:db8::7", NULL}), out;
    PnvResRecord bad;

    g_assert_true(pnv_reslink_parse(&r, sizeof r, &out));
    g_assert_cmpuint(out.count, ==, 2);
    g_assert_false(pnv_reslink_parse(&r, sizeof r - 1, &out));
    bad = r;
    bad.version = 2;
    g_assert_false(pnv_reslink_parse(&bad, sizeof bad, &out));
    bad = r;
    bad.count = 0;
    g_assert_false(pnv_reslink_parse(&bad, sizeof bad, &out));
    bad = r;
    bad.count = PNV_RESLINK_MAX_ADDRESSES + 1;
    g_assert_false(pnv_reslink_parse(&bad, sizeof bad, &out));
    bad = r;
    bad.name[3] = 'W';
    g_assert_false(pnv_reslink_parse(&bad, sizeof bad, &out));
    bad = r;
    bad.name_length = 0;
    g_assert_false(pnv_reslink_parse(&bad, sizeof bad, &out));
    bad = r;
    bad.addresses[1].family = 99;
    g_assert_false(pnv_reslink_parse(&bad, sizeof bad, &out));
    bad = r;
    bad.addresses[0].ttl = 30;
    g_assert_false(pnv_reslink_parse(&bad, sizeof bad, &out));
    bad = r;
    bad.flags = PNV_RESLINK_BLOCKED;
    g_assert_true(pnv_reslink_parse(&bad, sizeof bad, &out));
    bad.flags = 2;
    g_assert_false(pnv_reslink_parse(&bad, sizeof bad, &out));
    bad = r;
    bad.reserved[1] = 1;
    g_assert_false(pnv_reslink_parse(&bad, sizeof bad, &out));
}

static void test_under(void)
{
    g_autoptr(GPtrArray) listed = g_ptr_array_new();

    g_ptr_array_add(listed, "bank.example");
    g_assert_true(pnv_res_name_under("bank.example", 12, listed));
    g_assert_true(pnv_res_name_under("www.bank.example", 16, listed));
    g_assert_false(pnv_res_name_under("evilbank.example", 16, listed));
    g_assert_false(pnv_res_name_under("example", 7, listed));
    g_assert_false(pnv_res_name_under("bank.example.evil", 17, listed));
}

static void test_decide(void)
{
    g_autoptr(PnvResRules) rules = pnv_res_rules_new();
    PnvCidr4 held = {0xcb007100, 24}; /* 203.0.113.0/24 through the tunnel by the list */
    PnvResRecord direct = record("www.bank.example", (const char *const[]){"192.0.2.7", "203.0.113.5", "10.0.0.1",
                                                                          "198.18.0.9", "::ffff:5.255.255.77",
                                                                          "64:ff9b::5ffff4d", "2002:5ff:ff4d::1",
                                                                          "198.51.100.1", "2001:db8::7", NULL});
    PnvResRecord blocked = record("cdn.blocked.example", (const char *const[]){"192.0.2.8", "100.64.1.1", NULL});
    PnvResRecord other = record("ya.ru", (const char *const[]){"192.0.2.8", "5.255.255.77", NULL});
    PnvResRecord again = record("bank.example", (const char *const[]){"192.0.2.8", NULL});
    const gint64 now = 1000 * G_USEC_PER_SEC;

    g_ptr_array_add(rules->direct_names, g_strdup("bank.example"));
    g_ptr_array_add(rules->proxied_names, g_strdup("blocked.example"));
    g_array_append_val(rules->proxied4, held);
    g_assert_true(pnv_res_rules_never(rules, "198.51.100.1"));
    g_assert_false(pnv_res_rules_never(rules, "server.example"));

    g_assert_cmpint(pnv_res_decide(rules, &direct, 0, now), ==, PNV_RES_DIRECT);
    g_assert_cmpint(pnv_res_decide(rules, &direct, 1, now), ==, PNV_RES_HELD);
    for (guint i = 2; i < 8; i++)
        g_assert_cmpint(pnv_res_decide(rules, &direct, i, now), ==, PNV_RES_NEVER);
    g_assert_cmpint(pnv_res_decide(rules, &direct, 8, now), ==, PNV_RES_DIRECT);

    /* Proxied freely, and remembered: a direct name at that address stays in the tunnel until it expires. */
    g_assert_cmpint(pnv_res_decide(rules, &blocked, 0, now), ==, PNV_RES_PROXIED);
    g_assert_cmpint(pnv_res_decide(rules, &blocked, 1, now), ==, PNV_RES_NEVER);
    g_assert_cmpint(pnv_res_decide(rules, &again, 0, now), ==, PNV_RES_HELD);
    g_assert_cmpint(pnv_res_decide(rules, &again, 0, now + 361 * G_USEC_PER_SEC), ==, PNV_RES_DIRECT);

    /* A name nobody listed: the IP lists decide, whatever its suffix. */
    g_assert_cmpint(pnv_res_decide(rules, &other, 0, now), ==, PNV_RES_LISTS);
    g_assert_cmpint(pnv_res_decide(rules, &other, 1, now), ==, PNV_RES_LISTS);
    /* The resolver's word that the name is in the blocked list: proxied, never direct. */
    other.flags = PNV_RESLINK_BLOCKED;
    g_assert_cmpint(pnv_res_decide(rules, &other, 1, now), ==, PNV_RES_PROXIED);
    direct.flags = PNV_RESLINK_BLOCKED;
    g_assert_cmpint(pnv_res_decide(rules, &direct, 0, now), ==, PNV_RES_PROXIED);
}

int main(int argc, char **argv)
{
    g_test_init(&argc, &argv, NULL);
    g_test_add_func("/resrules/parse", test_parse);
    g_test_add_func("/resrules/under", test_under);
    g_test_add_func("/resrules/decide", test_decide);
    return g_test_run();
}
