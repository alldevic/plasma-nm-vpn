/* SPDX-License-Identifier: MIT */
/* Which way an address goes (common/profile/way.c): each rule and the order between them. */
#include "pnv-way.h"

static void test_hosts(void)
{
    static const char *const hosts[][2] = {
        {" https://Sub.Example.COM:8443/a?b#c ", "sub.example.com"},
        {"example.com.", "example.com"},
        {"example.com/path", "example.com"},
        {"https://user:word@example.com/", "example.com"},
        {"https://example.com/поиск?q=a b", "example.com"},
        {"пример.рф", "xn--e1afmkfd.xn--p1ai"},
        {"192.0.2.7", "192.0.2.7"},
        {"2001:DB8::1", "2001:db8::1"},
        {"https://[2001:db8::1]/", "2001:db8::1"},
        {"", NULL},
        {"https://", NULL},
        {"two words", NULL},
        {"--json", NULL},
    };

    for (guint i = 0; i < G_N_ELEMENTS(hosts); i++) {
        g_autofree char *host = pnv_way_host(hosts[i][0]);
        g_assert_cmpstr(host, ==, hosts[i][1]);
    }
}

#define LISTS                                                                                                         \
    .proxied_domains = "a.ru,b.com", .direct_domains = "b.com, c.com",                                                \
    .proxied_subnets = "198.51.100.0/24,2001:db8:1::/47", .direct_subnets = "203.0.113.0/24,198.51.100.7"

static const PnvWayRules no_mode = {LISTS}, ru = {.routing = "except-ru", LISTS}, blocked = {.routing = "blocked", LISTS};

enum { NAME = 1, ADDRESS = 2, BLOCKED_NAME = 4 };

typedef struct {
    const char *title;
    const PnvWayRules *rules;
    const char *name, *address;
    int listed;
    PnvWayTo to;
    PnvWayRule rule;
    /* AmneziaWG where it differs. */
    gboolean differs;
    PnvWayTo awg_to;
    PnvWayRule awg_rule;
} Case;

static const Case cases[] = {
    {"no mode", &no_mode, "c.com", "203.0.113.1", 0, PNV_WAY_THROUGH, PNV_WAY_ALL},
    {"no IPv6", &ru, "c.com", "2001:db8:9::1", 0, PNV_WAY_NOWHERE, PNV_WAY_NO_IPV6},
    {"DoH by name", &blocked, "dns.google", "192.0.2.1", 0, PNV_WAY_THROUGH, PNV_WAY_PUBLIC_DNS},
    {"DoH by address", &blocked, NULL, "1.1.1.1", 0, PNV_WAY_THROUGH, PNV_WAY_PUBLIC_DNS},
    {"proxied name", &ru, "x.a.ru", "192.0.2.1", ADDRESS, PNV_WAY_THROUGH, PNV_WAY_YOURS},
    {"proxied over direct", &blocked, "b.com", "192.0.2.1", 0, PNV_WAY_THROUGH, PNV_WAY_YOURS},
    {"proxied subnet over direct", &blocked, NULL, "198.51.100.7", 0, PNV_WAY_THROUGH, PNV_WAY_YOURS},
    {"proxied subnet over a direct name", &blocked, "c.com", "198.51.100.1", 0, PNV_WAY_THROUGH, PNV_WAY_YOURS},
    {"direct name", &ru, "c.com", "192.0.2.1", 0, PNV_WAY_PAST, PNV_WAY_YOURS},
    {"not a suffix of labels", &ru, "abc.com", "192.0.2.1", 0, PNV_WAY_THROUGH, PNV_WAY_NOT_RUSSIAN},
    {"direct subnet", &ru, NULL, "203.0.113.9", 0, PNV_WAY_PAST, PNV_WAY_YOURS},
    {"a direct name at a blocked address", &blocked, "c.com", "192.0.2.1", ADDRESS, PNV_WAY_PAST, PNV_WAY_YOURS, TRUE,
     PNV_WAY_THROUGH, PNV_WAY_BLOCKED},
    {"a Russian name elsewhere", &ru, "site.ru", "192.0.2.1", 0, PNV_WAY_PAST, PNV_WAY_RUSSIAN_NAME, TRUE,
     PNV_WAY_THROUGH, PNV_WAY_NOT_RUSSIAN},
    {"a Russian address", &ru, "site.net", "192.0.2.1", ADDRESS, PNV_WAY_PAST, PNV_WAY_RUSSIAN},
    {"a blocked name at a Russian address", &ru, "site.net", "192.0.2.1", ADDRESS | BLOCKED_NAME, PNV_WAY_PAST,
     PNV_WAY_RUSSIAN, TRUE, PNV_WAY_THROUGH, PNV_WAY_BLOCKED},
    {"abroad", &ru, "site.net", "192.0.2.1", 0, PNV_WAY_THROUGH, PNV_WAY_NOT_RUSSIAN},
    {"a blocked name", &blocked, "site.net", "192.0.2.1", NAME | BLOCKED_NAME, PNV_WAY_THROUGH, PNV_WAY_BLOCKED},
    {"a blocked address", &blocked, NULL, "192.0.2.1", ADDRESS, PNV_WAY_THROUGH, PNV_WAY_BLOCKED},
    {"not blocked", &blocked, "site.net", "192.0.2.1", 0, PNV_WAY_PAST, PNV_WAY_NOT_BLOCKED},
};

static void check(const Case *c, gboolean amneziawg)
{
    g_autoptr(GInetAddress) address = g_inet_address_new_from_string(c->address);
    PnvWayListed listed = {c->listed & NAME, c->listed & ADDRESS, c->listed & BLOCKED_NAME};
    PnvWayRules rules = *c->rules;
    PnvWay way;

    rules.amneziawg = amneziawg;
    way = pnv_way(&rules, c->name, address, &listed);
    g_test_message("%s, %s", c->title, amneziawg ? "AmneziaWG" : "proxies");
    g_assert_cmpint(way.to, ==, amneziawg && c->differs ? c->awg_to : c->to);
    g_assert_cmpint(way.rule, ==, amneziawg && c->differs ? c->awg_rule : c->rule);
    g_assert_true((way.rule == PNV_WAY_YOURS) == (way.entry != NULL));
    g_free(way.entry);
}

static void test_ways(void)
{
    for (guint i = 0; i < G_N_ELEMENTS(cases); i++) {
        check(&cases[i], FALSE);
        check(&cases[i], TRUE);
    }
}

static void test_entries(void)
{
    static const struct {
        const char *address, *entry;
    } entries[] = {
        {"2001:db8:0:ffff::5", "2001:db8:1::/47"}, {"2001:db8:1::5", "2001:db8:1::/47"}, {"2001:db8:2::5", NULL}, {"198.51.101.0", NULL},
        {"198.51.100.255", "198.51.100.0/24"},
    };
    PnvWayRules rules = blocked;
    const PnvWayListed none = {0};

    rules.ipv6 = TRUE;
    for (guint i = 0; i < G_N_ELEMENTS(entries); i++) {
        g_autoptr(GInetAddress) address = g_inet_address_new_from_string(entries[i].address);
        PnvWay way = pnv_way(&rules, NULL, address, &none);
        g_assert_cmpstr(way.entry, ==, entries[i].entry);
        g_free(way.entry);
    }
}

int main(int argc, char **argv)
{
    g_test_init(&argc, &argv, NULL);
    g_test_add_func("/way/hosts", test_hosts);
    g_test_add_func("/way/ways", test_ways);
    g_test_add_func("/way/entries", test_entries);
    return g_test_run();
}
