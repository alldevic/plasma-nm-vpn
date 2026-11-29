/* SPDX-License-Identifier: MIT */
/* The ULA pool (8.5): the Global ID, the override, the search and the reservations. */
#include <arpa/inet.h>
#include <glib/gstdio.h>

#include "pnv-daemon.h"

static PnvCidr6 cidr6(const char *text)
{
    PnvCidr6 c;
    g_assert_true(pnv_pool6_parse(text, &c));
    return c;
}

static char *show(const PnvCidr6 *c)
{
    char text[INET6_ADDRSTRLEN];
    return g_strdup_printf("%s/%u", inet_ntop(AF_INET6, c->address, text, sizeof text), c->prefix);
}

static void test_global_id(void)
{
    guint8 gid[5];

    /* HMAC-SHA256(key: the machine ID, data: the application ID), the first 40 bits. */
    g_assert_true(pnv_ula_global_id("0123456789abcdef0123456789abcdef", gid));
    g_assert_cmpmem(gid, 5, "\x81\x54\xef\xb7\xcc", 5);
    g_assert_false(pnv_ula_global_id("0123456789abcdef0123456789abcde", gid));
    g_assert_false(pnv_ula_global_id("0123456789abcdef0123456789abcdeg", gid));
    g_assert_false(pnv_ula_global_id(NULL, gid));
}

static void test_override(void)
{
    PnvCidr6 c;

    g_assert_true(pnv_pool6_parse("fd12:3456:789a::/48", &c));
    g_assert_true(pnv_pool6_parse("fd00::/32", &c));
    g_assert_true(pnv_pool6_parse("fd00:1:2:3::/64", &c));
    g_assert_false(pnv_pool6_parse("fd00::/31", &c));
    g_assert_false(pnv_pool6_parse("fd00::/65", &c));
    g_assert_false(pnv_pool6_parse("198.18.0.0/15", &c));
    g_assert_false(pnv_pool6_parse("fd00::/48, fd01::/48", &c));
    g_assert_false(pnv_pool6_parse("", &c));
}

static void test_pick(void)
{
    PnvCidr6 pool = cidr6("fd12:3456:789a::/48"), got;
    g_autoptr(GArray) used = g_array_new(FALSE, FALSE, sizeof(PnvCidr6));
    g_autofree char *first = NULL, *second = NULL, *wrapped = NULL, *masked = NULL;
    PnvCidr6 taken, around;

    g_assert_true(pnv_pool6_pick(&pool, 5, used, &got));
    first = show(&got);
    g_assert_cmpstr(first, ==, "fd12:3456:789a:5::/64");
    /* An address in that /64 (a LAN's ULA, another VPN) moves the search on. */
    g_assert_true(pnv_pool6_parse("fd12:3456:789a:5::/64", &taken));
    taken.prefix = 128;
    taken.address[15] = 1;
    g_array_append_val(used, taken);
    g_assert_true(pnv_pool6_pick(&pool, 5, used, &got));
    second = show(&got);
    g_assert_cmpstr(second, ==, "fd12:3456:789a:6::/64");
    /* The search wraps around the end of the pool. */
    g_assert_true(pnv_pool6_pick(&pool, 0xffff, used, &got));
    g_assert_true(pnv_pool6_pick(&pool, 0x10000, used, &got));
    wrapped = show(&got);
    g_assert_cmpstr(wrapped, ==, "fd12:3456:789a::/64");
    /* A route covering the whole pool leaves nothing. */
    g_assert_true(pnv_pool6_parse("fd00::/32", &around));
    around.prefix = 8;
    g_array_append_val(used, around);
    g_assert_false(pnv_pool6_pick(&pool, 5, used, &got));
    /* Host bits of an override do not leak into the subnets. */
    g_array_set_size(used, 0);
    g_assert_true(pnv_pool6_parse("fd12:3456:789a:ffff::/48", &pool));
    g_assert_true(pnv_pool6_pick(&pool, 1, used, &got));
    masked = show(&got);
    g_assert_cmpstr(masked, ==, "fd12:3456:789a:1::/64");
    /* A /64 pool has one subnet. */
    g_assert_true(pnv_pool6_parse("fd00:1:2:3::/64", &pool));
    g_assert_true(pnv_pool6_pick(&pool, 12345, used, &got));
    g_assert_cmpmem(got.address, 16, pool.address, 16);
}

static void test_reserved(void)
{
    g_autofree char *root = g_dir_make_tmp("pnv-pool6-XXXXXX", NULL);
    static const char *const uuids[] = {"11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222",
                                        "33333333-3333-4333-8333-333333333333"};
    g_autoptr(GArray) used = g_array_new(FALSE, FALSE, sizeof(PnvCidr6));
    g_autofree char *got = NULL;

    for (guint i = 0; i < G_N_ELEMENTS(uuids); i++) {
        g_autofree char *dir = g_build_filename(root, uuids[i], NULL);
        g_autofree char *file = g_build_filename(dir, "subnet6", NULL);
        g_autofree char *line = g_strdup_printf("fd12:3456:789a:%u::/64\n", i + 1);
        g_assert_cmpint(g_mkdir(dir, 0700), ==, 0);
        /* The third profile's session is gone: its run directory holds no reservation any more. */
        if (i < 2)
            g_assert_true(g_file_set_contents(file, line, -1, NULL));
    }
    pnv_pool6_reserved(root, uuids[0], used);
    g_assert_cmpuint(used->len, ==, 1);
    got = show(&g_array_index(used, PnvCidr6, 0));
    g_assert_cmpstr(got, ==, "fd12:3456:789a:2::/64");
    for (guint i = 0; i < G_N_ELEMENTS(uuids); i++) {
        g_autofree char *dir = g_build_filename(root, uuids[i], NULL);
        g_autofree char *file = g_build_filename(dir, "subnet6", NULL);
        g_unlink(file);
        g_rmdir(dir);
    }
    g_rmdir(root);
}

int main(int argc, char **argv)
{
    g_test_init(&argc, &argv, NULL);
    g_test_add_func("/pool6/global-id", test_global_id);
    g_test_add_func("/pool6/override", test_override);
    g_test_add_func("/pool6/pick", test_pick);
    g_test_add_func("/pool6/reserved", test_reserved);
    return g_test_run();
}
