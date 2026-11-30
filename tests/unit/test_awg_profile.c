/* SPDX-License-Identifier: MIT */
/* The AmneziaWG schema (3.1): fields, secrets and the allowlisted awg-* parameters.
 * Usage: test-awg-profile <amneziawg-params.list> */
#include <string.h>

#include "pnv-profile.h"

static const char *list_path;

#define KEY_A "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXphYmNkZWY="
#define KEY_B "MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDE="

static PnvProfile *parse(const char *extra_key, const char *extra_value, gboolean secret, PnvProblem *p)
{
    g_autoptr(GHashTable) data = g_hash_table_new(g_str_hash, g_str_equal);
    g_autoptr(GHashTable) secrets = g_hash_table_new(g_str_hash, g_str_equal);
    g_autoptr(PnvList) allowed = pnv_list_new();

    g_assert_true(pnv_list_merge_file(allowed, list_path, "awg/", NULL));

    g_assert_nonnull(allowed);
    g_hash_table_insert(data, "server", "198.51.100.1");
    g_hash_table_insert(data, "port", "51820");
    g_hash_table_insert(data, "address", "100.64.0.2/24");
    g_hash_table_insert(data, "peer-public-key", KEY_A);
    g_hash_table_insert(data, "allowed-ips", "0.0.0.0/1, 128.0.0.0/1");
    g_hash_table_insert(data, "awg-jc", "4");
    g_hash_table_insert(data, "awg-h1", "1100000000-1199999999");
    g_hash_table_insert(data, "awg-i1", "<b 0xc2000000010840><r 32>");
    g_hash_table_insert(secrets, "private-key", KEY_B);
    if (extra_key)
        g_hash_table_insert(secret ? secrets : data, (gpointer)extra_key, (gpointer)extra_value);
    return pnv_profile_parse(PNV_SERVICE_AMNEZIAWG, data, secrets, allowed, p);
}

static void test_accepted(void)
{
    g_auto(PnvProblem) p = {0};
    g_autoptr(PnvProfile) profile = parse("awg-headerprotectionkey", KEY_A, TRUE, &p);
    const PnvAmneziawg *a;

    g_assert_nonnull(profile);
    a = &profile->amneziawg;
    g_assert_cmpuint(a->port, ==, 51820);
    g_assert_cmpuint(g_array_index(a->address, PnvCidr4, 0).prefix, ==, 24);
    g_assert_cmpuint(a->allowed_ips->len, ==, 1);
    g_assert_cmpuint(g_array_index(a->allowed_ips, PnvCidr4, 0).prefix, ==, 0);
    g_assert_cmpstr(a->private_key, ==, KEY_B);
    g_assert_cmpstr(a->header_protection_key, ==, KEY_A);
    g_assert_null(a->preshared_key);
    g_assert_cmpuint(a->params->len, ==, 3);
    g_assert_cmpstr(((PnvAwgParam *)a->params->pdata[0])->key, ==, "H1");
    g_assert_cmpstr(((PnvAwgParam *)a->params->pdata[2])->key, ==, "Jc");
}

static void test_rejected(void)
{
    static const struct {
        const char *key, *value;
        gboolean secret;
        PnvCode code;
        const char *problem_key;
    } cases[] = {
        {"awg-jc", "4\nPostUp = rm -rf /", FALSE, PNV_E_CONTROL_CHAR, "awg-jc"},
        {"awg-i1", "<b 0x01>\n[Peer]", FALSE, PNV_E_CONTROL_CHAR, "awg-i1"},
        {"awg-postup", "x", FALSE, PNV_E_UNKNOWN_KEY, "awg-postup"},
        {"awg-headerprotectionkey", KEY_A, FALSE, PNV_E_UNKNOWN_KEY, "awg-headerprotectionkey"},
        {"awg-jc", "70000", FALSE, PNV_E_OUT_OF_RANGE, "awg-jc"},
        {"awg-h2", "20-10", FALSE, PNV_E_BAD_PORT_RANGE, "awg-h2"},
        {"awg-h2", "1-2-3", FALSE, PNV_E_BAD_NUMBER, "awg-h2"},
        {"awg-randomtrailers", "yes", FALSE, PNV_E_BAD_ENUM, "awg-randomtrailers"},
        {"peer-public-key", "short", FALSE, PNV_E_BAD_LENGTH, "peer-public-key"},
        {"preshared-key", "not base64!", TRUE, PNV_E_BAD_BASE64, "preshared-key"},
        {"port", "0", FALSE, PNV_E_BAD_PORT, "port"},
        {"allowed-ips", "10.0.0.0/33", FALSE, PNV_E_BAD_CIDR, "allowed-ips"},
        {"private-key", "", TRUE, PNV_E_MISSING, "private-key"},
        {"ports", "443", FALSE, PNV_E_UNKNOWN_KEY, "ports"},
        {"allowed-ips", "::/0", FALSE, PNV_E_MISSING, "allowed-ips"},
        {"address", "fd00::2/64", FALSE, PNV_E_MISSING, "address"},
    };

    for (gsize i = 0; i < G_N_ELEMENTS(cases); i++) {
        g_auto(PnvProblem) p = {0};
        g_autoptr(PnvProfile) profile = parse(cases[i].key, cases[i].value, cases[i].secret, &p);

        if (profile)
            g_error("case %zu (%s) accepted", i, cases[i].key);
        if (p.code != cases[i].code || g_strcmp0(p.key, cases[i].problem_key) != 0)
            g_error("case %zu: got %s %s, want %s %s", i, pnv_code_name(p.code), p.key,
                    pnv_code_name(cases[i].code), cases[i].problem_key);
    }
}

static void test_ipv6_skipped(void)
{
    g_auto(PnvProblem) p = {0};
    g_autoptr(PnvProfile) profile = parse("allowed-ips", "0.0.0.0/0, ::/0", FALSE, &p);

    g_assert_nonnull(profile);
    g_assert_cmpuint(profile->amneziawg.skipped_ipv6, ==, 1);
    g_assert_cmpuint(profile->amneziawg.allowed_ips->len, ==, 1);
}

/* Schema 2 keeps the IPv6 entries (8.5). */
static PnvProfile *parse2(const char *address, const char *allowed_ips, const char *dns, PnvProblem *p)
{
    g_autoptr(GHashTable) data = g_hash_table_new(g_str_hash, g_str_equal);
    g_autoptr(GHashTable) secrets = g_hash_table_new(g_str_hash, g_str_equal);

    g_hash_table_insert(data, "schema", "2");
    g_hash_table_insert(data, "server", "198.51.100.1");
    g_hash_table_insert(data, "port", "51820");
    g_hash_table_insert(data, "address", (gpointer)address);
    g_hash_table_insert(data, "peer-public-key", KEY_A);
    g_hash_table_insert(data, "allowed-ips", (gpointer)allowed_ips);
    if (dns)
        g_hash_table_insert(data, "dns", (gpointer)dns);
    g_hash_table_insert(secrets, "private-key", KEY_B);
    return pnv_profile_parse(PNV_SERVICE_AMNEZIAWG, data, secrets, NULL, p);
}

static void test_ipv6_kept(void)
{
    g_auto(PnvProblem) p = {0};
    g_autoptr(PnvProfile) profile = parse2("100.64.0.2/32, 2001:db8:64::2/128", "0.0.0.0/1,128.0.0.0/1,::/1,8000::/1",
                                           "203.0.113.1, 2001:db8:113::1", &p);
    const PnvAmneziawg *a;

    g_assert_nonnull(profile);
    a = &profile->amneziawg;
    g_assert_cmpuint(a->skipped_ipv6, ==, 0);
    g_assert_cmpuint(a->address->len, ==, 1);
    g_assert_cmpuint(a->address6->len, ==, 1);
    g_assert_cmpuint(g_array_index(a->address6, PnvCidr6, 0).prefix, ==, 128);
    g_assert_cmpuint(g_array_index(a->address6, PnvCidr6, 0).address[15], ==, 2);
    g_assert_cmpuint(a->allowed_ips->len, ==, 1);
    g_assert_cmpuint(g_array_index(a->allowed_ips, PnvCidr4, 0).prefix, ==, 0);
    g_assert_cmpuint(a->allowed_ips6->len, ==, 1);
    g_assert_cmpuint(g_array_index(a->allowed_ips6, PnvCidr6, 0).prefix, ==, 0);
    g_assert_cmpuint(profile->dns->len, ==, 1);
    g_assert_cmpuint(profile->dns6->len, ==, 1);
}

static void test_ipv6_rules(void)
{
    static const struct {
        const char *address, *allowed_ips, *dns;
        PnvCode code;
        const char *key;
    } cases[] = {
        /* Only IPv6 through the tunnel; the Ip4Config still needs the IPv4 address. */
        {"100.64.0.2/32", "::/0", NULL, PNV_OK},
        {"2001:db8:64::2/128", "0.0.0.0/0", NULL, PNV_E_MISSING, "address"},
        /* AmneziaWG checks its handshake, not DNS: an IPv6 server alone is fine. */
        {"100.64.0.2/32", "0.0.0.0/0", "2001:db8:113::1", PNV_OK},
        {"100.64.0.2/32,10.0.0.1/32,10.0.0.2/32,10.0.0.3/32,10.0.0.4/32,10.0.0.5/32,10.0.0.6/32,10.0.0.7/32,fd00::2",
         "0.0.0.0/0", NULL, PNV_E_TOO_MANY, "address"},
        {"100.64.0.2/32", "0.0.0.0/0, 2001:db8::/129", NULL, PNV_E_BAD_CIDR, "allowed-ips"},
    };
    for (gsize i = 0; i < G_N_ELEMENTS(cases); i++) {
        g_auto(PnvProblem) p = {0};
        g_autoptr(PnvProfile) profile = parse2(cases[i].address, cases[i].allowed_ips, cases[i].dns, &p);

        if (cases[i].code == PNV_OK ? !profile : profile || p.code != cases[i].code || g_strcmp0(p.key, cases[i].key))
            g_error("ipv6 case %zu: got %s %s", i, profile ? "ok" : pnv_code_name(p.code), p.key);
    }
}

/* A keepalive range, as AmneziaVPN's AWG 3.1 servers write it, needs schema 2 (8.18); 0 is off. */
static void test_keepalive(void)
{
    static const struct {
        const char *schema, *value, *kept;
        PnvCode code;
    } cases[] = {
        {"1", "25", "25", PNV_OK},       {"1", "0", NULL, PNV_OK},          {"1", "25-35", NULL, PNV_E_BAD_NUMBER},
        {"2", "25-35", "25-35", PNV_OK}, {"2", "25", "25", PNV_OK},         {"2", "35-25", NULL, PNV_E_BAD_PORT_RANGE},
        {"2", "1-2-3", NULL, PNV_E_BAD_NUMBER}, {"2", "65536", NULL, PNV_E_OUT_OF_RANGE},
    };
    for (gsize i = 0; i < G_N_ELEMENTS(cases); i++) {
        g_autoptr(GHashTable) data = g_hash_table_new(g_str_hash, g_str_equal);
        g_autoptr(GHashTable) secrets = g_hash_table_new(g_str_hash, g_str_equal);
        g_auto(PnvProblem) p = {0};
        g_autoptr(PnvProfile) profile = NULL;

        g_hash_table_insert(data, "schema", (gpointer)cases[i].schema);
        g_hash_table_insert(data, "server", "198.51.100.1");
        g_hash_table_insert(data, "port", "51820");
        g_hash_table_insert(data, "address", "100.64.0.2/24");
        g_hash_table_insert(data, "peer-public-key", KEY_A);
        g_hash_table_insert(data, "allowed-ips", "0.0.0.0/0");
        g_hash_table_insert(data, "keepalive", (gpointer)cases[i].value);
        g_hash_table_insert(secrets, "private-key", KEY_B);
        profile = pnv_profile_parse(PNV_SERVICE_AMNEZIAWG, data, secrets, NULL, &p);
        if (cases[i].code == PNV_OK ? !profile : profile || p.code != cases[i].code)
            g_error("keepalive case %zu: got %s", i, profile ? "ok" : pnv_code_name(p.code));
        if (profile)
            g_assert_cmpstr(profile->amneziawg.keepalive, ==, cases[i].kept);
        if (cases[i].code == PNV_OK)
            g_assert_cmpuint(pnv_profile_schema_needed(PNV_SERVICE_AMNEZIAWG, data), ==,
                             strchr(cases[i].value, '-') ? 2 : 1);
    }
}

static void test_without_allowlist(void)
{
    g_autoptr(GHashTable) data = g_hash_table_new(g_str_hash, g_str_equal);
    g_auto(PnvProblem) p = {0};

    g_hash_table_insert(data, "awg-jc", "4");
    g_assert_null(pnv_profile_parse(PNV_SERVICE_AMNEZIAWG, data, NULL, NULL, &p));
    g_assert_cmpint(p.code, ==, PNV_E_UNKNOWN_KEY);
}

static void test_secrets(void)
{
    const PnvSecret *s = pnv_service_secrets(PNV_SERVICE_AMNEZIAWG);

    g_assert_cmpstr(s[0].key, ==, "private-key");
    g_assert_false(s[0].optional);
    g_assert_true(s[1].optional && s[2].optional);
}

int main(int argc, char **argv)
{
    g_test_init(&argc, &argv, NULL);
    g_assert_cmpint(argc, ==, 2);
    list_path = argv[1];
    g_test_add_func("/awg/accepted", test_accepted);
    g_test_add_func("/awg/rejected", test_rejected);
    g_test_add_func("/awg/ipv6-skipped", test_ipv6_skipped);
    g_test_add_func("/awg/ipv6-kept", test_ipv6_kept);
    g_test_add_func("/awg/ipv6-rules", test_ipv6_rules);
    g_test_add_func("/awg/keepalive", test_keepalive);
    g_test_add_func("/awg/without-allowlist", test_without_allowlist);
    g_test_add_func("/awg/secrets", test_secrets);
    return g_test_run();
}
