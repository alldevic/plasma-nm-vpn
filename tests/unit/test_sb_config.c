/* SPDX-License-Identifier: MIT */
/* Golden files for the sing-box configs (2.5, 8.12): every <protocol>-<case>.profile in the golden directory of the
 * pinned sing-box version must generate exactly <protocol>-<case>.json, from the package's <protocol>.json and
 * <protocol>-extra.list. PNV_GOLDEN_UPDATE=1 rewrites them instead.
 * Usage: test-sb-config <data dir> <golden dir> */
#include <string.h>

#include "config.h"

static const char *data_dir, *golden_dir;

typedef char *(*Generator)(JsonNode *template, const PnvProfile *profile, const PnvSbTarget *target, GError **error);

/* The package's protocols: the file prefix, the service type and the generator. */
static const struct {
    const char *name, *service;
    Generator generate;
} protocols[] = {
    {"hysteria2", PNV_SERVICE_HYSTERIA2, pnv_sb_hysteria2_config},
    {"tuic", PNV_SERVICE_TUIC, pnv_sb_tuic_config},
    {"anytls", PNV_SERVICE_ANYTLS, pnv_sb_anytls_config},
    {"shadowtls", PNV_SERVICE_SHADOWTLS, pnv_sb_shadowtls_config},
    {"trojan", PNV_SERVICE_TROJAN, pnv_sb_trojan_config},
    {"shadowsocks", PNV_SERVICE_SHADOWSOCKS, pnv_sb_shadowsocks_config},
    {"vmess", PNV_SERVICE_VMESS, pnv_sb_vmess_config},
};

static int protocol_of(const char *file)
{
    for (gsize i = 0; i < G_N_ELEMENTS(protocols); i++)
        if (g_str_has_prefix(file, protocols[i].name) && file[strlen(protocols[i].name)] == '-')
            return i;
    g_error("%s: no protocol of this package", file);
}

static char *data_file(int protocol, const char *suffix)
{
    g_autofree char *name = g_strconcat(protocols[protocol].name, suffix, NULL);
    return g_build_filename(data_dir, name, NULL);
}

/* "data key=value", "secret key=value" and "ip <server IP>" lines. */
/* Every <protocol>-<name>.list of the package under the prefix <name>/, and the shared fingerprint list, as the
 * daemon merges them. */
static PnvList *protocol_lists(int protocol)
{
    g_autoptr(GDir) dir = g_dir_open(data_dir, 0, NULL);
    g_autofree char *start = g_strconcat(protocols[protocol].name, "-", NULL);
    PnvList *lists = pnv_list_new();
    const char *name;

    while (dir && (name = g_dir_read_name(dir))) {
        if (!g_str_has_prefix(name, start) || !g_str_has_suffix(name, ".list"))
            continue;
        g_autofree char *path = g_build_filename(data_dir, name, NULL);
        g_autofree char *rest = g_strndup(name + strlen(start), strlen(name) - strlen(start) - strlen(".list"));
        g_autofree char *prefix = g_strconcat(rest, "/", NULL);
        g_assert_true(pnv_list_merge_file(lists, path, prefix, NULL));
    }
    {
        g_autofree char *fingerprints = g_build_filename(data_dir, "tls-fingerprint.list", NULL);
        g_assert_true(pnv_list_merge_file(lists, fingerprints, "tls-fingerprint/", NULL));
    }
    /* Shadowsocks takes ShadowTLS's method list (9.16b). */
    if (g_str_equal(protocols[protocol].name, "shadowsocks")) {
        g_autofree char *methods = g_build_filename(data_dir, "shadowtls-ss-method.list", NULL);
        g_assert_true(pnv_list_merge_file(lists, methods, "ss-method/", NULL));
    }
    return lists;
}

static PnvProfile *load_profile(int protocol, const char *path, char **ip, PnvProblem *problem)
{
    g_autofree char *text = NULL;
    g_auto(GStrv) lines = NULL;
    g_autoptr(GHashTable) data = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
    g_autoptr(GHashTable) secrets = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
    g_autoptr(PnvList) allowed = protocol_lists(protocol);

    g_assert_true(g_file_get_contents(path, &text, NULL, NULL));
    lines = g_strsplit(text, "\n", -1);
    for (GStrv l = lines; *l; l++) {
        const char *eq = strchr(*l, '=');
        if (g_str_has_prefix(*l, "ip "))
            *ip = g_strdup(*l + 3);
        else if (eq && (g_str_has_prefix(*l, "data ") || g_str_has_prefix(*l, "secret ")))
            g_hash_table_insert(**l == 'd' ? data : secrets, g_strndup(strchr(*l, ' ') + 1, eq - strchr(*l, ' ') - 1),
                                g_strdup(eq + 1));
    }
    return pnv_profile_parse(protocols[protocol].service, data, secrets, allowed, problem);
}

static char *generate(const char *profile_path, GError **error)
{
    g_autofree char *base = g_path_get_basename(profile_path);
    int protocol = protocol_of(base);
    g_autofree char *template_path = data_file(protocol, ".json");
    g_autoptr(JsonNode) template = pnv_sb_load_template(template_path, NULL);
    g_auto(PnvProblem) problem = {0};
    g_autofree char *ip = NULL;
    g_autoptr(PnvProfile) profile = load_profile(protocol, profile_path, &ip, &problem);
    PnvSbTarget target = {"pnv-5ca1ab1e", "198.18.0.1/30", 1400, NULL, "eth0", NULL, 10801, "pnv", "golden-fetch"};

    if (!profile)
        g_error("%s: %s", profile_path, pnv_problem_describe(&problem));
    target.server_ip = ip ? ip : profile->server;
    if (profile->mtu)
        target.mtu = profile->mtu;
    /* The daemon's ULA when the profile opts in and ipv6.method is auto (8.6). */
    if (profile->ipv6)
        target.tun_cidr6 = "fd12:3456:789a:1::1/64";
    /* The stored list's rule-sets as the daemon finds them, two chunks (9.12). */
    if (profile->routing) {
        static const char *const ru[] = {"/var/cache/plasma-nm-vpn/lists/ru.1.srs", NULL};
        static const char *const blocked[] = {"/var/cache/plasma-nm-vpn/lists/blocked.1.srs",
                                              "/var/cache/plasma-nm-vpn/lists/blocked.2.srs", NULL};
        target.rule_sets = g_str_equal(profile->routing, "except-ru") ? ru : blocked;
        target.dns = "1.1.1.1";
        /* Applications forced through the tunnel (11.9): the daemon's forced TUN on a second /30. */
        if (profile->proxied_apps) {
            target.forced_tun = "pnv-5ca1ab1ef";
            target.forced_cidr = "198.18.0.5/30";
        }
    }
    return protocols[protocol].generate(template, profile, &target, error);
}

/* Anywhere in the config: a member of this name. */
static gboolean has_member(JsonNode *node, const char *name)
{
    if (JSON_NODE_HOLDS_OBJECT(node)) {
        JsonObjectIter it;
        const char *member;
        JsonNode *child;
        json_object_iter_init(&it, json_node_get_object(node));
        while (json_object_iter_next(&it, &member, &child))
            if (g_str_equal(member, name) || has_member(child, name))
                return TRUE;
    } else if (JSON_NODE_HOLDS_ARRAY(node)) {
        JsonArray *a = json_node_get_array(node);
        for (guint i = 0; i < json_array_get_length(a); i++)
            if (has_member(json_array_get_element(a, i), name))
                return TRUE;
    }
    return FALSE;
}

/* 9.5's invariants, walked in every routing config (9.12): what golden files show, checked as rules. */
static void test_routing_invariants(void)
{
    g_autoptr(GDir) dir = g_dir_open(golden_dir, 0, NULL);
    const char *name;
    guint n = 0;

    while ((name = g_dir_read_name(dir))) {
        g_autofree char *path = NULL, *config = NULL;
        g_autoptr(JsonParser) parser = json_parser_new();
        g_autoptr(GError) error = NULL;
        JsonObject *root, *route, *direct = NULL;
        JsonArray *rules, *outbounds, *servers;
        gint first_direct = -1, last_guard = -1, v6_reject = -1;
        gboolean except_ru = strstr(name, "except-ru") != NULL, ipv6 = strstr(name, "ipv6") != NULL;
        gboolean forced = strstr(name, "forced") != NULL, tcp_only = except_ru || strstr(name, "proxied-udp");

        if (!g_str_has_suffix(name, ".profile") || (!strstr(name, "except-ru") && !strstr(name, "blocked")))
            continue;
        path = g_build_filename(golden_dir, name, NULL);
        config = generate(path, &error);
        g_assert_no_error(error);
        g_assert_true(json_parser_load_from_data(parser, config, -1, NULL));
        root = json_node_get_object(json_parser_get_root(parser));
        g_assert_false(has_member(json_parser_get_root(parser), "override_destination"));
        g_assert_false(has_member(json_parser_get_root(parser), "fakeip"));
        g_assert_null(strstr(config, "\"resolve\""));
        servers = json_object_get_array_member(json_object_get_object_member(root, "dns"), "servers");
        for (guint i = 0; i < json_array_get_length(servers); i++)
            g_assert_cmpstr(json_object_get_string_member(json_array_get_object_element(servers, i), "detour"), ==,
                            "proxy");
        outbounds = json_object_get_array_member(root, "outbounds");
        for (guint i = 0; i < json_array_get_length(outbounds); i++)
            if (g_str_equal(json_object_get_string_member(json_array_get_object_element(outbounds, i), "tag"), "direct"))
                direct = json_array_get_object_element(outbounds, i);
        g_assert_nonnull(direct);
        g_assert_cmpstr(json_object_get_string_member(direct, "bind_interface"), ==, "eth0");
        route = json_object_get_object_member(root, "route");
        rules = json_object_get_array_member(route, "rules");
        g_assert_cmpstr(json_object_get_string_member(json_array_get_object_element(rules, forced), "inbound"), ==,
                        "fetch");
        if (forced) {
            /* The forced inbound (11.5): its own TUN on gvisor, and its one rule first, to the proxy alone. */
            JsonArray *inbounds = json_object_get_array_member(root, "inbounds");
            JsonObject *in = json_array_get_object_element(inbounds, json_array_get_length(inbounds) - 1);
            g_autofree char *first = json_to_string(json_array_get_element(rules, 0), FALSE);

            g_assert_cmpstr(json_object_get_string_member(in, "tag"), ==, "forced");
            g_assert_cmpstr(json_object_get_string_member(in, "stack"), ==, "gvisor");
            g_assert_cmpstr(json_object_get_string_member(in, "interface_name"), ==, "pnv-5ca1ab1ef");
            g_assert_cmpstr(first, ==, "{\"inbound\":[\"forced\"],\"outbound\":\"proxy\"}");
            for (guint i = 1; i < json_array_get_length(rules); i++) {
                g_autofree char *text = json_to_string(json_array_get_element(rules, i), FALSE);
                g_assert_null(strstr(text, "\"forced\""));
            }
        }
        for (guint i = 0; i < json_array_get_length(rules); i++) {
            JsonObject *r = json_array_get_object_element(rules, i);
            const char *out = json_object_get_string_member_with_default(r, "outbound", "");
            g_autofree char *text = json_to_string(json_array_get_element(rules, i), FALSE);
            /* DNS by protocol, ports 53 and 853, the DoH endpoints: to the proxy before anything goes direct. */
            gboolean guard = json_object_has_member(r, "protocol") ||
                             (json_object_has_member(r, "port") && !json_object_has_member(r, "network")) ||
                             strstr(text, "\"dns.google\"") || strstr(text, "\"8.8.8.8/32\"");

            if (guard) {
                g_assert_cmpstr(out, ==, "proxy");
                last_guard = i;
            }
            if (json_object_has_member(r, "ip_version"))
                v6_reject = i;
            if (g_str_equal(out, "direct") && first_direct < 0)
                first_direct = i;
            /* No UDP goes direct in "all except Russian sites" (0.6.3) and with proxied-udp (0.8.0), HTTP/3 refused by the
             * rule before. */
            if (g_str_equal(out, "direct") && tcp_only) {
                JsonObject *quic = json_array_get_object_element(rules, i - 1);
                g_assert_cmpstr(json_object_get_string_member(r, "network"), ==, "tcp");
                g_assert_cmpstr(json_object_get_string_member(quic, "network"), ==, "udp");
                g_assert_cmpint(json_object_get_int_member(quic, "port"), ==, 443);
                g_assert_cmpstr(json_object_get_string_member(quic, "action"), ==, "reject");
            } else if (g_str_equal(out, "direct")) {
                g_assert_false(json_object_has_member(r, "network"));
            }
        }
        g_assert_cmpint(last_guard, >, 0);
        g_assert_true(first_direct < 0 || first_direct > last_guard);
        if (!ipv6)
            g_assert_true(v6_reject > 0 && (first_direct < 0 || v6_reject < first_direct));
        else
            g_assert_cmpint(v6_reject, <, 0);
        g_assert_cmpstr(json_object_get_string_member(route, "final"), ==, except_ru ? "proxy" : "direct");
        g_assert_cmpstr(json_object_get_string_member(route, "default_domain_resolver"), ==, "remote");
        n++;
    }
    g_assert_cmpuint(n, >=, 6);
}

static void test_golden(void)
{
    g_autoptr(GDir) dir = g_dir_open(golden_dir, 0, NULL);
    gboolean update = g_strcmp0(g_getenv("PNV_GOLDEN_UPDATE"), "1") == 0;
    const char *name;
    guint n = 0;

    g_assert_nonnull(dir);
    while ((name = g_dir_read_name(dir))) {
        g_autofree char *base = NULL, *profile = NULL, *golden = NULL, *got = NULL, *want = NULL;

        if (!g_str_has_suffix(name, ".profile"))
            continue;
        base = g_strndup(name, strlen(name) - strlen(".profile"));
        profile = g_build_filename(golden_dir, name, NULL);
        golden = g_strconcat(golden_dir, "/", base, ".json", NULL);
        got = generate(profile, NULL);
        g_assert_nonnull(got);
        if (update) {
            g_autofree char *with_newline = g_strconcat(got, "\n", NULL);
            g_assert_true(g_file_set_contents(golden, with_newline, -1, NULL));
        } else if (!g_file_get_contents(golden, &want, NULL, NULL) || strcmp(g_strchomp(want), got) != 0) {
            g_error("%s: the generated config differs from %s.json; PNV_GOLDEN_UPDATE=1 rewrites it after review",
                    base, base);
        }
        n++;
    }
    g_assert_cmpuint(n, >=, 9);
}

static void test_rejected(void)
{
    g_autofree char *template_path = data_file(0, ".json"), *allowlist_path = data_file(0, "-extra.list");
    g_autoptr(JsonNode) template = pnv_sb_load_template(template_path, NULL);
    g_autoptr(PnvList) allowed = pnv_list_new();

    g_assert_true(pnv_list_merge_file(allowed, allowlist_path, "extra/", NULL));
    g_autoptr(GHashTable) data = g_hash_table_new(g_str_hash, g_str_equal);
    g_autoptr(GHashTable) secrets = g_hash_table_new(g_str_hash, g_str_equal);
    PnvSbTarget target = {"pnv-5ca1ab1e", "198.18.0.1/30", 1400, "198.51.100.1", NULL};
    g_auto(PnvProblem) problem = {0};
    g_autoptr(GError) error = NULL;
    g_autoptr(PnvProfile) pinned = NULL;
    g_autofree char *config = NULL;
    const char *const forbidden[] = {"{\"detour\":\"direct\"}", "{\"tls\":{\"certificate_path\":\"/etc/shadow\"}}",
                                     "{\"server\":\"203.0.113.9\"}", "{\"bind_interface\":\"lo\"}", NULL};

    g_hash_table_insert(data, "server", "198.51.100.1");
    g_hash_table_insert(data, "ports", "443");
    g_hash_table_insert(secrets, "password", "p");
    for (const char *const *f = forbidden; *f; f++) {
        g_autoptr(PnvProfile) p = NULL;
        g_hash_table_insert(data, "extra", (gpointer)*f);
        p = pnv_profile_parse(PNV_SERVICE_HYSTERIA2, data, secrets, allowed, &problem);
        if (p)
            g_error("extra %s accepted", *f);
    }
    g_hash_table_remove(data, "extra");
    g_hash_table_insert(data, "tls-pin-sha256",
                        "ba884517a1f3d7a0e3b5d1e5a1f3d7a0e3b5d1e5a1f3d7a0e3b5d1e5a1f3d7a0");
    pinned = pnv_profile_parse(PNV_SERVICE_HYSTERIA2, data, secrets, allowed, &problem);
    g_assert_nonnull(pinned);
    config = pnv_sb_hysteria2_config(template, pinned, &target, &error);
    g_assert_null(config);
    g_assert_error(error, G_IO_ERROR, G_IO_ERROR_NOT_SUPPORTED);
}

/* TUIC (8.13): the profile's own rules, and its profiles are schema 2 whatever they say. */
static void test_tuic_rules(void)
{
    static const struct {
        const char *key, *value;
        gboolean secret;
        PnvCode code;
    } cases[] = {
        {NULL, NULL, FALSE, PNV_OK},
        {"congestion-control", "vegas", FALSE, PNV_E_BAD_ENUM},
        {"udp-relay-mode", "fast", FALSE, PNV_E_BAD_ENUM},
        {"heartbeat", "0", FALSE, PNV_E_OUT_OF_RANGE},
        {"extra", "{\"tls\":{\"utls\":{\"enabled\":true}}}", FALSE, PNV_E_EXTRA_NOT_ALLOWED},
        {"extra", "{\"detour\":\"direct\"}", FALSE, PNV_E_EXTRA_FORBIDDEN},
        {"extra", "{\"bind_interface\":\"lo\"}", FALSE, PNV_E_EXTRA_NOT_ALLOWED},
        {"uuid", "", TRUE, PNV_E_MISSING},
        {"uuid", "not-a-uuid", TRUE, PNV_E_BAD_HEX},
        {"ports", "443", FALSE, PNV_E_UNKNOWN_KEY},
    };
    g_autoptr(PnvList) lists = protocol_lists(1);

    for (gsize i = 0; i < G_N_ELEMENTS(cases); i++) {
        g_autoptr(GHashTable) data = g_hash_table_new(g_str_hash, g_str_equal);
        g_autoptr(GHashTable) secrets = g_hash_table_new(g_str_hash, g_str_equal);
        g_auto(PnvProblem) problem = {0};
        g_autoptr(PnvProfile) profile = NULL;

        g_hash_table_insert(data, "server", "198.51.100.1");
        g_hash_table_insert(data, "port", "8443");
        g_hash_table_insert(secrets, "uuid", "2dd61d93-75d8-4da4-ac0e-6aece7eac365");
        if (cases[i].key)
            g_hash_table_insert(cases[i].secret ? secrets : data, (gpointer)cases[i].key, (gpointer)cases[i].value);
        profile = pnv_profile_parse(PNV_SERVICE_TUIC, data, secrets, lists, &problem);
        if (cases[i].code == PNV_OK ? !profile : profile || problem.code != cases[i].code)
            g_error("tuic case %zu (%s): got %s", i, cases[i].key, profile ? "ok" : pnv_code_name(problem.code));
        if (profile) {
            g_assert_cmpuint(profile->schema, ==, 2);
            g_assert_cmpuint(pnv_profile_schema_needed(PNV_SERVICE_TUIC, data), ==, 2);
            g_assert_cmpstr(profile->tuic.congestion_control, ==, "cubic");
            g_assert_cmpstr(profile->tuic.udp_relay_mode, ==, "native");
        }
    }
}

/* AnyTLS (8.14): the sing-box fingerprint list, no tcp_fast_open, 443 when the port is not set. */
static void test_anytls_rules(void)
{
    static const struct {
        const char *key, *value;
        gboolean secret;
        PnvCode code;
    } cases[] = {
        {NULL, NULL, FALSE, PNV_OK},
        {"tls-fingerprint", "hellochrome_131", FALSE, PNV_E_BAD_ENUM},
        {"extra", "{\"tcp_fast_open\":true}", FALSE, PNV_E_EXTRA_NOT_ALLOWED},
        {"extra", "{\"detour\":\"direct\"}", FALSE, PNV_E_EXTRA_FORBIDDEN},
        {"extra", "{\"tls\":{\"reality\":{}}}", FALSE, PNV_E_EXTRA_NOT_ALLOWED},
        {"password", "", TRUE, PNV_E_MISSING},
        {"port", "0", FALSE, PNV_E_BAD_PORT},
    };
    g_autoptr(PnvList) lists = protocol_lists(2);

    for (gsize i = 0; i < G_N_ELEMENTS(cases); i++) {
        g_autoptr(GHashTable) data = g_hash_table_new(g_str_hash, g_str_equal);
        g_autoptr(GHashTable) secrets = g_hash_table_new(g_str_hash, g_str_equal);
        g_auto(PnvProblem) problem = {0};
        g_autoptr(PnvProfile) profile = NULL;

        g_hash_table_insert(data, "server", "198.51.100.1");
        g_hash_table_insert(secrets, "password", "p");
        if (cases[i].key)
            g_hash_table_insert(cases[i].secret ? secrets : data, (gpointer)cases[i].key, (gpointer)cases[i].value);
        profile = pnv_profile_parse(PNV_SERVICE_ANYTLS, data, secrets, lists, &problem);
        if (cases[i].code == PNV_OK ? !profile : profile || problem.code != cases[i].code)
            g_error("anytls case %zu (%s): got %s", i, cases[i].key, profile ? "ok" : pnv_code_name(problem.code));
        if (profile) {
            g_assert_cmpuint(profile->schema, ==, 2);
            g_assert_cmpuint(profile->anytls.port, ==, 443);
            g_assert_cmpstr(profile->anytls.tls_fingerprint, ==, "chrome");
        }
    }
}

/* VMess (10.10): a schema 4 service type; AEAD ciphers only; a transport's keys and the TLS keys only with them. */
static void test_vmess_rules(void)
{
    static const struct {
        const char *pairs;
        PnvCode code;
    } cases[] = {
        {"", PNV_OK},
        {"cipher=chacha20-poly1305 transport=ws ws-path=/vm ws-host=cdn.example.com", PNV_OK},
        {"security=tls tls-sni=vm.example.com tls-insecure=yes transport=grpc grpc-service=svc", PNV_OK},
        {"transport=httpupgrade httpupgrade-path=/hu", PNV_OK},
        {"cipher=none", PNV_E_BAD_ENUM},
        {"cipher=zero", PNV_E_BAD_ENUM},
        {"security=reality", PNV_E_BAD_ENUM},
        {"transport=kcp", PNV_E_BAD_ENUM},
        {"tls-sni=vm.example.com", PNV_E_NOT_FOR_SECURITY},
        {"tls-insecure=yes", PNV_E_NOT_FOR_SECURITY},
        {"ws-path=/vm", PNV_E_NOT_FOR_TRANSPORT},
        {"transport=ws grpc-service=svc", PNV_E_NOT_FOR_TRANSPORT},
        {"extra={\"detour\":\"direct\"}", PNV_E_EXTRA_FORBIDDEN},
        {"schema=3", PNV_OK},
    };
    g_autoptr(PnvList) lists = protocol_lists(6);

    for (gsize i = 0; i < G_N_ELEMENTS(cases); i++) {
        g_autoptr(GHashTable) data = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
        g_autoptr(GHashTable) secrets = g_hash_table_new(g_str_hash, g_str_equal);
        g_auto(GStrv) pairs = g_strsplit(cases[i].pairs, " ", -1);
        g_auto(PnvProblem) problem = {0};
        g_autoptr(PnvProfile) profile = NULL;

        g_hash_table_insert(data, g_strdup("server"), g_strdup("198.51.100.1"));
        g_hash_table_insert(data, g_strdup("port"), g_strdup("443"));
        g_hash_table_insert(secrets, "uuid", "3c2b9a7e-5f1d-4e8a-9b6c-0d7e8f9a1b2c");
        for (GStrv kv = pairs; *kv && **kv; kv++) {
            g_auto(GStrv) parts = g_strsplit(*kv, "=", 2);
            g_hash_table_insert(data, g_strdup(parts[0]), g_strdup(parts[1]));
        }
        profile = pnv_profile_parse(PNV_SERVICE_VMESS, data, secrets, lists, &problem);
        if (cases[i].code == PNV_OK ? !profile : profile || problem.code != cases[i].code)
            g_error("vmess case %zu (%s): got %s", i, cases[i].pairs, profile ? "ok" : pnv_code_name(problem.code));
        /* A schema 4 service type: its profiles are schema 4 whatever they say. */
        if (profile)
            g_assert_cmpuint(profile->schema, ==, 4);
    }
}

/* ShadowTLS (8.15): a 2022 method takes a key of its length, the legacy methods are refused, the cover domain is
 * required. */
static void test_shadowtls_rules(void)
{
    static const struct {
        const char *key, *value;
        gboolean secret;
        PnvCode code;
    } cases[] = {
        {NULL, NULL, FALSE, PNV_OK},
        {"ss-password", "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=", TRUE, PNV_E_BAD_LENGTH},
        {"ss-password", "not base64!", TRUE, PNV_E_BAD_BASE64},
        {"ss-method", "aes-128-ctr", FALSE, PNV_E_BAD_ENUM},
        {"ss-method", "none", FALSE, PNV_E_BAD_ENUM},
        {"shadowtls-version", "1", FALSE, PNV_E_OUT_OF_RANGE},
        {"tls-sni", "", FALSE, PNV_E_MISSING},
        {"extra", "{\"connect_timeout\":\"5s\"}", FALSE, PNV_E_EXTRA_NOT_ALLOWED},
        {"extra", "{\"detour\":\"direct\"}", FALSE, PNV_E_EXTRA_FORBIDDEN},
        {"password", "", TRUE, PNV_E_MISSING},
    };
    g_autoptr(PnvList) lists = protocol_lists(3);

    for (gsize i = 0; i < G_N_ELEMENTS(cases); i++) {
        g_autoptr(GHashTable) data = g_hash_table_new(g_str_hash, g_str_equal);
        g_autoptr(GHashTable) secrets = g_hash_table_new(g_str_hash, g_str_equal);
        g_auto(PnvProblem) problem = {0};
        g_autoptr(PnvProfile) profile = NULL;

        g_hash_table_insert(data, "server", "198.51.100.1");
        g_hash_table_insert(data, "port", "8445");
        g_hash_table_insert(data, "tls-sni", "www.stand.test");
        g_hash_table_insert(secrets, "password", "p");
        g_hash_table_insert(secrets, "ss-password", "MDEyMzQ1Njc4OWFiY2RlZg==");
        if (cases[i].key)
            g_hash_table_insert(cases[i].secret ? secrets : data, (gpointer)cases[i].key, (gpointer)cases[i].value);
        profile = pnv_profile_parse(PNV_SERVICE_SHADOWTLS, data, secrets, lists, &problem);
        if (cases[i].code == PNV_OK ? !profile : profile || problem.code != cases[i].code)
            g_error("shadowtls case %zu (%s): got %s", i, cases[i].key, profile ? "ok" : pnv_code_name(problem.code));
        if (profile) {
            g_assert_cmpuint(profile->shadowtls.version, ==, 3);
            g_assert_cmpstr(profile->shadowtls.ss_method, ==, "2022-blake3-aes-128-gcm");
        }
    }
}

int main(int argc, char **argv)
{
    g_test_init(&argc, &argv, NULL);
    if (argc != 3)
        g_error("usage: test-sb-config <data dir> <golden dir>");
    data_dir = argv[1];
    golden_dir = argv[2];
    g_test_add_func("/sb/golden", test_golden);
    g_test_add_func("/sb/routing-invariants", test_routing_invariants);
    g_test_add_func("/sb/rejected", test_rejected);
    g_test_add_func("/sb/tuic-rules", test_tuic_rules);
    g_test_add_func("/sb/anytls-rules", test_anytls_rules);
    g_test_add_func("/sb/shadowtls-rules", test_shadowtls_rules);
    g_test_add_func("/sb/vmess-rules", test_vmess_rules);
    return g_test_run();
}
