/* SPDX-License-Identifier: MIT */
/* Golden files for the xray VLESS config (4.1): <case>.profile → <case>.json; PNV_GOLDEN_UPDATE=1 rewrites.
 * Usage: test-xray-config <data dir> <golden dir> */
#include <string.h>

#include "config.h"

static const char *data_dir, *golden_dir;

static PnvList *lists(void)
{
    static const char *const files[][2] = {{"extra/", "vless-extra.list"}, {"xhttp-extra/", "xhttp-extra.list"},
                                           {"tls-fingerprint/", "tls-fingerprint.list"},
                                           {"xhttp-mode/", "xhttp-mode.list"}};
    PnvList *all = pnv_list_new();

    for (gsize i = 0; i < G_N_ELEMENTS(files); i++) {
        g_autofree char *path = g_build_filename(data_dir, files[i][1], NULL);
        g_assert_true(pnv_list_merge_file(all, path, files[i][0], NULL));
    }
    return all;
}

static PnvProfile *parse(GHashTable *data, GHashTable *secrets, PnvProblem *p)
{
    g_autoptr(PnvList) all = lists();
    return pnv_profile_parse(PNV_SERVICE_VLESS, data, secrets, all, p);
}

static char *generate(const char *path)
{
    g_autofree char *text = NULL, *ip = NULL, *template_path = g_build_filename(data_dir, "vless.json", NULL);
    g_auto(GStrv) lines = NULL;
    g_autoptr(GHashTable) data = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
    g_autoptr(GHashTable) secrets = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
    g_autoptr(JsonNode) template = pnv_xray_load_template(template_path, NULL);
    g_auto(PnvProblem) problem = {0};
    g_autoptr(PnvProfile) profile = NULL;
    PnvXrayTarget target = {"pnv-5ca1ab1e", NULL, "eth0", 10801, "pnv", "golden-fetch"};

    g_assert_true(g_file_get_contents(path, &text, NULL, NULL));
    lines = g_strsplit(text, "\n", -1);
    for (GStrv l = lines; *l; l++) {
        const char *eq = strchr(*l, '='), *sp = strchr(*l, ' ');
        if (g_str_has_prefix(*l, "ip "))
            ip = g_strdup(*l + 3);
        else if (eq && sp && sp < eq)
            g_hash_table_insert(**l == 'd' ? data : secrets, g_strndup(sp + 1, eq - sp - 1), g_strdup(eq + 1));
    }
    profile = parse(data, secrets, &problem);
    if (!profile)
        g_error("%s: %s", path, pnv_problem_describe(&problem));
    target.server_ip = ip ? ip : profile->server;
    target.ipv6 = profile->ipv6;
    /* The stored list's files as the daemon finds them (9.13). */
    if (profile->routing) {
        static const char *const ru[] = {"/var/cache/plasma-nm-vpn/lists/ru-ip.dat", NULL};
        static const char *const blocked[] = {"/var/cache/plasma-nm-vpn/lists/blocked-ip.dat",
                                              "/var/cache/plasma-nm-vpn/lists/blocked-site.dat", NULL};
        target.lists = g_str_equal(profile->routing, "except-ru") ? ru : blocked;
        /* Applications forced through the tunnel (11.10): the source the daemon gives their traffic. */
        if (profile->proxied_apps)
            target.forced_source = "198.18.0.5";
    }
    return pnv_xray_vless_config(template, profile, &target, NULL);
}

static void test_golden(void)
{
    g_autoptr(GDir) dir = g_dir_open(golden_dir, 0, NULL);
    gboolean update = g_strcmp0(g_getenv("PNV_GOLDEN_UPDATE"), "1") == 0;
    const char *name;
    guint n = 0;

    while ((name = g_dir_read_name(dir))) {
        g_autofree char *base = NULL, *profile = NULL, *golden = NULL, *got = NULL, *want = NULL;

        if (!g_str_has_suffix(name, ".profile"))
            continue;
        base = g_strndup(name, strlen(name) - strlen(".profile"));
        profile = g_build_filename(golden_dir, name, NULL);
        golden = g_strconcat(golden_dir, "/", base, ".json", NULL);
        got = generate(profile);
        g_assert_nonnull(got);
        if (update) {
            g_autofree char *with_newline = g_strconcat(got, "\n", NULL);
            g_assert_true(g_file_set_contents(golden, with_newline, -1, NULL));
        } else if (!g_file_get_contents(golden, &want, NULL, NULL) || strcmp(g_strchomp(want), got) != 0) {
            g_error("%s: the generated config differs from %s.json", base, base);
        }
        n++;
    }
    g_assert_cmpuint(n, >=, 12);
}

/* Xray 26.11's mux as 26.12's settings.multiplex (0.6.2): NULL is ordinary connections. */
static void test_multiplex(void)
{
    static const char *const cases[][2] = {
        {"{}", NULL},
        {"{\"enabled\":false,\"concurrency\":8}", NULL},
        {"{\"enabled\":\"true\",\"concurrency\":8}", NULL},
        {"{\"enabled\":true}", "{\"maxInnerConns\":128}"},
        {"{\"enabled\":true,\"concurrency\":8}", "{\"maxInnerConns\":128}"},
        {"{\"enabled\":true,\"concurrency\":512}", "{\"maxInnerConns\":512}"},
        {"{\"enabled\":true,\"concurrency\":-1}", NULL},
        {"{\"enabled\":true,\"concurrency\":-1,\"xudpConcurrency\":16}", "{\"xudpMaxInnerConns\":16}"},
        {"{\"enabled\":true,\"xudpConcurrency\":-1,\"xudpProxyUDP443\":\"allow\"}",
         "{\"maxInnerConns\":128,\"xudpProxyUDP443\":\"allow\"}"},
    };

    for (gsize i = 0; i < G_N_ELEMENTS(cases); i++) {
        g_autoptr(JsonNode) in = json_from_string(cases[i][0], NULL);
        g_autoptr(JsonObject) out = pnv_xray_multiplex(json_node_get_object(in));
        g_autoptr(JsonNode) node = out ? json_node_init_object(json_node_alloc(), out) : NULL;
        g_autofree char *got = node ? json_to_string(node, FALSE) : NULL;

        if (g_strcmp0(got, cases[i][1]) != 0)
            g_error("case %zu (%s): got %s, want %s", i, cases[i][0], got, cases[i][1]);
    }

    g_autoptr(GHashTable) data = g_hash_table_new(g_str_hash, g_str_equal);
    g_hash_table_insert(data, "extra", "{\"mux\":{\"enabled\":true}}");
    g_assert_cmpuint(pnv_profile_schema_needed(PNV_SERVICE_VLESS, data), ==, 1);
    g_hash_table_insert(data, "extra", "{\"settings\":{\"multiplex\":{\"maxInnerConns\":8}}}");
    g_assert_cmpuint(pnv_profile_schema_needed(PNV_SERVICE_VLESS, data), ==, 8);
}

static gboolean has_member(JsonNode *node, const char *name)
{
    if (JSON_NODE_HOLDS_OBJECT(node)) {
        JsonObjectIter it;
        const char *key;
        JsonNode *child;
        json_object_iter_init(&it, json_node_get_object(node));
        while (json_object_iter_next(&it, &key, &child))
            if (g_str_equal(key, name) || has_member(child, name))
                return TRUE;
    } else if (JSON_NODE_HOLDS_ARRAY(node)) {
        JsonArray *a = json_node_get_array(node);
        for (guint i = 0; i < json_array_get_length(a); i++)
            if (has_member(json_array_get_element(a, i), name))
                return TRUE;
    }
    return FALSE;
}

/* 9.6's invariants, walked in every routing config (9.13). */
static void test_routing_invariants(void)
{
    g_autoptr(GDir) dir = g_dir_open(golden_dir, 0, NULL);
    const char *name;
    guint n = 0;

    while ((name = g_dir_read_name(dir))) {
        g_autofree char *path = NULL, *config = NULL;
        g_autoptr(JsonParser) parser = json_parser_new();
        JsonObject *root, *routing, *sniffing, *direct = NULL, *last;
        JsonArray *rules, *outbounds;
        gint first_direct = -1, last_guard = -1, v6_block = -1;
        gboolean except_ru = strstr(name, "except-ru") != NULL, ipv6 = strstr(name, "ipv6") != NULL;
        gboolean forced = strstr(name, "forced") != NULL, tcp_only = except_ru || strstr(name, "proxied-udp");

        if (!g_str_has_suffix(name, ".profile") || (!except_ru && !strstr(name, "blocked")))
            continue;
        path = g_build_filename(golden_dir, name, NULL);
        config = generate(path);
        g_assert_true(json_parser_load_from_data(parser, config, -1, NULL));
        root = json_node_get_object(json_parser_get_root(parser));
        /* Nothing resolves for routing or answers DNS: no DNS module, no FakeIP, no resolving strategy. */
        g_assert_false(json_object_has_member(root, "dns"));
        g_assert_false(has_member(json_parser_get_root(parser), "fakedns"));
        g_assert_false(has_member(json_parser_get_root(parser), "domainsExcluded"));
        sniffing = json_object_get_object_member(
            json_array_get_object_element(json_object_get_array_member(root, "inbounds"), 0), "sniffing");
        g_assert_true(json_object_get_boolean_member(sniffing, "routeOnly"));
        routing = json_object_get_object_member(root, "routing");
        g_assert_cmpstr(json_object_get_string_member(routing, "domainStrategy"), ==, "AsIs");
        outbounds = json_object_get_array_member(root, "outbounds");
        for (guint i = 0; i < json_array_get_length(outbounds); i++)
            if (g_str_equal(json_object_get_string_member(json_array_get_object_element(outbounds, i), "tag"), "direct"))
                direct = json_array_get_object_element(outbounds, i);
        g_assert_nonnull(direct);
        g_assert_cmpstr(json_object_get_string_member(direct, "protocol"), ==, "freedom");
        g_assert_false(json_object_has_member(direct, "settings"));
        g_assert_cmpstr(json_object_get_string_member(
                            json_object_get_object_member(json_object_get_object_member(direct, "streamSettings"),
                                                          "sockopt"),
                            "interface"),
                        ==, "eth0");
        rules = json_object_get_array_member(routing, "rules");
        if (forced) {
            /* The forced source (11.10): its rule first, to the proxy alone, and no other rule names it. */
            g_autofree char *first = json_to_string(json_array_get_element(rules, 0), FALSE);

            g_assert_cmpstr(first, ==, "{\"type\":\"field\",\"source\":[\"198.18.0.5/32\"],\"outboundTag\":\"proxy\"}");
            for (guint i = 1; i < json_array_get_length(rules); i++) {
                g_autofree char *text = json_to_string(json_array_get_element(rules, i), FALSE);
                g_assert_null(strstr(text, "198.18.0.5"));
            }
        }
        g_assert_cmpstr(json_array_get_string_element(
                            json_object_get_array_member(json_array_get_object_element(rules, forced), "inboundTag"), 0),
                        ==, "fetch");
        g_assert_cmpstr(json_object_get_string_member(json_array_get_object_element(rules, forced), "outboundTag"), ==,
                        "proxy");
        for (guint i = 0; i < json_array_get_length(rules); i++) {
            JsonObject *r = json_array_get_object_element(rules, i);
            const char *out = json_object_get_string_member(r, "outboundTag");
            g_autofree char *text = json_to_string(json_array_get_element(rules, i), FALSE);
            gboolean guard = g_strcmp0(json_object_get_string_member_with_default(r, "port", NULL), "53,853") == 0 || strstr(text, "\"domain:dns.google\"") ||
                             strstr(text, "\"8.8.8.8/32\"");

            if (guard) {
                g_assert_cmpstr(out, ==, "proxy");
                last_guard = i;
            }
            if (strstr(text, "\"::/0\"")) {
                g_assert_cmpstr(out, ==, "block");
                v6_block = i;
            }
            if (g_str_equal(out, "direct") && first_direct < 0)
                first_direct = i;
            /* No UDP goes direct in "all except Russian sites" (0.6.3) and with proxied-udp (0.8.0), HTTP/3 refused by the
             * rule before. */
            if (g_str_equal(out, "direct") && tcp_only && i + 1 < json_array_get_length(rules)) {
                JsonObject *quic = json_array_get_object_element(rules, i - 1);
                g_assert_cmpstr(json_object_get_string_member(r, "network"), ==, "tcp");
                g_assert_cmpstr(json_object_get_string_member(quic, "network"), ==, "udp");
                g_assert_cmpstr(json_object_get_string_member(quic, "port"), ==, "443");
                g_assert_cmpstr(json_object_get_string_member(quic, "outboundTag"), ==, "block");
            } else if (g_str_equal(out, "direct")) {
                g_assert_false(json_object_has_member(r, "network"));
            }
        }
        g_assert_cmpint(last_guard, >, 0);
        g_assert_true(first_direct < 0 || first_direct > last_guard);
        if (!ipv6)
            g_assert_true(v6_block > 0 && (first_direct < 0 || v6_block < first_direct));
        else
            g_assert_cmpint(v6_block, <, 0);
        last = json_array_get_object_element(rules, json_array_get_length(rules) - 1);
        g_assert_cmpstr(json_array_get_string_element(json_object_get_array_member(last, "inboundTag"), 0), ==, "tun");
        g_assert_cmpstr(json_object_get_string_member(last, "outboundTag"), ==, except_ru ? "proxy" : "direct");
        n++;
    }
    g_assert_cmpuint(n, >=, 4);
}

static void test_rejected(void)
{
    static const struct {
        const char *key, *value;
        PnvCode code;
    } cases[] = {
        {"extra", "{\"streamSettings\":{\"sockopt\":{\"interface\":\"lo\"}}}", PNV_E_EXTRA_NOT_ALLOWED},
        {"extra", "{\"streamSettings\":{\"sockopt\":{\"dialerProxy\":\"direct\"}}}", PNV_E_EXTRA_NOT_ALLOWED},
        {"extra", "{\"proxySettings\":{\"tag\":\"direct\"}}", PNV_E_EXTRA_NOT_ALLOWED},
        {"extra", "{\"settings\":{\"vnext\":[]}}", PNV_E_EXTRA_NOT_ALLOWED},
        /* settings.multiplex from schema 8 only (0.6.2); the rest of settings never. */
        {"extra", "{\"settings\":{\"multiplex\":{\"maxInnerConns\":8}}}", PNV_E_EXTRA_NOT_ALLOWED},
        {"schema=8 extra", "{\"settings\":{\"address\":\"203.0.113.9\"}}", PNV_E_EXTRA_NOT_ALLOWED},
        {"schema=8 extra", "{\"settings\":{\"multiplex\":{\"reverse\":1}}}", PNV_E_EXTRA_NOT_ALLOWED},
        {"extra", "{\"streamSettings\":{\"realitySettings\":{\"mldsa65Verify\":\"x\",\"masterKeyLog\":\"/tmp/k\"}}}",
         PNV_E_EXTRA_NOT_ALLOWED},
        {"extra", "{\"streamSettings\":{\"sockopt\":{\"tcpFastOpen\":true}},\"tag\":\"x\"}", PNV_E_EXTRA_NOT_ALLOWED},
        {"xhttp-extra", "{\"downloadSettings\":{\"address\":\"203.0.113.9\"}}", PNV_E_EXTRA_NOT_ALLOWED},
        {"xhttp-extra", "{\"headers\":{\"Host\":\"a\\nb\"}}", PNV_E_EXTRA_BAD_VALUE},
        {"xhttp-extra", "{\"headers\":{\"X\":{\"y\":1}}}", PNV_E_EXTRA_NOT_ALLOWED},
        {"xhttp-extra", "{\"path\":\"/other\"}", PNV_E_EXTRA_FORBIDDEN},
        {"tls-fingerprint", "unsafe", PNV_E_BAD_ENUM},
        {"tls-fingerprint", "hellogolang", PNV_E_BAD_ENUM},
        {"xhttp-mode", "stream", PNV_E_BAD_ENUM},
        {"xhttp-path", "no-slash", PNV_E_BAD_PATH},
        {"xhttp-path", "/a b", PNV_E_BAD_PATH},
        {"tls-sni", "www.stand.test\nx", PNV_E_CONTROL_CHAR},
        {"reality-pbk", "OkmsNCxt-wKj42ChHHmk1l-F1XTIG5qE7KoKeOtO0U", PNV_E_BAD_LENGTH},
        {"reality-sid", "abc", PNV_E_BAD_HEX},
        {"encryption", "aes-128-gcm", PNV_E_BAD_ENCRYPTION},
    };

    for (gsize i = 0; i < G_N_ELEMENTS(cases); i++) {
        g_autoptr(GHashTable) data = g_hash_table_new(g_str_hash, g_str_equal);
        g_autoptr(GHashTable) secrets = g_hash_table_new(g_str_hash, g_str_equal);
        g_auto(PnvProblem) p = {0};
        g_autoptr(PnvProfile) profile = NULL;

        g_hash_table_insert(data, "server", "198.51.100.1");
        g_hash_table_insert(data, "port", "443");
        g_hash_table_insert(data, "reality-pbk", "OkmsNCxt-wKj42ChHHmk1l-F1XTIG5qE7KoKeOtO0U4");
        g_hash_table_insert(data, "tls-sni", "www.stand.test");
        g_hash_table_insert(secrets, "uuid", "3c2b9a7e-5f1d-4e8a-9b6c-0d7e8f9a1b2c");
        if (g_str_has_prefix(cases[i].key, "schema=8 ")) {
            g_hash_table_insert(data, "schema", "8");
            g_hash_table_insert(data, (gpointer)(cases[i].key + 9), (gpointer)cases[i].value);
        } else {
            g_hash_table_insert(data, (gpointer)cases[i].key, (gpointer)cases[i].value);
        }
        profile = parse(data, secrets, &p);
        if (profile || p.code != cases[i].code)
            g_error("case %zu (%s=%s): got %s, want %s", i, cases[i].key, cases[i].value,
                    profile ? "accepted" : pnv_code_name(p.code), pnv_code_name(cases[i].code));
    }
}

/* Schema 3's transport and flow (9.10): XHTTP keys only with xhttp, flow only with raw, the keys only from
 * schema 3 on. */
static void test_transport(void)
{
    static const struct {
        const char *pairs;
        PnvCode code;
    } cases[] = {
        {"schema=3 transport=raw flow=xtls-rprx-vision", PNV_OK},
        {"schema=3 transport=raw", PNV_OK},
        {"schema=3 transport=xhttp xhttp-path=/x", PNV_OK},
        {"schema=3 transport=tcp", PNV_E_BAD_ENUM},
        {"schema=3 transport=raw flow=xtls-rprx-direct", PNV_E_BAD_ENUM},
        {"schema=3 flow=xtls-rprx-vision", PNV_E_NOT_FOR_TRANSPORT},
        {"schema=3 transport=raw xhttp-path=/x", PNV_E_NOT_FOR_TRANSPORT},
        {"schema=3 transport=raw xhttp-mode=packet-up", PNV_E_NOT_FOR_TRANSPORT},
        {"schema=3 transport=raw xhttp-host=cdn.example.com", PNV_E_NOT_FOR_TRANSPORT},
        {"schema=2 transport=raw", PNV_E_UNKNOWN_KEY},
        /* 10.8: TLS beside Reality, and WebSocket, gRPC and HTTPUpgrade; "-key" takes the base's key away. */
        {"schema=4 transport=ws security=tls -reality-pbk ws-path=/vl ws-host=cdn.example.com tls-alpn=http/1.1", PNV_OK},
        {"schema=4 transport=grpc grpc-service=pnv-grpc", PNV_OK},
        {"schema=4 transport=httpupgrade security=tls -reality-pbk httpupgrade-path=/hu", PNV_OK},
        {"schema=4 security=tls -reality-pbk tls-alpn=h2", PNV_OK},
        {"schema=4 transport=ws", PNV_E_NOT_FOR_SECURITY},
        {"schema=4 transport=httpupgrade", PNV_E_NOT_FOR_SECURITY},
        {"schema=4 transport=ws security=tls", PNV_E_NOT_FOR_SECURITY},
        {"schema=4 transport=raw security=tls -reality-pbk", PNV_E_NOT_FOR_SECURITY},
        /* TCP with TLS from schema 7 (0.6.1), Vision included; Reality's keys still not with TLS. */
        {"schema=7 transport=raw security=tls -reality-pbk", PNV_OK},
        {"schema=7 transport=raw security=tls -reality-pbk flow=xtls-rprx-vision tls-alpn=h2", PNV_OK},
        {"schema=7 transport=raw security=tls reality-pbk=OkmsNCxt-wKj42ChHHmk1l-F1XTIG5qE7KoKeOtO0U4", PNV_E_NOT_FOR_SECURITY},
        {"schema=4 tls-alpn=h2", PNV_E_NOT_FOR_SECURITY},
        {"schema=4 tls-pin-sha256=9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", PNV_E_NOT_FOR_SECURITY},
        {"schema=4 security=tls -reality-pbk tls-pin-sha256=9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", PNV_OK},
        {"schema=4 security=tls -reality-pbk tls-pin-sha256=9f86", PNV_E_BAD_LENGTH},
        {"schema=4 transport=grpc ws-path=/x", PNV_E_NOT_FOR_TRANSPORT},
        {"schema=4 transport=ws security=tls -reality-pbk grpc-service=x", PNV_E_NOT_FOR_TRANSPORT},
        {"schema=4 transport=ws security=tls -reality-pbk httpupgrade-host=h.example.com", PNV_E_NOT_FOR_TRANSPORT},
        {"schema=4 transport=grpc flow=xtls-rprx-vision", PNV_E_NOT_FOR_TRANSPORT},
        {"schema=4 transport=grpc grpc-service=/bad", PNV_E_BAD_GRPC_SERVICE},
        {"schema=4 -reality-pbk", PNV_E_MISSING},
        {"schema=4 security=none", PNV_E_BAD_ENUM},
        {"schema=3 transport=ws", PNV_E_BAD_ENUM},
        {"schema=3 security=tls -reality-pbk", PNV_E_UNKNOWN_KEY},
    };

    for (gsize i = 0; i < G_N_ELEMENTS(cases); i++) {
        g_autoptr(GHashTable) data = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
        g_autoptr(GHashTable) secrets = g_hash_table_new(g_str_hash, g_str_equal);
        g_auto(GStrv) pairs = g_strsplit(cases[i].pairs, " ", -1);
        g_auto(PnvProblem) p = {0};
        g_autoptr(PnvProfile) profile = NULL;

        g_hash_table_insert(data, g_strdup("server"), g_strdup("198.51.100.1"));
        g_hash_table_insert(data, g_strdup("port"), g_strdup("443"));
        g_hash_table_insert(data, g_strdup("reality-pbk"), g_strdup("OkmsNCxt-wKj42ChHHmk1l-F1XTIG5qE7KoKeOtO0U4"));
        g_hash_table_insert(data, g_strdup("tls-sni"), g_strdup("www.stand.test"));
        g_hash_table_insert(secrets, "uuid", "3c2b9a7e-5f1d-4e8a-9b6c-0d7e8f9a1b2c");
        for (GStrv kv = pairs; *kv; kv++) {
            g_auto(GStrv) parts = g_strsplit(*kv, "=", 2);
            if (**kv == '-')
                g_hash_table_remove(data, *kv + 1);
            else
                g_hash_table_insert(data, g_strdup(parts[0]), g_strdup(parts[1]));
        }
        profile = parse(data, secrets, &p);
        if (cases[i].code == PNV_OK ? !profile : profile || p.code != cases[i].code)
            g_error("case %zu (%s): got %s, want %s", i, cases[i].pairs, profile ? "accepted" : pnv_code_name(p.code),
                    cases[i].code == PNV_OK ? "accepted" : pnv_code_name(cases[i].code));
    }
    {
        g_autoptr(GHashTable) data = g_hash_table_new(g_str_hash, g_str_equal);

        g_hash_table_insert(data, "xhttp-mode", "packet-up");
        g_assert_cmpuint(pnv_profile_schema_needed(PNV_SERVICE_VLESS, data), ==, 1);
        g_hash_table_insert(data, "transport", "raw");
        g_assert_cmpuint(pnv_profile_schema_needed(PNV_SERVICE_VLESS, data), ==, 3);
        g_hash_table_insert(data, "transport", "grpc");
        g_assert_cmpuint(pnv_profile_schema_needed(PNV_SERVICE_VLESS, data), ==, 4);
        g_hash_table_insert(data, "transport", "xhttp");
        g_hash_table_insert(data, "security", "tls");
        g_assert_cmpuint(pnv_profile_schema_needed(PNV_SERVICE_VLESS, data), ==, 4);
        /* TCP with TLS (0.6.1). */
        g_hash_table_insert(data, "transport", "raw");
        g_assert_cmpuint(pnv_profile_schema_needed(PNV_SERVICE_VLESS, data), ==, 7);
    }
}

/* A value added to the list file is accepted without rebuilding. */
static void test_list_is_data(void)
{
    g_autoptr(PnvList) all = lists();
    g_autoptr(PnvList) added = pnv_list_parse("hellogolang\n", "test", NULL);
    g_autoptr(GHashTable) data = g_hash_table_new(g_str_hash, g_str_equal);
    g_autoptr(GHashTable) secrets = g_hash_table_new(g_str_hash, g_str_equal);
    g_auto(PnvProblem) p = {0};
    g_autoptr(PnvProfile) profile = NULL;

    pnv_list_merge(all, added, "tls-fingerprint/");
    g_hash_table_insert(data, "server", "198.51.100.1");
    g_hash_table_insert(data, "port", "443");
    g_hash_table_insert(data, "reality-pbk", "OkmsNCxt-wKj42ChHHmk1l-F1XTIG5qE7KoKeOtO0U4");
    g_hash_table_insert(data, "tls-sni", "www.stand.test");
    g_hash_table_insert(data, "tls-fingerprint", "hellogolang");
    g_hash_table_insert(secrets, "uuid", "3c2b9a7e-5f1d-4e8a-9b6c-0d7e8f9a1b2c");
    profile = pnv_profile_parse(PNV_SERVICE_VLESS, data, secrets, all, &p);
    g_assert_nonnull(profile);
}

int main(int argc, char **argv)
{
    g_test_init(&argc, &argv, NULL);
    g_assert_cmpint(argc, ==, 3);
    data_dir = argv[1];
    golden_dir = argv[2];
    g_test_add_func("/xray/golden", test_golden);
    g_test_add_func("/xray/multiplex", test_multiplex);
    g_test_add_func("/xray/routing-invariants", test_routing_invariants);
    g_test_add_func("/xray/rejected", test_rejected);
    g_test_add_func("/xray/transport", test_transport);
    g_test_add_func("/xray/list-is-data", test_list_is_data);
    return g_test_run();
}
