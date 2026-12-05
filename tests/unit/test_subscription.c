/* SPDX-License-Identifier: MIT */
/* The subscription parser (9.16): the panels' responses (reconstructed in their formats, tests/unit/data/subscriptions),
 * the headers, what is never taken, the limits. Usage: test-subscription <source dir> */
#include <string.h>

#include "pnv-profile.h"

static const char *source;
static GHashTable *lists;

static const PnvList *lists_for(const char *service, gpointer data)
{
    static const struct {
        const char *service, *prefix, *path;
    } files[] = {
        {PNV_SERVICE_HYSTERIA2, "extra/", "backends/sb/data/hysteria2-extra.list"},
        {PNV_SERVICE_VLESS, "extra/", "backends/xray/data/vless-extra.list"},
        {PNV_SERVICE_VLESS, "xhttp-extra/", "backends/xray/data/xhttp-extra.list"},
        {PNV_SERVICE_VLESS, "tls-fingerprint/", "backends/xray/data/tls-fingerprint.list"},
        {PNV_SERVICE_VLESS, "xhttp-mode/", "backends/xray/data/xhttp-mode.list"},
        {PNV_SERVICE_AMNEZIAWG, "awg/", "backends/awg/data/amneziawg-params.list"},
        {PNV_IMPORT_AMNEZIA, "awg/", "backends/awg/data/amneziawg-params.list"},
        {PNV_IMPORT_AMNEZIA, "extra/", "backends/xray/data/vless-extra.list"},
        {PNV_IMPORT_AMNEZIA, "xhttp-extra/", "backends/xray/data/xhttp-extra.list"},
        {PNV_IMPORT_AMNEZIA, "tls-fingerprint/", "backends/xray/data/tls-fingerprint.list"},
        {PNV_IMPORT_AMNEZIA, "xhttp-mode/", "backends/xray/data/xhttp-mode.list"},
        {PNV_SERVICE_TUIC, "extra/", "backends/sb/data/tuic-extra.list"},
        {PNV_SERVICE_TUIC, "congestion-control/", "backends/sb/data/tuic-congestion-control.list"},
        {PNV_SERVICE_TUIC, "udp-relay-mode/", "backends/sb/data/tuic-udp-relay-mode.list"},
        {PNV_SERVICE_ANYTLS, "extra/", "backends/sb/data/anytls-extra.list"},
        {PNV_SERVICE_ANYTLS, "tls-fingerprint/", "backends/sb/data/tls-fingerprint.list"},
        {PNV_SERVICE_SHADOWTLS, "extra/", "backends/sb/data/shadowtls-extra.list"},
        {PNV_SERVICE_SHADOWTLS, "tls-fingerprint/", "backends/sb/data/tls-fingerprint.list"},
        {PNV_SERVICE_SHADOWTLS, "ss-method/", "backends/sb/data/shadowtls-ss-method.list"},
        {PNV_SERVICE_TROJAN, "extra/", "backends/sb/data/trojan-extra.list"},
        {PNV_SERVICE_TROJAN, "tls-fingerprint/", "backends/sb/data/tls-fingerprint.list"},
        {PNV_SERVICE_SHADOWSOCKS, "extra/", "backends/sb/data/shadowsocks-extra.list"},
        {PNV_SERVICE_SHADOWSOCKS, "ss-method/", "backends/sb/data/shadowtls-ss-method.list"},
    };
    const char *const *installed = data;
    PnvList *l;

    if (installed && !g_strv_contains(installed, service))
        return NULL;
    if ((l = g_hash_table_lookup(lists, service)))
        return l;
    l = pnv_list_new();
    for (guint i = 0; i < G_N_ELEMENTS(files); i++) {
        g_autofree char *path = g_build_filename(source, files[i].path, NULL);
        if (g_str_equal(files[i].service, service))
            g_assert_true(pnv_list_merge_file(l, path, files[i].prefix, NULL));
    }
    g_hash_table_insert(lists, (gpointer)service, l);
    return l;
}

static PnvSubscription *parse(const char *text, const char *const *headers, const char *const *installed,
                              PnvProblem *p)
{
    return pnv_subscription_parse(text, strlen(text), headers, lists_for, (gpointer)installed, p);
}

/* A fixture and its .headers ("Name: value" lines). */
static PnvSubscription *fixture(const char *name, const char *extension)
{
    g_autofree char *file = g_strconcat(name, extension, NULL), *head = g_strconcat(name, ".headers", NULL);
    g_autofree char *path = g_build_filename(source, "tests/unit/data/subscriptions", file, NULL);
    g_autofree char *hpath = g_build_filename(source, "tests/unit/data/subscriptions", head, NULL);
    g_autofree char *body = NULL, *htext = NULL;
    g_autoptr(GStrvBuilder) headers = g_strv_builder_new();
    g_auto(GStrv) h = NULL;
    g_auto(PnvProblem) p = {0};
    PnvSubscription *sub;

    g_assert_true(g_file_get_contents(path, &body, NULL, NULL));
    if (g_file_get_contents(hpath, &htext, NULL, NULL)) {
        g_auto(GStrv) lines = g_strsplit(htext, "\n", -1);
        for (GStrv l = lines; *l; l++) {
            char *colon = strchr(*l, ':');
            if (!colon)
                continue;
            g_strv_builder_take(headers, g_strndup(*l, colon - *l));
            g_strv_builder_add(headers, g_strstrip(colon + 1));
        }
    }
    h = g_strv_builder_end(headers);
    sub = parse(body, (const char *const *)h, NULL, &p);
    if (!sub)
        g_error("%s: %s", file, pnv_problem_describe(&p));
    return sub;
}

/* "service:remark" for the servers, "reason:what" for the skipped. */
static char *summary(const PnvSubscription *sub)
{
    GString *s = g_string_new(NULL);
    static const char *const reasons[] = {"protocol", "unsupported", "not-installed", "not-default", "happ", "limit"};

    for (guint i = 0; i < sub->servers->len; i++) {
        const PnvSubServer *v = sub->servers->pdata[i];
        g_string_append_printf(s, "+%s:%s ", strrchr(v->import->service, '.') + 1, v->remark ? v->remark : "");
    }
    for (guint i = 0; i < sub->skipped->len; i++) {
        const PnvSubSkipped *k = &g_array_index(sub->skipped, PnvSubSkipped, i);
        g_string_append_printf(s, "-%s:%s ", reasons[k->reason], k->what ? k->what : "");
    }
    if (s->len)
        g_string_truncate(s, s->len - 1);
    return g_string_free(s, FALSE);
}

static void test_panels(void)
{
    static const struct {
        const char *name, *extension;
        guint servers, total;
    } panels[] = {
        /* VLESS over TLS and gRPC, WebSocket, HTTPUpgrade (10.8) and VMess (10.10): 29 of the links' 30 servers, SSH
         * left. Mihomo's VMess waits for the Clash mapping (10.12). */
        {"marzban", ".txt", 6, 6},       {"remnawave", ".txt", 8, 8},       {"3x-ui", ".txt", 5, 5},
        {"hiddify", ".txt", 10, 11},      {"hiddify-singbox", ".json", 5, 5}, {"remnawave-xray", ".json", 2, 2},
        {"mihomo", ".yaml", 11, 12},
    };
    guint usable = 0, all = 0;

    for (guint i = 0; i < G_N_ELEMENTS(panels); i++) {
        g_autoptr(PnvSubscription) sub = fixture(panels[i].name, panels[i].extension);
        g_autofree char *s = summary(sub);
        g_test_message("%s: %s", panels[i].name, s);
        if (g_getenv("PNV_SUB_SUMMARY"))
            g_printerr("%s%s: %s\n", panels[i].name, panels[i].extension, s);
        g_assert_cmpuint(sub->servers->len, ==, panels[i].servers);
        g_assert_cmpuint(sub->servers->len + sub->skipped->len, ==, panels[i].total);
        for (guint j = 0; j < sub->servers->len; j++) {
            const PnvSubServer *v = sub->servers->pdata[j];
            g_assert_false(g_hash_table_contains(v->import->data, "dns"));
            g_assert_cmpuint(strlen(v->identity), ==, 64);
        }
        if (g_str_equal(panels[i].extension, ".txt")) {
            usable += sub->servers->len;
            all += sub->servers->len + sub->skipped->len;
        }
    }
    g_test_message("usable: %u of %u", usable, all);
    g_assert_cmpuint(usable, ==, 29);
    g_assert_cmpuint(all, ==, 30);
}

static void test_headers(void)
{
    g_autoptr(PnvSubscription) marzban = fixture("marzban", ".txt");
    g_autoptr(PnvSubscription) remnawave = fixture("remnawave", ".txt");
    g_autoptr(PnvSubscription) hiddify = fixture("hiddify", ".txt");
    g_autoptr(PnvSubscription) xui = fixture("3x-ui", ".txt");

    g_assert_cmpstr(marzban->title, ==, "Marzban VPN");
    g_assert_cmpuint(marzban->update_hours, ==, 12);
    g_assert_true(marzban->has_usage);
    g_assert_cmpuint(marzban->total, ==, 10737418240u);
    g_assert_cmpint(marzban->expire, ==, 1767225600);
    g_assert_cmpstr(marzban->web_page, ==, "https://panel.vpn.example/sub/c2VjcmV0");
    g_assert_cmpstr(marzban->support, ==, "https://t.me/vpn_example_support");
    /* The bidi override is gone; a javascript: link is not taken. */
    g_assert_cmpstr(remnawave->announce, ==, "Плановые работы 10.12 ignored");
    g_assert_null(remnawave->web_page);
    /* HTTP headers over the body's #lines; the interval clamped. */
    g_assert_cmpstr(hiddify->title, ==, "Hiddify 🇳🇱");
    g_assert_cmpuint(hiddify->update_hours, ==, 1);
    g_assert_cmpstr(hiddify->support, ==, "https://t.me/hiddify_support");
    g_assert_cmpuint(xui->update_hours, ==, 1);
}

/* Clash and Mihomo (9.17): proxies: only; the groups, rules and DNS never read, the rules said ignored. */
static void test_clash(void)
{
    g_autoptr(PnvSubscription) sub = fixture("mihomo", ".yaml");
    const PnvSubServer *hy2 = NULL, *stls = NULL;

    g_assert_true(sub->routing_ignored);
    for (guint i = 0; i < sub->servers->len; i++) {
        const PnvSubServer *s = sub->servers->pdata[i];
        if (g_str_equal(s->import->service, PNV_SERVICE_HYSTERIA2))
            hy2 = s;
        if (g_str_equal(s->import->service, PNV_SERVICE_SHADOWTLS))
            stls = s;
    }
    g_assert_nonnull(hy2);
    g_assert_cmpstr(g_hash_table_lookup(hy2->import->data, "ports"), ==, "20000-30000");
    g_assert_cmpstr(hy2->remark, ==, "🇩🇪 Hysteria2");
    g_assert_nonnull(stls);
    g_assert_cmpstr(g_hash_table_lookup(stls->import->data, "tls-sni"), ==, "www.cover.example");
    /* 10.12: VMess over gRPC with TLS, and VLESS over HTTPUpgrade (WebSocket with v2ray-http-upgrade) with TLS. */
    for (guint i = 0; i < sub->servers->len; i++) {
        const PnvSubServer *s = sub->servers->pdata[i];
        GHashTable *d = s->import->data;
        if (g_str_equal(s->remark, "🇺🇸 VMess gRPC")) {
            g_assert_cmpstr(s->import->service, ==, PNV_SERVICE_VMESS);
            g_assert_cmpstr(g_hash_table_lookup(d, "grpc-service"), ==, "vg");
            g_assert_cmpstr(g_hash_table_lookup(d, "security"), ==, "tls");
            g_assert_cmpstr(g_hash_table_lookup(d, "cipher"), ==, "chacha20-poly1305");
        } else if (g_str_equal(s->remark, "🇺🇸 VLESS HTTPUpgrade")) {
            g_assert_cmpstr(s->import->service, ==, PNV_SERVICE_VLESS);
            g_assert_cmpstr(g_hash_table_lookup(d, "transport"), ==, "httpupgrade");
            g_assert_cmpstr(g_hash_table_lookup(d, "httpupgrade-path"), ==, "/hu");
            g_assert_cmpstr(g_hash_table_lookup(d, "security"), ==, "tls");
        }
    }
    {
        /* A document of aliases expands nothing: the parser reads fixed paths only. */
        g_auto(PnvProblem) p = {0};
        g_autoptr(PnvSubscription) bomb = parse("a: &a [x, x, x, x, x, x, x, x, x]\nb: &b [*a, *a, *a, *a, *a, *a, *a, *a]\n"
                                                "c: &c [*b, *b, *b, *b, *b, *b, *b, *b]\nproxies: [*c]\n", NULL, NULL, &p);
        g_assert_nonnull(bomb);
        g_assert_cmpuint(bomb->servers->len, ==, 0);
    }
}

static void test_refused(void)
{
    static const struct {
        const char *body;
        PnvCode code;
    } cases[] = {
        {"age-encryption.org/v1\n-> X25519 abc\n", PNV_E_SUB_ENCRYPTED},
        {"happ://crypt2/AAAA\nhapp://crypt/BBBB\n", PNV_E_SUB_HAPP},
        {"hello world", PNV_E_IMPORT_FORMAT},
        {"{\"outbounds\": [", PNV_E_IMPORT_FORMAT},
        {"proxies: [\n", PNV_E_IMPORT_FORMAT},
    };
    for (guint i = 0; i < G_N_ELEMENTS(cases); i++) {
        g_auto(PnvProblem) p = {0};
        g_autoptr(PnvSubscription) sub = parse(cases[i].body, NULL, NULL, &p);
        g_assert_null(sub);
        g_assert_cmpint(p.code, ==, cases[i].code);
    }
    {
        g_auto(PnvProblem) p = {0};
        g_autofree char *big = g_malloc0(PNV_SUB_MAX_SIZE + 2);
        memset(big, 'a', PNV_SUB_MAX_SIZE + 1);
        g_assert_null(parse(big, NULL, NULL, &p));
        g_assert_cmpint(p.code, ==, PNV_E_IMPORT_TOO_LARGE);
    }
}

static void test_never_taken(void)
{
    /* An AmneziaWG server for some subnets only; DNS in a config; a package not installed; the remark cleaned. */
    const char *const only_sb[] = {PNV_SERVICE_HYSTERIA2, NULL};
    g_autofree char *conf = g_strdup_printf(
        "{\"dns\": {\"servers\": [{\"address\": \"tcp://9.9.9.9\"}]}, \"outbounds\": [{\"type\": \"hysteria2\", \"tag\": "
        "\"a\\u202eb\\u0007c\", \"server\": \"h.example\", \"server_port\": 443, \"password\": \"x\"}, {\"type\": \"tuic\", "
        "\"tag\": \"t\", \"server\": \"h.example\", \"server_port\": 443, \"uuid\": \"%s\"}]}",
        "7f3a9c2e-4b1d-4e8f-9a6b-2c5d8e1f0a3b");
    g_auto(PnvProblem) p = {0};
    g_autoptr(PnvSubscription) sub = parse(conf, NULL, only_sb, &p);
    g_autofree char *s = NULL;

    g_assert_nonnull(sub);
    s = summary(sub);
    g_assert_cmpstr(s, ==, "+hysteria2:abc -not-installed:org.freedesktop.NetworkManager.pnv.tuic");
}

static void test_limit(void)
{
    GString *body = g_string_new(NULL);
    g_autoptr(PnvSubscription) sub = NULL;
    g_auto(PnvProblem) p = {0};

    for (guint i = 0; i < PNV_SUB_MAX_SERVERS + 10; i++)
        g_string_append_printf(body, "hy2://pw%u@h%u.example:443#s%u\n", i, i, i);
    sub = parse(body->str, NULL, NULL, &p);
    g_string_free(body, TRUE);
    g_assert_cmpuint(sub->servers->len, ==, PNV_SUB_MAX_SERVERS);
    g_assert_cmpuint(sub->skipped->len, ==, 10);
    g_assert_cmpint(g_array_index(sub->skipped, PnvSubSkipped, 0).reason, ==, PNV_SKIP_LIMIT);
    /* Same server, same identity; another password, another one. */
    {
        g_autoptr(PnvSubscription) a = parse("hy2://pw@h.example:443#one\nhy2://pw@h.example:443#two\nhy2://other@h.example:443#three",
                                             NULL, NULL, &p);
        const PnvSubServer *x = a->servers->pdata[0], *y = a->servers->pdata[1], *z = a->servers->pdata[2];
        g_assert_cmpstr(x->identity, ==, y->identity);
        g_assert_cmpstr(x->identity, !=, z->identity);
    }
}

int main(int argc, char **argv)
{
    g_test_init(&argc, &argv, NULL);
    g_assert_cmpint(argc, ==, 2);
    source = argv[1];
    lists = g_hash_table_new_full(g_str_hash, g_str_equal, NULL, (GDestroyNotify)pnv_list_free);
    g_test_add_func("/subscription/panels", test_panels);
    g_test_add_func("/subscription/headers", test_headers);
    g_test_add_func("/subscription/clash", test_clash);
    g_test_add_func("/subscription/refused", test_refused);
    g_test_add_func("/subscription/never-taken", test_never_taken);
    g_test_add_func("/subscription/limit", test_limit);
    return g_test_run();
}
