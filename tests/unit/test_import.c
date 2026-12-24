/* SPDX-License-Identifier: MIT */
/* The import parsers (6.6): the bench's links and .conf, the AmneziaWG rules, the unsupported features and the
 * attack vectors. Usage: test-import <source dir> */
#include <string.h>

#include "pnv-profile.h"

static const char *source;

#define KEY_A "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXphYmNkZWY="
#define KEY_B "MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDE="

/* The lists each daemon loads, from the source tree. */
static PnvList *lists_for(const char *service)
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
        /* vpn://: both services it may become; an editor passes its own lists only. */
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
        {PNV_SERVICE_VMESS, "extra/", "backends/sb/data/vmess-extra.list"},
        {PNV_SERVICE_VMESS, "tls-fingerprint/", "backends/sb/data/tls-fingerprint.list"},
    };
    PnvList *lists = pnv_list_new();
    for (guint i = 0; i < G_N_ELEMENTS(files); i++) {
        g_autofree char *path = g_build_filename(source, files[i].path, NULL);
        if (g_str_equal(files[i].service, service))
            g_assert_true(pnv_list_merge_file(lists, path, files[i].prefix, NULL));
    }
    return lists;
}

static gboolean in_groups(PnvCode code)
{
    return (code >= PNV_CODES_VALIDATOR_FIRST && code <= PNV_CODES_PARSER_LAST) ||
           (code >= PNV_CODES_VALIDATOR2_FIRST && code <= PNV_CODES_LAST);
}

static PnvImport *import(const char *text, PnvProblem *p)
{
    const char *service = pnv_import_service(text);
    g_autoptr(PnvList) lists = lists_for(service ? service : PNV_SERVICE_HYSTERIA2);
    PnvImport *result = pnv_import(text, NULL, lists, p);

    if (!result)
        g_assert_true(in_groups(p->code));
    for (guint i = 0; result && i < result->warnings->len; i++)
        g_assert_true(in_groups(g_array_index(result->warnings, PnvProblem, i).code));
    return result;
}

static PnvImport *import_ok(const char *text)
{
    g_auto(PnvProblem) p = {0};
    PnvImport *result = import(text, &p);
    if (!result)
        g_error("import failed: %s (%s)", pnv_code_name(p.code), p.key ? p.key : "");
    return result;
}

static void import_fails(const char *text, PnvCode code)
{
    g_auto(PnvProblem) p = {0};
    g_autoptr(PnvImport) result = import(text, &p);
    if (result)
        g_error("imported, expected %s: %.80s", pnv_code_name(code), text);
    if (p.code != code)
        g_error("expected %s, got %s (%s)", pnv_code_name(code), pnv_code_name(p.code), p.key ? p.key : "");
}

static char *read_data(const char *name)
{
    g_autofree char *path = g_build_filename(source, "tests/unit/data/import", name, NULL);
    char *text = NULL;
    g_assert_true(g_file_get_contents(path, &text, NULL, NULL));
    return text;
}

static const char *data(PnvImport *i, const char *key)
{
    return g_hash_table_lookup(i->data, key);
}

static const char *secret(PnvImport *i, const char *key)
{
    return g_hash_table_lookup(i->secrets, key);
}

/* The warnings as "code:key:position", in order. */
static char *warnings(PnvImport *i)
{
    GString *out = g_string_new(NULL);
    for (guint n = 0; n < i->warnings->len; n++) {
        const PnvProblem *w = &g_array_index(i->warnings, PnvProblem, n);
        g_string_append_printf(out, "%s%s:%s:%" G_GINT64_FORMAT, n ? " " : "", pnv_code_name(w->code),
                               w->key ? w->key : "", w->position);
    }
    return g_string_free(out, FALSE);
}

static void test_bench_hysteria2(void)
{
    g_autofree char *text = read_data("bench-hysteria2.txt"), *hop = read_data("bench-hysteria2-hop.txt");
    g_autoptr(PnvImport) i = import_ok(text), h = import_ok(hop);

    g_assert_cmpstr(i->service, ==, PNV_SERVICE_HYSTERIA2);
    g_assert_cmpstr(data(i, "server"), ==, "srv.stand.test");
    g_assert_cmpstr(data(i, "ports"), ==, "443");
    g_assert_cmpstr(data(i, "obfs"), ==, "salamander");
    g_assert_cmpstr(data(i, "tls-sni"), ==, "srv.stand.test");
    g_assert_cmpstr(data(i, "tls-insecure"), ==, "yes");
    g_assert_cmpstr(secret(i, "password"), ==, "4cfe6b51c9a1f0d2e7b38a6c5d4e3f21");
    g_assert_cmpstr(secret(i, "obfs-password"), ==, "79b63d51a9800c5338f711cff5890afa");
    g_assert_cmpuint(i->warnings->len, ==, 0);
    g_assert_cmpstr(data(h, "ports"), ==, "443,20000-20100");
    g_assert_cmpstr(data(h, "server"), ==, "198.51.100.1");
}

static void test_hysteria2_details(void)
{
    g_autoptr(PnvImport) plain = import_ok("hy2://secret@[2001:db8::1]?sni=a.example");
    g_autoptr(PnvImport) unknown = import_ok("hysteria2://x@h.example:443?upmbps=10&udp_fragment=true&fastopen=1");
    g_autofree char *w = warnings(unknown);

    /* The scheme's default port; an IPv6 host without its brackets. */
    g_assert_cmpstr(data(plain, "ports"), ==, "443");
    g_assert_cmpstr(data(plain, "server"), ==, "2001:db8::1");
    /* A parameter the allowlist names goes into extra, the others are dropped with a warning. */
    g_assert_cmpstr(data(unknown, "extra"), ==, "{\"udp_fragment\":\"true\"}");
    g_assert_cmpstr(w, ==, "dropped:upmbps:0 to-extra:udp_fragment:0 dropped:fastopen:0");
}

static void test_hysteria2_unsupported(void)
{
    import_fails("hysteria2://x@h.example:443?obfs=gecko&obfs-password=y", PNV_E_IMPORT_UNSUPPORTED);
    import_fails("hysteria2+realm://x@h.example:443", PNV_E_IMPORT_UNSUPPORTED);
    import_fails("hy2://x@h.example:443?pinSHA256=" "deadbeef", PNV_E_IMPORT_UNSUPPORTED);
    import_fails("hy2://x@h.example:443?ech=AEX", PNV_E_IMPORT_UNSUPPORTED);
    import_fails("hy2://x@h.example:443?obfs=xor", PNV_E_BAD_ENUM);
}

static void test_bench_vless(void)
{
    g_autofree char *text = read_data("bench-vless.txt");
    g_autoptr(PnvImport) i = import_ok(text);

    g_assert_cmpstr(i->service, ==, PNV_SERVICE_VLESS);
    g_assert_cmpstr(data(i, "server"), ==, "198.51.100.1");
    g_assert_cmpstr(data(i, "port"), ==, "443");
    g_assert_cmpstr(data(i, "encryption"), ==, "none");
    g_assert_cmpstr(data(i, "reality-pbk"), ==, "6lgzU9D_m5zHBBWGxPuMXCYjkmwrlbWLh4LyUOoOdXA");
    g_assert_cmpstr(data(i, "reality-spx"), ==, "/");
    g_assert_cmpstr(data(i, "xhttp-path"), ==, "/3042d8a111ff8f73");
    g_assert_cmpstr(data(i, "tls-fingerprint"), ==, "chrome");
    g_assert_cmpstr(secret(i, "uuid"), ==, "a3f1c2d4-5b6e-4f70-8a9b-0c1d2e3f4a59");
}

static void test_vless_details(void)
{
    const char *base = "vless://a3f1c2d4-5b6e-4f70-8a9b-0c1d2e3f4a59@198.51.100.1:443?type=xhttp&security=reality"
                       "&pbk=6lgzU9D_m5zHBBWGxPuMXCYjkmwrlbWLh4LyUOoOdXA&sni=www.stand.test";
    g_autofree char *dropped = g_strconcat(base, "&pcs=ab&vcn=x&allowInsecure=1&flow=xtls-rprx-vision", NULL);
    g_autofree char *extra = g_strconcat(base, "&extra=%7B%22xPaddingBytes%22%3A%22100-1000%22%7D", NULL);
    g_autofree char *bad_extra = g_strconcat(base, "&extra=%7B%22noSuchKey%22%3A1%7D", NULL);
    g_autofree char *path_extra = g_strconcat(base, "&extra=%7B%22path%22%3A%22%2Fetc%22%7D", NULL);
    g_autoptr(PnvImport) d = import_ok(dropped), e = import_ok(extra);
    g_autofree char *w = warnings(d);

    g_assert_cmpstr(w, ==, "dropped:pcs:0 dropped:vcn:0 dropped:allowInsecure:0 dropped:flow:0");
    g_assert_cmpstr(data(e, "xhttp-extra"), ==, "{\"xPaddingBytes\":\"100-1000\"}");
    import_fails(bad_extra, PNV_E_EXTRA_NOT_ALLOWED);
    import_fails(path_extra, PNV_E_EXTRA_FORBIDDEN);
    /* 10.8: Reality not over ws or httpupgrade, never neither; no other transport. */
    import_fails("vless://u@h.example:443?type=ws&security=reality", PNV_E_IMPORT_NOT_REALITY);
    import_fails("vless://u@h.example:443?type=httpupgrade&security=reality", PNV_E_IMPORT_NOT_REALITY);
    import_fails("vless://u@h.example:443?type=ws&security=none", PNV_E_IMPORT_NOT_REALITY);
    import_fails("vless://u@h.example:443?type=ws", PNV_E_IMPORT_NOT_REALITY);
    import_fails("vless://u@h.example:443?type=kcp&security=tls", PNV_E_IMPORT_NOT_REALITY);
    import_fails("vless://u@h.example:443?type=tcp&headerType=http&security=reality", PNV_E_IMPORT_UNSUPPORTED);
    /* TCP with Vision (9.10), as the panels write it; no type is TCP too; the XHTTP parameters are dropped. */
    {
        const char *vision = "vless://a3f1c2d4-5b6e-4f70-8a9b-0c1d2e3f4a59@198.51.100.1:443?type=tcp&security=reality"
                             "&encryption=none&flow=xtls-rprx-vision&headerType=none"
                             "&pbk=6lgzU9D_m5zHBBWGxPuMXCYjkmwrlbWLh4LyUOoOdXA&sni=www.stand.test&fp=chrome&path=%2F&host=x";
        g_autoptr(PnvImport) v = import_ok(vision);
        g_autoptr(PnvImport) n = import_ok("vless://a3f1c2d4-5b6e-4f70-8a9b-0c1d2e3f4a59@198.51.100.1:443?security=reality"
                                           "&pbk=6lgzU9D_m5zHBBWGxPuMXCYjkmwrlbWLh4LyUOoOdXA&sni=www.stand.test&flow=");
        g_autofree char *vw = warnings(v);

        g_assert_cmpstr(data(v, "transport"), ==, "raw");
        g_assert_cmpstr(data(v, "flow"), ==, "xtls-rprx-vision");
        g_assert_null(data(v, "xhttp-path"));
        g_assert_null(data(v, "xhttp-host"));
        g_assert_cmpstr(vw, ==, "dropped:path:0 dropped:host:0");
        g_assert_cmpstr(data(n, "transport"), ==, "raw");
        g_assert_null(data(n, "flow"));
    }
    /* TCP with TLS (0.6.1), with Vision as 3x-ui writes it. */
    {
        g_autoptr(PnvImport) t = import_ok("vless://a3f1c2d4-5b6e-4f70-8a9b-0c1d2e3f4a59@vl.stand.test:443?type=tcp"
                                           "&security=tls&encryption=none&flow=xtls-rprx-vision&sni=vl.stand.test"
                                           "&fp=chrome&alpn=h2%2Chttp%2F1.1#tcp-tls");
        g_assert_cmpstr(data(t, "transport"), ==, "raw");
        g_assert_cmpstr(data(t, "security"), ==, "tls");
        g_assert_cmpstr(data(t, "flow"), ==, "xtls-rprx-vision");
        g_assert_cmpstr(data(t, "tls-alpn"), ==, "h2,http/1.1");
        g_assert_null(t->warnings->len ? "warned" : NULL);
    }
    /* No secret: an export without secrets imports with the field empty. */
    {
        g_autofree char *no_uuid = g_strdup(base);
        memmove(strstr(no_uuid, "a3f1"), strstr(no_uuid, "198."), strlen(strstr(no_uuid, "198.")) + 1);
        g_autoptr(PnvImport) n = import_ok(no_uuid);
        g_assert_null(secret(n, "uuid"));
    }
}

/* 10.8: VLESS over TLS, and Reality or TLS over the transports xray marks deprecated but keeps, as panels write them;
 * a certificate not checked, or pinned, is refused. */
static void test_vless_transports(void)
{
#define ID "a3f1c2d4-5b6e-4f70-8a9b-0c1d2e3f4a59"
#define PBK "6lgzU9D_m5zHBBWGxPuMXCYjkmwrlbWLh4LyUOoOdXA"
#define PIN "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
    g_autoptr(PnvImport) ws = import_ok("vless://" ID "@ws.example.com:443?type=ws&security=tls&sni=ws.example.com"
                                        "&fp=chrome&alpn=http%2F1.1&path=%2Fvl&host=cdn.example.com&encryption=none#ws");
    g_autoptr(PnvImport) grpc = import_ok("vless://" ID "@198.51.100.1:443?type=grpc&security=reality&pbk=" PBK
                                          "&sid=6ba85179e30d4fc2&sni=www.stand.test&serviceName=pnv-grpc&mode=multi"
                                          "&authority=x&alpn=h2");
    g_autoptr(PnvImport) hu = import_ok("vless://" ID "@hu.example.com:8443?type=httpupgrade&security=tls"
                                        "&sni=hu.example.com&path=%2Fhu&host=hu.example.com&allowInsecure=0");
    g_autoptr(PnvImport) xh = import_ok("vless://" ID "@x.example.com:443?type=xhttp&security=tls&sni=x.example.com"
                                        "&path=%2Fxh&mode=packet-up");
    g_autofree char *gw = warnings(grpc), *hw = warnings(hu);

    g_assert_cmpstr(data(ws, "schema"), ==, "4");
    g_assert_cmpstr(data(ws, "transport"), ==, "ws");
    g_assert_cmpstr(data(ws, "security"), ==, "tls");
    g_assert_cmpstr(data(ws, "ws-path"), ==, "/vl");
    g_assert_cmpstr(data(ws, "ws-host"), ==, "cdn.example.com");
    g_assert_cmpstr(data(ws, "tls-alpn"), ==, "http/1.1");
    g_assert_null(data(ws, "xhttp-path"));
    g_assert_cmpstr(data(grpc, "transport"), ==, "grpc");
    g_assert_null(data(grpc, "security"));
    g_assert_cmpstr(data(grpc, "grpc-service"), ==, "pnv-grpc");
    g_assert_cmpstr(gw, ==, "dropped:mode:0 dropped:authority:0 dropped:alpn:0");
    g_assert_cmpstr(data(hu, "httpupgrade-path"), ==, "/hu");
    g_assert_cmpstr(hw, ==, "");
    g_assert_null(data(xh, "transport"));
    g_assert_cmpstr(data(xh, "security"), ==, "tls");
    g_assert_cmpstr(data(xh, "xhttp-mode"), ==, "packet-up");
    import_fails("vless://" ID "@ws.example.com:443?type=ws&security=tls&sni=ws.example.com&allowInsecure=1",
                 PNV_E_IMPORT_INSECURE);
    import_fails("vless://" ID "@ws.example.com:443?type=ws&security=tls&sni=ws.example.com&insecure=true",
                 PNV_E_IMPORT_INSECURE);
    import_fails("vless://" ID "@ws.example.com:443?type=ws&security=tls&sni=ws.example.com&pcs=" PIN "," PIN,
                 PNV_E_IMPORT_UNSUPPORTED);
    import_fails("vless://" ID "@ws.example.com:443?type=ws&security=tls&sni=ws.example.com&pcs=ab", PNV_E_BAD_LENGTH);
    {
        g_autoptr(PnvImport) pinned = import_ok("vless://" ID "@ws.example.com:443?type=ws&security=tls"
                                                "&sni=ws.example.com&pcs=" PIN);
        g_assert_cmpstr(data(pinned, "tls-pin-sha256"), ==, PIN);
    }
    import_fails("vless://" ID "@g.example.com:443?type=grpc&security=reality&pbk=" PBK "&sni=g.example.com"
                 "&serviceName=%2Fbad", PNV_E_BAD_GRPC_SERVICE);
#undef ID
#undef PBK
#undef PIN
}

/* vmess:// (10.10): v2rayN's base64 JSON. */
static char *vmess_link(const char *json)
{
    g_autofree char *b64 = g_base64_encode((const guchar *)json, strlen(json));
    return g_strconcat("vmess://", b64, NULL);
}

static void test_vmess(void)
{
#define VM "\"v\": \"2\", \"ps\": \"vm\", \"add\": \"vm.example.com\", \"port\": \"443\", " \
           "\"id\": \"2dd61d93-75d8-4da4-ac0e-6aece7eac365\", \"aid\": \"0\", \"scy\": \"auto\""
    g_autofree char *ws = vmess_link("{" VM ", \"net\": \"ws\", \"type\": \"none\", \"host\": \"cdn.example.com\", "
                                     "\"path\": \"/vm\", \"tls\": \"tls\", \"sni\": \"vm.example.com\", "
                                     "\"alpn\": \"http/1.1\", \"fp\": \"chrome\", \"allowInsecure\": true}");
    g_autofree char *tcp = vmess_link("{" VM ", \"net\": \"tcp\", \"type\": \"none\", \"tls\": \"\", \"sni\": \"x\"}");
    g_autofree char *grpc = vmess_link("{" VM ", \"net\": \"grpc\", \"type\": \"multi\", \"path\": \"pnv-grpc\", "
                                       "\"tls\": \"tls\"}");
    g_autofree char *aid = vmess_link("{" VM ", \"aid\": 2}");
    g_autofree char *kcp = vmess_link("{" VM ", \"net\": \"kcp\"}");
    g_autofree char *header = vmess_link("{" VM ", \"net\": \"tcp\", \"type\": \"http\"}");
    g_autofree char *none = vmess_link("{\"add\": \"vm.example.com\", \"port\": 443, \"id\": "
                                       "\"2dd61d93-75d8-4da4-ac0e-6aece7eac365\", \"scy\": \"none\"}");
    g_autofree char *reality = vmess_link("{" VM ", \"tls\": \"reality\"}");
    g_autoptr(PnvImport) w = import_ok(ws), t = import_ok(tcp), g = import_ok(grpc);
    g_autofree char *tw = warnings(t), *gw = warnings(g);

    g_assert_cmpstr(w->service, ==, PNV_SERVICE_VMESS);
    g_assert_cmpstr(data(w, "schema"), ==, "4");
    g_assert_cmpstr(data(w, "transport"), ==, "ws");
    g_assert_cmpstr(data(w, "ws-path"), ==, "/vm");
    g_assert_cmpstr(data(w, "ws-host"), ==, "cdn.example.com");
    g_assert_cmpstr(data(w, "security"), ==, "tls");
    g_assert_cmpstr(data(w, "tls-alpn"), ==, "http/1.1");
    g_assert_cmpstr(data(w, "tls-insecure"), ==, "yes");
    g_assert_cmpstr(data(w, "cipher"), ==, "auto");
    g_assert_cmpstr(secret(w, "uuid"), ==, "2dd61d93-75d8-4da4-ac0e-6aece7eac365");
    g_assert_null(data(t, "transport"));
    g_assert_null(data(t, "security"));
    g_assert_cmpstr(tw, ==, "dropped:sni:0");
    g_assert_cmpstr(data(g, "grpc-service"), ==, "pnv-grpc");
    g_assert_cmpstr(gw, ==, "dropped:type:0");
    import_fails(aid, PNV_E_IMPORT_UNSUPPORTED);
    import_fails(kcp, PNV_E_IMPORT_UNSUPPORTED);
    import_fails(header, PNV_E_IMPORT_UNSUPPORTED);
    import_fails(none, PNV_E_BAD_ENUM);
    import_fails(reality, PNV_E_IMPORT_UNSUPPORTED);
    import_fails("vmess://bm90IGpzb24=", PNV_E_BAD_JSON);
#undef VM
}

static void test_bench_amneziawg(void)
{
    g_autofree char *text = read_data("bench-amneziawg.conf");
    g_autoptr(PnvImport) i = import_ok(text);

    g_assert_cmpstr(i->service, ==, PNV_SERVICE_AMNEZIAWG);
    g_assert_cmpstr(data(i, "server"), ==, "198.51.100.1");
    g_assert_cmpstr(data(i, "port"), ==, "51820");
    g_assert_cmpstr(data(i, "address"), ==, "100.64.0.2/24");
    g_assert_cmpstr(data(i, "dns"), ==, "203.0.113.1");
    g_assert_cmpstr(data(i, "allowed-ips"), ==, "0.0.0.0/0");
    g_assert_cmpstr(data(i, "keepalive"), ==, "25");
    g_assert_cmpstr(data(i, "awg-jc"), ==, "4");
    g_assert_cmpstr(data(i, "awg-h1"), ==, "1100000000-1199999999");
    g_assert_cmpstr(data(i, "awg-i1"), ==, "<b 0xc2000000010840><r 32>");
    g_assert_cmpstr(secret(i, "private-key"), ==, KEY_B);
    g_assert_cmpstr(secret(i, "awg-headerprotectionkey"), ==, KEY_A);
    g_assert_cmpuint(i->warnings->len, ==, 0);
}

static void test_amneziawg_rules(void)
{
    g_autoptr(PnvImport) hooks = import_ok("[Interface]\nPrivateKey = " KEY_B "\nPostUp = iptables -A x\nTable = off\n"
                                           "Address = fd00::2/64, 10.8.0.2/24\nAddress = 10.8.0.3/24\n"
                                           "ListenPort = 51820\n[Peer]\nPublicKey = " KEY_A
                                           "\nEndpoint = [2001:db8::1]:51820\n"
                                           "AllowedIPs = 0.0.0.0/1, ::/0\nAllowedIPs = 128.0.0.0/1\n");
    g_autoptr(PnvImport) dns = import_ok("[Interface]\nAddress = 10.8.0.2\nDNS = 10.8.0.1, 2001:db8::1, corp.example\n"
                                         "[Peer]\nPublicKey = " KEY_A "\nEndpoint = h.example:51820\nAllowedIPs = 10.0.0.0/8\n");
    g_autoptr(PnvImport) no_dns = import_ok("[Interface]\nAddress = 10.8.0.2/32\n[Peer]\nPublicKey = " KEY_A
                                            "\nEndpoint = h.example:51820\nAllowedIPs = 0.0.0.0/0\n");
    g_autofree char *w = warnings(hooks), *wd = warnings(dns);

    /* IPv6 entries are kept since schema 2 (8.8): the first address of each family, both halves of each default. */
    g_assert_cmpstr(w, ==, "wg-quick:PostUp:0 wg-quick:Table:0 dropped:ListenPort:0 extra-address:Address:2");
    g_assert_cmpstr(data(hooks, "address"), ==, "10.8.0.2/24, fd00::2/64");
    g_assert_cmpstr(data(hooks, "allowed-ips"), ==, "0.0.0.0/0, ::/0");
    g_assert_cmpstr(data(hooks, "schema"), ==, "2");
    g_assert_cmpstr(data(hooks, "server"), ==, "2001:db8::1");
    g_assert_cmpstr(data(dns, "dns"), ==, "10.8.0.1, 2001:db8::1");
    g_assert_cmpstr(wd, ==, "dns-name:DNS:2");
    g_assert_null(data(no_dns, "schema"));
    g_assert_cmpstr(data(dns, "address"), ==, "10.8.0.2/32");
    g_assert_null(data(no_dns, "dns"));
    g_assert_cmpuint(g_hash_table_size(no_dns->secrets), ==, 0);
    {
        g_autoptr(PnvImport) six = import_ok("[Interface]\nAddress = 10.8.0.2/32, 2001:db8:64::2, fd00::3/64\n[Peer]\n"
                                             "PublicKey = " KEY_A "\nEndpoint = h.example:51820\nAllowedIPs = ::/1, 8000::/1\n");
        g_autofree char *ws = warnings(six);
        g_assert_cmpstr(data(six, "address"), ==, "10.8.0.2/32, 2001:db8:64::2/128");
        g_assert_cmpstr(data(six, "allowed-ips"), ==, "::/0");
        g_assert_cmpstr(ws, ==, "extra-address:Address:2");
    }
    /* The Ip4Config still needs an IPv4 address. */
    import_fails("[Interface]\nAddress = fd00::2/64\n[Peer]\nPublicKey = " KEY_A "\nEndpoint = h:1\nAllowedIPs = ::/0\n",
                 PNV_E_MISSING);
    import_fails("[Interface]\nAddress = 10.8.0.2/32\n[Peer]\nPublicKey = " KEY_A "\nEndpoint = h:1\nAllowedIPs = 0.0.0.0/0\n"
                 "[Peer]\nPublicKey = " KEY_B "\nEndpoint = g:1\nAllowedIPs = 10.0.0.0/8\n",
                 PNV_E_IMPORT_PEERS);
    import_fails("[Interface]\nAddress = 10.8.0.2/32\nJc = 70000\n[Peer]\nPublicKey = " KEY_A "\nEndpoint = h:1\n"
                 "AllowedIPs = 0.0.0.0/0\n",
                 PNV_E_OUT_OF_RANGE);
    import_fails("[Interface]\nPrivateKey = a\nPrivateKey = b\n", PNV_E_IMPORT_DUPLICATE);
    import_fails("[Interface]\nnot a key value line\n", PNV_E_IMPORT_BAD_LINE);
    import_fails("[Interface]\nAddress = 10.8.0.2/32\n[Weird]\n", PNV_E_IMPORT_BAD_LINE);
}

static void test_vectors(void)
{
    g_autofree char *huge = g_strnfill(PNV_IMPORT_MAX_SIZE + 1, 'a');
    g_autofree char *long_sni = g_strnfill(4000, 'a');
    g_autofree char *long_link = g_strconcat("hy2://x@h.example:443?sni=", long_sni, NULL);

    /* Newlines and control characters in values, encoded or not. */
    import_fails("hy2://x@h.example:443?sni=a%0Ab.example", PNV_E_CONTROL_CHAR);
    import_fails("hy2://pa%01ss@h.example:443", PNV_E_CONTROL_CHAR);
    import_fails("[Interface]\nAddress = 10.8.0.2/32\nI1 = <b 0x01>\x1b[31m\n[Peer]\nPublicKey = " KEY_A
                 "\nEndpoint = h:1\nAllowedIPs = 0.0.0.0/0\n",
                 PNV_E_CONTROL_CHAR);
    /* An '=' would read as another key in the awg config. */
    import_fails("[Interface]\nAddress = 10.8.0.2/32\nI1 = <b 0x01>=x\n[Peer]\nPublicKey = " KEY_A
                 "\nEndpoint = h:1\nAllowedIPs = 0.0.0.0/0\n",
                 PNV_E_BAD_CHAIN);
    /* An encoded NUL, broken encoding, truncated links. */
    import_fails("hy2://x@h.example:443?sni=a%00b", PNV_E_IMPORT_BAD_LINK);
    import_fails("hy2://x@h.example:443?sni=%zz", PNV_E_IMPORT_BAD_LINK);
    import_fails("hy2://", PNV_E_IMPORT_BAD_LINK);
    import_fails("hy2://x@", PNV_E_IMPORT_BAD_LINK);
    import_fails("vless://u@h.example?type=xhttp&security=reality", PNV_E_IMPORT_BAD_LINK);
    import_fails("hy2://x@h.example:443/some/path", PNV_E_IMPORT_BAD_LINK);
    import_fails("hy2://x@h.example:443?sni=a&sni=b", PNV_E_IMPORT_DUPLICATE);
    /* Paths in extra are refused (vless-details); a parameter named extra is just one the form lacks. */
    {
        g_autoptr(PnvImport) e = import_ok("hy2://x@h.example:443?extra=%7B%22path%22%3A1%7D");
        g_autofree char *w = warnings(e);
        g_assert_cmpstr(w, ==, "dropped:extra:0");
        g_assert_null(data(e, "extra"));
    }
    /* Sizes. */
    import_fails(huge, PNV_E_IMPORT_TOO_LARGE);
    import_fails(long_link, PNV_E_TOO_LONG);
    import_fails("hy2://x@h.example:443?sni=\xff", PNV_E_NOT_UTF8);
    /* Neither format. */
    import_fails("ssr://whatever", PNV_E_IMPORT_FORMAT);
    import_fails("", PNV_E_IMPORT_FORMAT);
    /* VMess (10.10): v2rayN's base64 JSON only. */
    g_assert_cmpstr(pnv_import_service("vmess://x@h:1"), ==, PNV_SERVICE_VMESS);
    import_fails("vmess://x@h:1", PNV_E_IMPORT_BAD_LINK);
}

static void test_codes_named(void)
{
    for (int c = PNV_CODES_PARSER_FIRST; c <= PNV_CODES_LAST; c = c == PNV_CODES_PARSER_LAST ? PNV_CODES_PARSER2_FIRST : c + 1) {
        g_autofree char *text = NULL;
        PnvProblem p = {c, (char *)"key", (char *)"detail", 1, 0, 2};
        g_assert_cmpstr(pnv_code_name(c), !=, "unknown-code");
        text = pnv_problem_describe(&p);
        g_assert_null(strstr(text, "problem"));
    }
}

#define TUIC_UUID "2dd61d93-75d8-4da4-ac0e-6aece7eac365"

/* tuic:// as v2rayN, Throne and Hiddify write it (8.17). */
static void test_tuic_links(void)
{
    g_autoptr(PnvImport) v2rayn = import_ok("tuic://" TUIC_UUID ":p%40ss@srv.example.com:443?congestion_control=bbr"
                                            "&alpn=h3&sni=srv.example.com&allow_insecure=0#v2rayN");
    g_autoptr(PnvImport) throne = import_ok("tuic://" TUIC_UUID ":pass@203.0.113.7:8443?udp_over_stream=1"
                                            "&zero_rtt_handshake=1&heartbeat=10s&congestion_control=cubic"
                                            "&max_concurrent_streams=64&foo=bar#throne");
    g_autoptr(PnvImport) hiddify = import_ok("tuic://" TUIC_UUID "@[2001:db8::1]:8443?insecure=1&alpn=h3,spdy/3.1"
                                             "&udp_relay_mode=quic");
    g_autofree char *wt = warnings(throne);

    g_assert_cmpstr(pnv_import_service("  tuic://x"), ==, PNV_SERVICE_TUIC);
    g_assert_cmpstr(secret(v2rayn, "uuid"), ==, TUIC_UUID);
    g_assert_cmpstr(secret(v2rayn, "password"), ==, "p@ss");
    g_assert_cmpstr(data(v2rayn, "congestion-control"), ==, "bbr");
    g_assert_cmpstr(data(v2rayn, "tls-insecure"), ==, "no");
    g_assert_cmpstr(data(v2rayn, "port"), ==, "443");
    g_assert_cmpstr(data(throne, "udp-relay-mode"), ==, "stream");
    g_assert_cmpstr(data(throne, "zero-rtt"), ==, "yes");
    g_assert_cmpstr(data(throne, "heartbeat"), ==, "10");
    g_assert_cmpstr(data(throne, "extra"), ==, "{\"max_concurrent_streams\":64}");
    g_assert_cmpstr(wt, ==, "to-extra:max_concurrent_streams:0 dropped:foo:0");
    g_assert_cmpstr(data(hiddify, "server"), ==, "2001:db8::1");
    g_assert_cmpstr(data(hiddify, "tls-insecure"), ==, "yes");
    g_assert_cmpstr(data(hiddify, "tls-alpn"), ==, "h3,spdy/3.1");
    g_assert_cmpstr(data(hiddify, "udp-relay-mode"), ==, "quic");
    g_assert_null(secret(hiddify, "password"));
    import_fails("tuic://sometoken@srv.example.com:443", PNV_E_IMPORT_UNSUPPORTED);
    import_fails("tuic://" TUIC_UUID ":p@srv.example.com:443?version=4", PNV_E_IMPORT_UNSUPPORTED);
    import_fails("tuic://" TUIC_UUID ":p@srv.example.com:443?udp_over_stream=1&udp_relay_mode=quic",
                 PNV_E_IMPORT_BAD_LINK);
    import_fails("tuic://" TUIC_UUID ":p@srv.example.com:443?ech=AAA", PNV_E_IMPORT_UNSUPPORTED);
    import_fails("tuic://" TUIC_UUID ":p@srv.example.com", PNV_E_IMPORT_BAD_LINK);
    import_fails("tuic://" TUIC_UUID ":p@srv.example.com:443?congestion_control=vegas", PNV_E_BAD_ENUM);
    import_fails("tuic://" TUIC_UUID ":p@srv.example.com:443?sni=a%0Ab", PNV_E_CONTROL_CHAR);
    import_fails("tuic://" TUIC_UUID ":p@srv.example.com:443?sni=a&sni=b", PNV_E_IMPORT_DUPLICATE);
}

/* anytls:// per anytls-go's scheme and as v2rayN and Throne write it (8.17). */
static void test_anytls_links(void)
{
    g_autoptr(PnvImport) spec = import_ok("anytls://pass@203.0.113.7/?sni=srv.example.com&insecure=1#spec");
    g_autoptr(PnvImport) ip_sni = import_ok("anytls://pass@srv.example.com:8443/?sni=203.0.113.7");
    g_autoptr(PnvImport) v2rayn = import_ok("anytls://pass@srv.example.com:443?security=tls&type=tcp&fp=firefox"
                                            "&alpn=h2,http/1.1&sni=srv.example.com#v2rayN");
    g_autoptr(PnvImport) xray_fp = import_ok("anytls://pass@srv.example.com:443?fp=hellochrome_131");
    g_autoptr(PnvImport) no_password = import_ok("anytls://srv.example.com:443");
    g_autoptr(PnvImport) throne = import_ok("anytls://pass@srv.example.com:443?idle_session_check_interval=30s"
                                            "&idle_session_timeout=60s&min_idle_session=2");
    g_autofree char *wx = warnings(xray_fp);

    g_assert_cmpstr(pnv_import_service("anytls://x"), ==, PNV_SERVICE_ANYTLS);
    g_assert_null(secret(no_password, "password"));
    g_assert_null(data(spec, "port")); /* 443, the scheme's default */
    g_assert_cmpstr(data(spec, "tls-sni"), ==, "srv.example.com");
    g_assert_cmpstr(data(spec, "tls-insecure"), ==, "yes");
    g_assert_cmpstr(secret(spec, "password"), ==, "pass");
    g_assert_null(data(ip_sni, "tls-sni"));
    g_assert_cmpstr(data(ip_sni, "extra"), ==, "{\"tls\":{\"disable_sni\":true}}");
    g_assert_cmpstr(data(v2rayn, "tls-fingerprint"), ==, "firefox");
    g_assert_cmpstr(data(v2rayn, "tls-alpn"), ==, "h2,http/1.1");
    g_assert_null(data(xray_fp, "tls-fingerprint"));
    g_assert_cmpstr(wx, ==, "dropped:fp:0");
    g_assert_cmpstr(data(throne, "extra"), ==,
                    "{\"idle_session_check_interval\":\"30s\",\"idle_session_timeout\":\"60s\",\"min_idle_session\":2}");
    import_fails("anytls://pass@srv.example.com:443?security=reality&pbk=abc&sid=01", PNV_E_IMPORT_UNSUPPORTED);
    import_fails("anytls://pass@srv.example.com:443?pbk=abc", PNV_E_IMPORT_UNSUPPORTED);
    import_fails("anytls://pass@srv.example.com:443?insecure=maybe", PNV_E_BAD_BOOL);
    import_fails("anytls://pass@srv.example.com:99999", PNV_E_BAD_PORT);
}

/* vpn:// (8.18): the fixtures of tests/tools/amnezia_link.py, which follows amnezia-client's export code. */
static PnvImport *amnezia_ok(const char *name)
{
    g_autofree char *file = g_build_filename("amnezia", name, NULL);
    g_autofree char *text = read_data(file);
    return import_ok(text);
}

static void amnezia_fails(const char *name, PnvCode code)
{
    g_autofree char *file = g_build_filename("amnezia", name, NULL);
    g_autofree char *text = read_data(file);
    import_fails(text, code);
}

#define AMNEZIA_CLIENT "lI/mA/YdwDa1xZbcCf484/PTDckPAkyF88gtssyrZ50="
#define AMNEZIA_SERVER "s+rNM0M7MbUlI1EDLJs+ei56p3ONXezfDdbGJoCFPAY="
#define AMNEZIA_PSK "Iz7fpYyEhHcS6RFXJTOQfcRnccKvAizqB2a0ItRPMeU="
#define AMNEZIA_HPK "6z6sC7aJ8rLzDgm5I3yMFx/hpp5LIyl8WOW3MfkC7pc="

static void test_amnezia_awg(void)
{
    g_autoptr(PnvImport) v31 = amnezia_ok("awg-3.1.txt");
    g_autoptr(PnvImport) v15 = amnezia_ok("awg-1.5.txt");
    g_autoptr(PnvImport) v2 = amnezia_ok("awg-2.txt");
    g_autoptr(PnvImport) plain = amnezia_ok("awg-uncompressed.txt");
    g_autoptr(PnvImport) json = amnezia_ok("awg-json.txt");
    g_autoptr(PnvImport) six = amnezia_ok("awg-ipv6.txt");
    g_autofree char *w = warnings(v31);

    g_assert_cmpstr(pnv_import_service(" vpn://x"), ==, PNV_IMPORT_AMNEZIA);
    g_assert_cmpstr(pnv_import_service("{\"containers\": []}"), ==, PNV_IMPORT_AMNEZIA);
    g_assert_cmpstr(pnv_import_service("{\"outbounds\": []}"), ==, PNV_IMPORT_JSON);
    g_assert_cmpstr(v31->service, ==, PNV_SERVICE_AMNEZIAWG);
    g_assert_cmpstr(w, ==, "");
    g_assert_cmpstr(data(v31, "server"), ==, "203.0.113.10");
    g_assert_cmpstr(data(v31, "port"), ==, "41234");
    g_assert_cmpstr(data(v31, "address"), ==, "10.8.1.2/32");
    /* From dns1 and dns2: the config text keeps $PRIMARY_DNS. */
    g_assert_cmpstr(data(v31, "dns"), ==, "1.1.1.1, 1.0.0.1");
    g_assert_cmpstr(data(v31, "mtu"), ==, "1376");
    g_assert_cmpstr(data(v31, "allowed-ips"), ==, "0.0.0.0/0, ::/0");
    g_assert_cmpstr(data(v31, "peer-public-key"), ==, AMNEZIA_SERVER);
    g_assert_cmpstr(data(v31, "keepalive"), ==, "25-35");
    g_assert_cmpstr(data(v31, "schema"), ==, "2");
    g_assert_cmpstr(data(v31, "awg-rekeyaftertime"), ==, "100-120");
    g_assert_cmpstr(data(v31, "awg-disablecookies"), ==, "on");
    g_assert_cmpstr(data(v31, "awg-s4"), ==, "12");
    g_assert_cmpstr(secret(v31, "private-key"), ==, AMNEZIA_CLIENT);
    g_assert_cmpstr(secret(v31, "preshared-key"), ==, AMNEZIA_PSK);
    g_assert_cmpstr(secret(v31, "awg-headerprotectionkey"), ==, AMNEZIA_HPK);
    g_assert_cmpstr(data(v15, "keepalive"), ==, "25");
    g_assert_cmpstr(data(v15, "awg-i1"), ==, "<b 0xf6ab3267fa><c><b 0xf6ab><t><r 10><wt 10>");
    g_assert_cmpstr(data(v15, "awg-h4"), ==, "1873923482");
    g_assert_cmpstr(data(v2, "awg-h1"), ==, "100000-100100");
    g_assert_cmpstr(data(v2, "awg-s3"), ==, "20");
    g_assert_null(data(v2, "awg-i1"));
    g_assert_cmpstr(data(plain, "awg-h1"), ==, "100000-100100");
    g_assert_cmpstr(data(json, "awg-i1"), ==, data(v15, "awg-i1"));
    g_assert_cmpstr(data(six, "server"), ==, "2001:db8::10");
    g_assert_cmpstr(data(six, "dns"), ==, "2001:db8::53, 1.1.1.1");
}

static void test_amnezia_containers(void)
{
    g_autofree char *both = read_data("amnezia/awg-and-xray.txt");
    g_autoptr(PnvList) lists = lists_for(PNV_IMPORT_AMNEZIA);
    g_auto(PnvProblem) p = {0};
    /* defaultContainer is the Xray one; the AmneziaWG editor takes its own, with a note on the other. */
    g_autoptr(PnvImport) any = amnezia_ok("awg-and-xray.txt");
    g_autoptr(PnvImport) awg = pnv_import(both, PNV_SERVICE_AMNEZIAWG, lists, NULL);
    g_autoptr(PnvImport) vless = pnv_import(both, PNV_SERVICE_VLESS, lists, NULL);
    g_autoptr(PnvImport) hy2 = pnv_import(both, PNV_SERVICE_HYSTERIA2, lists, &p);
    g_autofree char *wa = warnings(awg);
    g_autofree char *w = warnings(any);
    /* Only the config text, as a third-party .conf could leave it; DNS from dns1. */
    g_autoptr(PnvImport) text = import_ok(
        "{\"dns1\": \"9.9.9.9\", \"containers\": [{\"container\": \"amnezia-awg\", \"awg\": {\"last_config\": "
        "\"{\\\"config\\\": \\\"[Interface]\\\\nAddress = 10.8.1.2/32\\\\nDNS = $PRIMARY_DNS, $SECONDARY_DNS\\\\n"
        "PrivateKey = " KEY_A "\\\\n[Peer]\\\\nPublicKey = " KEY_B "\\\\nAllowedIPs = 0.0.0.0/0\\\\n"
        "Endpoint = h.example:51820\\\\n\\\"}\"}}]}");

    g_assert_cmpstr(any->service, ==, PNV_SERVICE_VLESS);
    g_assert_cmpstr(strrchr(w, ' ') ? strrchr(w, ' ') + 1 : w, ==, "container-skipped::0");
    g_assert_cmpstr(awg->service, ==, PNV_SERVICE_AMNEZIAWG);
    g_assert_cmpstr(wa, ==, "container-skipped::0");
    g_assert_cmpstr(vless->service, ==, PNV_SERVICE_VLESS);
    g_assert_null(hy2);
    g_assert_cmpint(p.code, ==, PNV_E_IMPORT_OTHER_SERVICE);
    g_assert_cmpstr(p.detail, ==, PNV_SERVICE_VLESS);
    g_assert_cmpstr(data(text, "dns"), ==, "9.9.9.9");
    g_assert_cmpstr(data(text, "server"), ==, "h.example");
    amnezia_fails("unsupported.txt", PNV_E_IMPORT_NO_CONTAINER);
}

static void test_amnezia_refused(void)
{
    g_autofree char *nul = g_strconcat("vpn://", "AAAAAHsA", NULL); /* uncompressed "\0\0\0\0{\0" */
    g_auto(PnvProblem) p = {0};
    g_autoptr(PnvImport) none = NULL;
    g_autofree char *names = read_data("amnezia/unsupported.txt");

    amnezia_fails("format-version-2.txt", PNV_E_IMPORT_FORMAT_VERSION);
    amnezia_fails("bomb.txt", PNV_E_IMPORT_TOO_LARGE);
    amnezia_fails("truncated.txt", PNV_E_IMPORT_BAD_LINK);
    amnezia_fails("deep.txt", PNV_E_JSON_TOO_DEEP);
    amnezia_fails("deep-last-config.txt", PNV_E_JSON_TOO_DEEP);
    import_fails("vpn://", PNV_E_IMPORT_BAD_LINK);
    import_fails("vpn://abc!", PNV_E_IMPORT_BAD_LINK);
    import_fails("vpn://a", PNV_E_IMPORT_BAD_LINK);
    import_fails("vpn://aGVsbG8", PNV_E_BAD_JSON);  /* "hello" */
    import_fails("vpn://WzFd", PNV_E_IMPORT_BACKUP);    /* "[1]": several servers */
    import_fails("vpn://Ingi", PNV_E_JSON_NOT_OBJECT);  /* "\"x\"" */
    import_fails(nul, PNV_E_CONTROL_CHAR);
    /* zlib's header, then garbage. */
    import_fails("vpn://AAAAEHjaAAAAAAAAAA", PNV_E_IMPORT_BAD_LINK);
    import_fails("{\"containers\": [], \"format_version\": \"1\"}", PNV_E_BAD_NUMBER);
    import_fails("{\"containers\": \"x\"}", PNV_E_IMPORT_NO_CONTAINER);
    /* A value that would add a .conf line or cut one short is refused, not cut. */
    import_fails("{\"containers\": [{\"container\": \"amnezia-awg\", \"awg\": {\"last_config\": \"{\\\"client_ip\\\": "
                 "\\\"10.8.1.2\\\\nPostUp = x\\\", \\\"client_priv_key\\\": \\\"" KEY_A "\\\"}\"}}]}",
                 PNV_E_CONTROL_CHAR);
    import_fails("{\"containers\": [{\"container\": \"amnezia-awg\", \"awg\": {\"last_config\": \"{\\\"client_ip\\\": "
                 "\\\"10.8.1.2 # x\\\", \\\"client_priv_key\\\": \\\"" KEY_A "\\\"}\"}}]}",
                 PNV_E_IMPORT_BAD_LINK);
    import_fails("{\"containers\": [{\"container\": \"amnezia-awg\", \"awg\": {\"last_config\": 1}}]}",
                 PNV_E_JSON_NOT_OBJECT);
    none = pnv_import(names, NULL, NULL, &p);
    g_assert_null(none);
    g_assert_cmpstr(p.detail, ==, "amnezia-openvpn, amnezia-wireguard");
}

#define AMNEZIA_PBK "ewLQhFr5mxm1W_UpCo-3eK3PTsKeRDCSOWPbzKHEl_Y"

/* 8.19: amnezia-xray, Reality over XHTTP or, from 9.10, TCP; what is not in the form goes through the allowlists or
 * is dropped. */
static void test_amnezia_xray(void)
{
    g_autoptr(PnvImport) x = amnezia_ok("xray.txt");
    g_autoptr(PnvImport) flat = amnezia_ok("xray-flat.txt");
    g_autoptr(PnvImport) legacy = amnezia_ok("xray-legacy.txt");
    g_autofree char *w = warnings(x);

    g_assert_cmpstr(x->service, ==, PNV_SERVICE_VLESS);
    g_assert_cmpstr(data(x, "server"), ==, "203.0.113.10");
    g_assert_cmpstr(data(x, "port"), ==, "443");
    g_assert_cmpstr(secret(x, "uuid"), ==, TUIC_UUID);
    g_assert_cmpstr(data(x, "encryption"), ==, "none");
    g_assert_cmpstr(data(x, "tls-sni"), ==, "www.example.com");
    g_assert_cmpstr(data(x, "reality-pbk"), ==, AMNEZIA_PBK);
    g_assert_cmpstr(data(x, "reality-sid"), ==, "6ba85179e30d4fc2");
    g_assert_null(data(x, "reality-spx"));
    g_assert_cmpstr(data(x, "tls-fingerprint"), ==, "firefox");
    g_assert_cmpstr(data(x, "xhttp-host"), ==, "www.example.com");
    g_assert_cmpstr(data(x, "xhttp-path"), ==, "/xhttp");
    g_assert_cmpstr(data(x, "xhttp-mode"), ==, "auto");
    g_assert_cmpstr(data(x, "dns"), ==, "1.1.1.1, 1.0.0.1");
    g_assert_nonnull(strstr(data(x, "xhttp-extra"), "\"xPaddingBytes\":\"100-1000\""));
    g_assert_nonnull(strstr(data(x, "xhttp-extra"), "\"hMaxReusableSecs\":\"1800-3000\""));
    g_assert_null(strstr(data(x, "xhttp-extra"), "scStreamUpServerSecs"));
    /* A server-side setting. */
    g_assert_cmpstr(w, ==, "dropped:scStreamUpServerSecs:0");
    g_assert_null(data(x, "extra"));
    g_assert_cmpstr(data(flat, "server"), ==, "203.0.113.10");
    g_assert_cmpstr(secret(flat, "uuid"), ==, TUIC_UUID);
    g_assert_cmpstr(data(legacy, "reality-pbk"), ==, AMNEZIA_PBK);
    /* AmneziaVPN's default Xray container: TCP with Reality and Vision (9.10). */
    {
        g_autoptr(PnvImport) tcp = amnezia_ok("xray-tcp.txt");
        g_assert_cmpstr(data(tcp, "transport"), ==, "raw");
        g_assert_null(data(tcp, "xhttp-path"));
    }
}

/* 8.19: what would hand over a server, or needs Amnezia's gateway, is refused by name. */
static void test_amnezia_access(void)
{
    g_autofree char *full = read_data("amnezia/full-access.txt");
    g_autoptr(PnvList) lists = lists_for(PNV_IMPORT_AMNEZIA);
    g_auto(PnvProblem) p = {0};
    g_autoptr(PnvImport) none = pnv_import(full, NULL, lists, &p);
    g_autofree char *text = pnv_problem_describe(&p);

    g_assert_null(none);
    g_assert_cmpint(p.code, ==, PNV_E_IMPORT_FULL_ACCESS);
    g_assert_null(p.key);
    g_assert_null(p.detail);
    g_assert_null(strstr(text, "made-up"));
    g_assert_null(strstr(text, "root"));
    amnezia_fails("full-access-no-client.txt", PNV_E_IMPORT_FULL_ACCESS);
    amnezia_fails("api-key.txt", PNV_E_IMPORT_API_KEY);
    amnezia_fails("backup.txt", PNV_E_IMPORT_BACKUP);
    amnezia_fails("servers.txt", PNV_E_IMPORT_BACKUP);
    import_fails("{\"api_key\": \"x\"}", PNV_E_IMPORT_API_KEY);
    import_fails("{\"userName\": \"root\", \"containers\": []}", PNV_E_IMPORT_FULL_ACCESS);
}

/* Client JSON (8.20): the fixtures in data/import/client, each imported with its editor's service and lists. */
static PnvImport *client(const char *name, const char *service, PnvProblem *p)
{
    g_autofree char *file = g_build_filename("client", name, NULL);
    g_autofree char *text = read_data(file);
    g_autoptr(PnvList) lists = lists_for(service);
    PnvImport *result = pnv_import(text, service, lists, p);

    if (!result)
        g_assert_true(in_groups(p->code));
    return result;
}

static PnvImport *client_ok(const char *name, const char *service)
{
    g_auto(PnvProblem) p = {0};
    PnvImport *result = client(name, service, &p);
    if (!result)
        g_error("%s: %s (%s %s)", name, pnv_code_name(p.code), p.key ? p.key : "", p.detail ? p.detail : "");
    return result;
}

static void client_fails(const char *name, const char *service, PnvCode code)
{
    g_auto(PnvProblem) p = {0};
    g_autoptr(PnvImport) result = client(name, service, &p);
    if (result || p.code != code)
        g_error("%s: expected %s, got %s", name, pnv_code_name(code), result ? "ok" : pnv_code_name(p.code));
}

static void test_client_xray(void)
{
    g_autoptr(PnvImport) x = client_ok("xray-reality-xhttp.json", PNV_SERVICE_VLESS);
    g_autoptr(PnvImport) first = client_ok("xray-direct-first.json", PNV_SERVICE_VLESS);
    g_autofree char *wx = warnings(x), *wf = warnings(first);

    g_assert_cmpstr(x->service, ==, PNV_SERVICE_VLESS);
    g_assert_cmpstr(data(x, "server"), ==, "203.0.113.10");
    g_assert_cmpstr(data(x, "port"), ==, "443");
    g_assert_cmpstr(secret(x, "uuid"), ==, TUIC_UUID);
    g_assert_cmpstr(data(x, "tls-sni"), ==, "www.example.com");
    g_assert_cmpstr(data(x, "tls-fingerprint"), ==, "chrome");
    g_assert_cmpstr(data(x, "reality-spx"), ==, "/");
    g_assert_cmpstr(data(x, "xhttp-path"), ==, "/xhttp");
    g_assert_cmpstr(data(x, "xhttp-extra"), ==, "{\"xPaddingBytes\":\"100-1000\",\"noGRPCHeader\":true}");
    /* DoH is not an address the profile can hold. */
    g_assert_cmpstr(data(x, "dns"), ==, "1.1.1.1, 8.8.8.8");
    g_assert_cmpstr(wx, ==, "dropped:dns:0 routing-not-imported::0");
    /* freedom first: the proxy is the first VLESS outbound; the other one is listed. */
    g_assert_cmpstr(data(first, "server"), ==, "203.0.113.10");
    g_assert_cmpstr(wf, ==, "outbound-skipped::0 dropped:dns:0 routing-not-imported::0");
    client_fails("xray-dialer-proxy.json", PNV_SERVICE_VLESS, PNV_E_IMPORT_CHAIN);
    /* VMess (10.10): over TCP without TLS. */
    {
        g_autoptr(PnvImport) vm = client_ok("xray-vmess.json", PNV_SERVICE_VMESS);
        g_assert_cmpstr(data(vm, "server"), ==, "203.0.113.10");
        g_assert_null(data(vm, "security"));
        g_assert_cmpstr(secret(vm, "uuid"), ==, "2dd61d93-75d8-4da4-ac0e-6aece7eac365");
    }
    client_fails("xray-vmess.json", PNV_SERVICE_VLESS, PNV_E_IMPORT_OTHER_SERVICE);
    /* Xray 26.12's flat settings, VMess and Trojan alike. */
    {
        g_autoptr(PnvImport) vm = client_ok("xray-vmess-flat.json", PNV_SERVICE_VMESS);
        g_autoptr(PnvImport) tr = client_ok("xray-trojan-flat.json", PNV_SERVICE_TROJAN);
        g_assert_cmpstr(data(vm, "server"), ==, "203.0.113.10");
        g_assert_cmpstr(secret(vm, "uuid"), ==, "2dd61d93-75d8-4da4-ac0e-6aece7eac365");
        g_assert_cmpstr(data(tr, "server"), ==, "203.0.113.10");
        g_assert_cmpstr(data(tr, "port"), ==, "443");
        g_assert_cmpstr(secret(tr, "password"), ==, "Tr0jan-pass");
    }
    /* TCP with Vision (9.10). */
    {
        g_autoptr(PnvImport) v = client_ok("xray-vision.json", PNV_SERVICE_VLESS);
        g_assert_cmpstr(data(v, "transport"), ==, "raw");
        g_assert_cmpstr(data(v, "flow"), ==, "xtls-rprx-vision");
        g_assert_cmpstr(data(v, "reality-sid"), ==, "6ba85179e30d4fc2");
        g_assert_null(data(v, "xhttp-path"));
    }
    /* TCP with TLS and Vision (0.6.1). */
    {
        g_autoptr(PnvImport) t = client_ok("xray-tcp-tls.json", PNV_SERVICE_VLESS);
        g_assert_cmpstr(data(t, "transport"), ==, "raw");
        g_assert_cmpstr(data(t, "security"), ==, "tls");
        g_assert_cmpstr(data(t, "flow"), ==, "xtls-rprx-vision");
        g_assert_cmpstr(data(t, "tls-sni"), ==, "vl.example.com");
    }
    /* The legacy mux as what it did, and Xray 26.12's settings.multiplex as it is, which wins (0.6.2); schema 8. */
    {
        g_autoptr(PnvImport) m = client_ok("xray-vision-mux.json", PNV_SERVICE_VLESS);
        g_autoptr(PnvImport) n = client_ok("xray-multiplex.json", PNV_SERVICE_VLESS);
        g_autofree char *wm = warnings(m), *wn = warnings(n);

        g_assert_cmpstr(data(m, "extra"), ==,
                        "{\"settings\":{\"multiplex\":{\"maxInnerConns\":128,\"xudpMaxInnerConns\":16,"
                        "\"xudpProxyUDP443\":\"skip\"}}}");
        g_assert_cmpstr(data(m, "schema"), ==, "8");
        g_assert_nonnull(strstr(wm, "dropped:mux.xudp_path:0"));
        g_assert_cmpstr(data(n, "extra"), ==,
                        "{\"settings\":{\"multiplex\":{\"maxInnerConns\":8,\"xudpMaxInnerConns\":16,"
                        "\"maxReuseTimes\":512}}}");
        g_assert_nonnull(strstr(wn, "dropped:settings.multiplex.seed:0"));
    }
    client_fails("xray-reality-xhttp.json", PNV_SERVICE_TUIC, PNV_E_IMPORT_OTHER_SERVICE);
}

static void test_client_singbox(void)
{
    g_autoptr(PnvImport) hy2 = client_ok("sb-hysteria2.json", PNV_SERVICE_HYSTERIA2);
    g_autoptr(PnvImport) tuic = client_ok("sb-tuic.json", PNV_SERVICE_TUIC);
    g_autoptr(PnvImport) anytls = client_ok("sb-anytls.json", PNV_SERVICE_ANYTLS);
    g_autoptr(PnvImport) stls = client_ok("sb-shadowtls.json", PNV_SERVICE_SHADOWTLS);
    g_autoptr(PnvImport) selected = client_ok("sb-selector.json", PNV_SERVICE_TUIC);
    g_autoptr(PnvImport) vless = client_ok("sb-vless.json", PNV_SERVICE_VLESS);
    /* TLS without a transport is TCP with TLS (0.6.1). */
    g_autoptr(PnvImport) tcp_tls = client_ok("sb-vless-tls.json", PNV_SERVICE_VLESS);
    g_assert_cmpstr(data(tcp_tls, "transport"), ==, "raw");
    g_assert_cmpstr(data(tcp_tls, "security"), ==, "tls");
    g_assert_cmpstr(data(tcp_tls, "flow"), ==, "xtls-rprx-vision");
    g_autofree char *wh = warnings(hy2), *ws = warnings(selected), *wst = warnings(stls);

    g_assert_cmpstr(data(hy2, "ports"), ==, "20000-20100,443");
    g_assert_cmpstr(data(hy2, "hop-interval"), ==, "30");
    g_assert_cmpstr(data(hy2, "up-mbps"), ==, "50");
    g_assert_cmpstr(data(hy2, "obfs"), ==, "salamander");
    g_assert_cmpstr(secret(hy2, "obfs-password"), ==, "obfs-pass");
    g_assert_cmpstr(secret(hy2, "password"), ==, "hy2-pass");
    g_assert_cmpstr(data(hy2, "tls-sni"), ==, "srv.example.com");
    g_assert_cmpstr(data(hy2, "tls-alpn"), ==, "h3");
    g_assert_cmpstr(data(hy2, "tls-insecure"), ==, "yes");
    g_assert_cmpstr(data(hy2, "extra"), ==, "{\"tls\":{\"min_version\":\"1.3\"}}");
    g_assert_cmpstr(data(hy2, "dns"), ==, "1.1.1.1, 9.9.9.9");
    g_assert_cmpstr(wh, ==, "dropped:brutal_debug:0 dropped:dns:0 routing-not-imported::0");
    g_assert_cmpstr(data(tuic, "port"), ==, "8443");
    g_assert_cmpstr(secret(tuic, "uuid"), ==, TUIC_UUID);
    g_assert_cmpstr(data(tuic, "udp-relay-mode"), ==, "stream");
    g_assert_cmpstr(data(tuic, "heartbeat"), ==, "10");
    g_assert_null(data(tuic, "zero-rtt"));
    g_assert_cmpstr(data(tuic, "extra"), ==, "{\"max_concurrent_streams\":64}");
    g_assert_cmpstr(data(anytls, "tls-fingerprint"), ==, "firefox");
    g_assert_cmpstr(data(anytls, "extra"), ==,
                    "{\"tls\":{\"disable_sni\":false},\"idle_session_check_interval\":\"30s\",\"min_idle_session\":2}");
    g_assert_cmpstr(stls->service, ==, PNV_SERVICE_SHADOWTLS);
    g_assert_cmpstr(data(stls, "ss-method"), ==, "2022-blake3-aes-128-gcm");
    g_assert_cmpstr(secret(stls, "ss-password"), ==, "AAECAwQFBgcICQoLDA0ODw==");
    g_assert_cmpstr(secret(stls, "password"), ==, "stls-pass");
    g_assert_cmpstr(data(stls, "shadowtls-version"), ==, "3");
    g_assert_cmpstr(data(stls, "tls-sni"), ==, "www.microsoft.com");
    g_assert_cmpstr(data(stls, "tls-fingerprint"), ==, "chrome");
    g_assert_cmpstr(wst, ==, "dropped:dns:0 routing-not-imported::0");
    /* The selector's default; the other servers are listed. */
    g_assert_cmpstr(selected->service, ==, PNV_SERVICE_TUIC);
    /* sing-box VLESS without a transport is TCP (9.10). */
    g_assert_cmpstr(data(vless, "transport"), ==, "raw");
    g_assert_cmpstr(data(vless, "reality-pbk"), ==, "Z84J2IelR9ch3k8VtlVhhs5ycBUlXA7wHBWcBrjqnAw");
    g_assert_cmpstr(data(vless, "tls-sni"), ==, "srv.example.com");
    g_assert_cmpstr(secret(vless, "uuid"), ==, "2dd61d93-75d8-4da4-ac0e-6aece7eac365");
    g_assert_null(data(vless, "flow"));
    g_assert_cmpstr(ws, ==, "outbound-skipped::0 outbound-skipped::0 dropped:dns:0 routing-not-imported::0");
}

static void test_client_refused(void)
{
    g_auto(PnvProblem) p = {0};
    g_autoptr(PnvImport) none = client("sb-chain.json", PNV_SERVICE_HYSTERIA2, &p);

    g_assert_cmpstr(p.detail, ==, "tuic");
    client_fails("sb-urltest.json", PNV_SERVICE_HYSTERIA2, PNV_E_IMPORT_SEVERAL);
    /* Reality over WebSocket, which xray does not have (10.8). */
    client_fails("sb-vless-ws.json", PNV_SERVICE_VLESS, PNV_E_IMPORT_NOT_REALITY);
    /* VMess (10.10), its padding into extra. */
    {
        g_autoptr(PnvImport) vm = client_ok("sb-vmess.json", PNV_SERVICE_VMESS);
        g_assert_cmpstr(data(vm, "transport"), ==, "ws");
        g_assert_cmpstr(data(vm, "ws-host"), ==, "cdn.example.com");
        g_assert_cmpstr(data(vm, "security"), ==, "tls");
        g_assert_cmpstr(data(vm, "extra"), ==, "{\"global_padding\":true}");
    }
    client_fails("sb-chain.json", PNV_SERVICE_HYSTERIA2, PNV_E_IMPORT_CHAIN);
    client_fails("sb-cycle.json", PNV_SERVICE_HYSTERIA2, PNV_E_IMPORT_CHAIN);
    client_fails("sb-shadowtls-vmess.json", PNV_SERVICE_SHADOWTLS, PNV_E_IMPORT_UNSUPPORTED);
    /* Shadowsocks alone is a service of its own since 9.16b. */
    client_fails("sb-shadowsocks.json", PNV_SERVICE_SHADOWTLS, PNV_E_IMPORT_OTHER_SERVICE);
    client_fails("sb-tuic.json", PNV_SERVICE_HYSTERIA2, PNV_E_IMPORT_OTHER_SERVICE);
    /* Found by fuzz-import-amnezia (8.19): a member named "" overran the path split. */
    {
        g_autoptr(PnvImport) empty = import_ok(
            "{\"outbounds\": [{\"protocol\": \"vless\", \"settings\": {\"address\": \"203.0.113.10\", \"port\": 443}, "
            "\"streamSettings\": {\"network\": \"xhttp\", \"security\": \"reality\", \"realitySettings\": "
            "{\"serverName\": \"www.example.com\", \"publicKey\": \"Z84J2IelR9ch3k8VtlVhhs5ycBUlXA7wHBWcBrjqnAw\", \"\": 1}, "
            "\"xhttpSettings\": {\"\": 1, \"a..b\": 2}, \"sockopt\": {\"\": 3}}}]}");
        g_autofree char *w = warnings(empty);
        g_assert_cmpstr(w, ==, "dropped:streamSettings.realitySettings.:0 dropped::0 dropped:a..b:0 "
                               "dropped:streamSettings.sockopt.:0");
    }
    import_fails("{\"outbounds\": []}", PNV_E_MISSING);
    import_fails("{\"outbounds\": [{\"type\": \"direct\"}]}", PNV_E_MISSING);
    import_fails("{\"outbounds\": [{\"type\": \"hysteria2\", \"tag\": \"a\"}], \"route\": {\"final\": \"b\"}}", PNV_E_MISSING);
    import_fails("{\"outbounds\": [{\"type\": \"selector\", \"tag\": \"s\", \"outbounds\": [\"x\"]}]}", PNV_E_MISSING);
    import_fails("{\"outbounds\": [{\"type\": \"hysteria2\", \"server_ports\": [1]}]}", PNV_E_BAD_PORTS);
    /* A provider's routing is said not to come along (9.15). */
    {
        g_autoptr(PnvImport) sb = import_ok(
            "{\"outbounds\": [{\"type\": \"hysteria2\", \"tag\": \"p\", \"server\": \"h.example\", "
            "\"server_port\": 443, \"password\": \"x\"}, {\"type\": \"direct\", \"tag\": \"d\"}], "
            "\"route\": {\"rules\": [{\"domain_suffix\": [\"ru\"], \"outbound\": \"d\"}], \"final\": \"p\"}}");
        g_autoptr(PnvImport) xray = import_ok(
            "{\"outbounds\": [{\"protocol\": \"vless\", \"settings\": {\"address\": \"203.0.113.10\", \"port\": 443, "
            "\"id\": \"3c2b9a7e-5f1d-4e8a-9b6c-0d7e8f9a1b2c\"}, \"streamSettings\": {\"network\": \"raw\", "
            "\"security\": \"reality\", \"realitySettings\": {\"serverName\": \"www.example.com\", "
            "\"publicKey\": \"Z84J2IelR9ch3k8VtlVhhs5ycBUlXA7wHBWcBrjqnAw\"}}}], "
            "\"routing\": {\"rules\": [{\"type\": \"field\", \"domain\": [\"geosite:ru\"], \"outboundTag\": \"d\"}]}}");
        g_autofree char *sw = warnings(sb), *xw = warnings(xray);
        g_assert_nonnull(strstr(sw, "routing-not-imported"));
        g_assert_nonnull(strstr(xw, "routing-not-imported"));
    }
}

/* An address as the sni, as panels write for a self-signed server: no SNI, never a refused tls-sni (0.6.1). */
static void test_sni_address(void)
{
    g_autoptr(PnvImport) hy2 = import_ok("hy2://secret@203.0.113.7:443?sni=203.0.113.7&insecure=1&udp_fragment=true");
    g_autoptr(PnvImport) tuic = import_ok("tuic://" TUIC_UUID ":pass@203.0.113.7:8443?sni=2001:db8::7&alpn=h3");

    g_assert_null(data(hy2, "tls-sni"));
    g_assert_cmpstr(data(hy2, "extra"), ==, "{\"tls\":{\"disable_sni\":true},\"udp_fragment\":\"true\"}");
    g_assert_null(data(tuic, "tls-sni"));
    g_assert_cmpstr(data(tuic, "extra"), ==, "{\"tls\":{\"disable_sni\":true}}");
}

/* trojan:// as Marzban, Remnawave, 3x-ui and Hiddify write it (9.16a). */
static void test_trojan_links(void)
{
    g_autoptr(PnvImport) ws = import_ok("trojan://Tr0jan%40pass@h.example:2083?security=tls&type=ws&path=%2Ftrojan&host=cdn.example"
                                        "&sni=h.example&fp=chrome&alpn=h2%2Chttp%2F1.1&headerType=none#name");
    g_autoptr(PnvImport) reality = import_ok("trojan://pw@h.example:443?security=reality&type=tcp&sni=www.example.com&fp=chrome"
                                             "&pbk=6lgzU9D_m5zHBBWGxPuMXCYjkmwrlbWLh4LyUOoOdXA&sid=b229853aa7dfca4f&spx=%2F");
    g_autoptr(PnvImport) grpc = import_ok("trojan://pw@h.example:443?type=grpc&serviceName=tun&authority=&security=tls&sni=h.example");
    g_autofree char *wr = warnings(reality);

    g_assert_cmpstr(ws->service, ==, PNV_SERVICE_TROJAN);
    g_assert_cmpstr(secret(ws, "password"), ==, "Tr0jan@pass");
    g_assert_cmpstr(data(ws, "transport"), ==, "ws");
    g_assert_cmpstr(data(ws, "ws-path"), ==, "/trojan");
    g_assert_cmpstr(data(ws, "ws-host"), ==, "cdn.example");
    g_assert_cmpstr(data(ws, "tls-alpn"), ==, "h2,http/1.1");
    g_assert_cmpstr(data(ws, "schema"), ==, "3");
    g_assert_null(data(reality, "transport"));
    g_assert_cmpstr(data(reality, "reality-pbk"), ==, "6lgzU9D_m5zHBBWGxPuMXCYjkmwrlbWLh4LyUOoOdXA");
    g_assert_cmpstr(wr, ==, "dropped:spx:0");
    g_assert_cmpstr(data(grpc, "grpc-service"), ==, "tun");
    import_fails("trojan://pw@h.example:443?type=h2", PNV_E_IMPORT_UNSUPPORTED);
    import_fails("trojan://pw@h.example:443?security=none", PNV_E_IMPORT_UNSUPPORTED);
    import_fails("trojan://pw@h.example:443?type=ws&path=nopath", PNV_E_BAD_PATH);
}

/* ss:// as the panels write it (9.16b): base64 userinfo, plain 2022 userinfo, the old all-base64 form; plugins refused. */
static void test_shadowsocks_links(void)
{
    g_autoptr(PnvImport) aead = import_ok("ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpTc1Bhc3M=@h.example:1080#name");
    g_autoptr(PnvImport) plain = import_ok("ss://2022-blake3-aes-128-gcm:MTIzNDU2Nzg5MDEyMzQ1Ng%3D%3D@h.example:8388?type=tcp");
    g_autoptr(PnvImport) legacy = import_ok("ss://YWVzLTI1Ni1nY206cGFzc0BoLmV4YW1wbGU6ODM4OA#old");
    g_autoptr(PnvList) ss_lists = lists_for(PNV_SERVICE_SHADOWSOCKS);
    g_auto(PnvProblem) jp = {0};
    /* A configuration's service shows only once parsed: an editor passes its own lists. */
    g_autoptr(PnvImport) json = pnv_import("{\"outbounds\": [{\"type\": \"shadowsocks\", \"server\": \"h.example\", "
                                           "\"server_port\": 8388, \"method\": \"aes-128-gcm\", \"password\": \"p\", "
                                           "\"udp_over_tcp\": true}]}",
                                           PNV_SERVICE_SHADOWSOCKS, ss_lists, &jp);

    g_assert_cmpstr(aead->service, ==, PNV_SERVICE_SHADOWSOCKS);
    g_assert_cmpstr(data(aead, "ss-method"), ==, "chacha20-ietf-poly1305");
    g_assert_cmpstr(secret(aead, "password"), ==, "SsPass");
    g_assert_cmpstr(secret(plain, "password"), ==, "MTIzNDU2Nzg5MDEyMzQ1Ng==");
    g_assert_cmpstr(data(legacy, "server"), ==, "h.example");
    g_assert_cmpstr(data(legacy, "ss-method"), ==, "aes-256-gcm");
    g_assert_nonnull(json);
    g_assert_cmpstr(data(json, "udp-over-tcp"), ==, "yes");
    import_fails("ss://YWVzLTEyOC1nY206cA@h.example:8388?plugin=obfs-local%3Bobfs%3Dhttp", PNV_E_IMPORT_UNSUPPORTED);
    import_fails("ss://2022-blake3-aes-128-gcm:short@h.example:8388", PNV_E_BAD_LENGTH);
    import_fails("ss://rc4-md5:p@h.example:8388", PNV_E_BAD_ENUM);
}

int main(int argc, char **argv)
{
    g_test_init(&argc, &argv, NULL);
    g_assert_cmpint(argc, ==, 2);
    source = argv[1];
    g_test_add_func("/import/bench-hysteria2", test_bench_hysteria2);
    g_test_add_func("/import/hysteria2-details", test_hysteria2_details);
    g_test_add_func("/import/hysteria2-unsupported", test_hysteria2_unsupported);
    g_test_add_func("/import/sni-address", test_sni_address);
    g_test_add_func("/import/bench-vless", test_bench_vless);
    g_test_add_func("/import/vless-details", test_vless_details);
    g_test_add_func("/import/vless-transports", test_vless_transports);
    g_test_add_func("/import/vmess", test_vmess);
    g_test_add_func("/import/bench-amneziawg", test_bench_amneziawg);
    g_test_add_func("/import/amneziawg-rules", test_amneziawg_rules);
    g_test_add_func("/import/vectors", test_vectors);
    g_test_add_func("/import/tuic-links", test_tuic_links);
    g_test_add_func("/import/amnezia-awg", test_amnezia_awg);
    g_test_add_func("/import/amnezia-containers", test_amnezia_containers);
    g_test_add_func("/import/amnezia-refused", test_amnezia_refused);
    g_test_add_func("/import/amnezia-xray", test_amnezia_xray);
    g_test_add_func("/import/amnezia-access", test_amnezia_access);
    g_test_add_func("/import/client-xray", test_client_xray);
    g_test_add_func("/import/client-singbox", test_client_singbox);
    g_test_add_func("/import/client-refused", test_client_refused);
    g_test_add_func("/import/anytls-links", test_anytls_links);
    g_test_add_func("/import/trojan-links", test_trojan_links);
    g_test_add_func("/import/shadowsocks-links", test_shadowsocks_links);
    g_test_add_func("/import/codes-named", test_codes_named);
    return g_test_run();
}
