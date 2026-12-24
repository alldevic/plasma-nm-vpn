/* SPDX-License-Identifier: MIT */
/* Export (6.8): for each format, importing (6.6) the export gives back every field the format carries, with and
 * without secrets; what it cannot carry is reported. Usage: test-export <source dir> */
#include <string.h>

#include "pnv-profile.h"

static const char *source;

#define KEY_A "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXphYmNkZWY="
#define KEY_B "MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDE="
#define UUID "a3f1c2d4-5b6e-4f70-8a9b-0c1d2e3f4a59"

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
        {PNV_SERVICE_TUIC, "extra/", "backends/sb/data/tuic-extra.list"},
        {PNV_SERVICE_TUIC, "congestion-control/", "backends/sb/data/tuic-congestion-control.list"},
        {PNV_SERVICE_TUIC, "udp-relay-mode/", "backends/sb/data/tuic-udp-relay-mode.list"},
        {PNV_SERVICE_ANYTLS, "extra/", "backends/sb/data/anytls-extra.list"},
        {PNV_SERVICE_ANYTLS, "tls-fingerprint/", "backends/sb/data/tls-fingerprint.list"},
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

static GHashTable *table(const char *const *pairs)
{
    GHashTable *t = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
    for (; pairs[0]; pairs += 2)
        g_hash_table_insert(t, g_strdup(pairs[0]), g_strdup(pairs[1]));
    return t;
}

static void clear_warning(gpointer w)
{
    pnv_problem_clear(w);
}

static char *names(GArray *warnings)
{
    GString *out = g_string_new(NULL);
    for (guint i = 0; i < warnings->len; i++) {
        const PnvProblem *w = &g_array_index(warnings, PnvProblem, i);
        g_assert_true(w->code >= PNV_CODES_EXPORT_FIRST && w->code <= PNV_CODES_EXPORT_LAST);
        g_string_append_printf(out, "%s%s:%s", i ? " " : "", pnv_code_name(w->code), w->key);
    }
    return g_string_free(out, FALSE);
}

/* Export, import, and compare the carried keys; returns the export warnings. */
static char *round_trip(const char *service, const char *const *data_pairs, const char *const *secret_pairs,
                        gboolean with_secrets, const char *const *carried, char **text_out)
{
    g_autoptr(GHashTable) data = table(data_pairs), secrets = table(secret_pairs);
    g_autoptr(PnvList) lists = lists_for(service);
    g_autoptr(GArray) warnings = g_array_new(FALSE, TRUE, sizeof(PnvProblem));
    g_auto(PnvProblem) p = {0};
    g_autofree char *text = NULL;
    g_autoptr(PnvImport) back = NULL;

    g_array_set_clear_func(warnings, clear_warning);
    text = pnv_export(service, data, with_secrets ? secrets : NULL, lists, warnings);
    g_assert_nonnull(text);
    back = pnv_import(text, NULL, lists, &p);
    if (!back)
        g_error("re-import of %s failed: %s (%s)", text, pnv_code_name(p.code), p.key ? p.key : "");
    g_assert_cmpstr(back->service, ==, service);
    for (guint i = 0; carried[i]; i++)
        g_assert_cmpstr(g_hash_table_lookup(back->data, carried[i]), ==, g_hash_table_lookup(data, carried[i]));
    if (with_secrets) {
        GHashTableIter it;
        gpointer key, value;
        g_hash_table_iter_init(&it, secrets);
        while (g_hash_table_iter_next(&it, &key, &value))
            g_assert_cmpstr(g_hash_table_lookup(back->secrets, key), ==, value);
    } else {
        g_assert_cmpuint(g_hash_table_size(back->secrets), ==, 0);
    }
    if (text_out)
        *text_out = g_steal_pointer(&text);
    return names(warnings);
}

static void test_hysteria2(void)
{
    const char *const data[] = {"schema", "1", "server", "srv.stand.test", "ports", "443,20000-20100",
                                "obfs", "salamander", "tls-sni", "sni.example", "tls-insecure", "yes",
                                "tls-alpn", "h3", "hop-interval", "30", "kill-switch", "yes", "allow-lan", "yes",
                                "dns", "203.0.113.1", "password-flags", "0", NULL};
    const char *const secrets[] = {"password", "p@ss/w:rd&x=1", "obfs-password", "o b+s", NULL};
    const char *const carried[] = {"server", "ports", "obfs", "tls-sni", "tls-insecure", NULL};
    g_autofree char *text = NULL, *plain = NULL;
    g_autofree char *lost = round_trip(PNV_SERVICE_HYSTERIA2, data, secrets, TRUE, carried, &text);
    g_autofree char *lost2 = round_trip(PNV_SERVICE_HYSTERIA2, data, secrets, FALSE, carried, &plain);

    g_assert_cmpstr(lost, ==, "export-lost:dns export-lost:hop-interval export-lost:kill-switch export-lost:tls-alpn");
    g_assert_cmpstr(lost2, ==, lost);
    g_assert_null(strstr(plain, "p%40ss") );
    g_assert_null(strstr(plain, "obfs-password"));
}

static void test_ipv6_server(void)
{
    const char *const data[] = {"server", "2001:db8::1", "ports", "443", NULL};
    const char *const none[] = {NULL};
    const char *const carried[] = {"server", "ports", NULL};
    g_autofree char *text = NULL;
    g_autofree char *lost = round_trip(PNV_SERVICE_HYSTERIA2, data, none, TRUE, carried, &text);
    g_assert_nonnull(strstr(text, "[2001:db8::1]:443"));
}

static void test_vless(void)
{
    g_autofree char *golden_path = g_build_filename(source, "tests/golden/xray-26.12.22/mlkem.json", NULL);
    g_autofree char *golden = NULL, *mlkem = NULL, *text = NULL, *plain = NULL;
    const char *start;

    g_assert_true(g_file_get_contents(golden_path, &golden, NULL, NULL));
    start = strstr(golden, "mlkem768x25519plus.");
    mlkem = g_strndup(start, strchr(start, '"') - start);
    {
        const char *const data[] = {"server", "198.51.100.1", "port", "443", "encryption", mlkem,
                                    "reality-pbk", "6lgzU9D_m5zHBBWGxPuMXCYjkmwrlbWLh4LyUOoOdXA",
                                    "reality-sid", "b229853aa7dfca4f", "reality-spx", "/s&p=x",
                                    "tls-fingerprint", "firefox", "tls-sni", "www.stand.test",
                                    "xhttp-path", "/3042d8a1?q=1", "xhttp-host", "cdn.stand.test",
                                    "xhttp-mode", "packet-up", "xhttp-extra", "{\"xPaddingBytes\":\"100-1000\"}",
                                    "extra", "{\"mux\":{\"enabled\":false}}", "allow-lan", "no", "mtu", "1400",
                                    "uuid-flags", "1", NULL};
        const char *const secrets[] = {"uuid", UUID, NULL};
        const char *const carried[] = {"server", "port", "encryption", "reality-pbk", "reality-sid", "reality-spx",
                                       "tls-fingerprint", "tls-sni", "xhttp-path", "xhttp-host", "xhttp-mode",
                                       "xhttp-extra", NULL};
        g_autofree char *lost = round_trip(PNV_SERVICE_VLESS, data, secrets, TRUE, carried, &text);
        g_autofree char *lost2 = round_trip(PNV_SERVICE_VLESS, data, secrets, FALSE, carried, &plain);

        g_assert_cmpstr(lost, ==, "export-lost:allow-lan export-lost:extra export-lost:mtu");
        g_assert_cmpstr(lost2, ==, lost);
        g_assert_nonnull(strstr(text, mlkem));
        g_assert_null(strstr(plain, UUID));
    }
}

/* TCP with Vision (9.10): type=tcp and the flow, no XHTTP fields. */
static void test_vless_vision(void)
{
    const char *const data[] = {"server", "198.51.100.1", "port", "443", "schema", "3", "transport", "raw",
                                "flow", "xtls-rprx-vision", "reality-pbk", "6lgzU9D_m5zHBBWGxPuMXCYjkmwrlbWLh4LyUOoOdXA",
                                "tls-sni", "www.stand.test", NULL};
    const char *const secrets[] = {"uuid", UUID, NULL};
    const char *const carried[] = {"server", "port", "transport", "flow", "reality-pbk", "tls-sni", NULL};
    g_autofree char *text = NULL;
    g_autofree char *lost = round_trip(PNV_SERVICE_VLESS, data, secrets, TRUE, carried, &text);

    g_assert_cmpstr(lost, ==, "");
    g_assert_nonnull(strstr(text, "type=tcp&security=reality&encryption=none&flow=xtls-rprx-vision"));
    g_assert_null(strstr(text, "path="));
}

/* TCP with TLS and Vision (0.6.1): type=tcp, security=tls and the flow; the link imports back. */
static void test_vless_tcp_tls(void)
{
    const char *const data[] = {"server", "vl.example.com", "port", "443", "schema", "7", "transport", "raw",
                                "security", "tls", "flow", "xtls-rprx-vision", "tls-sni", "vl.example.com",
                                "tls-alpn", "h2,http/1.1", NULL};
    const char *const secrets[] = {"uuid", UUID, NULL};
    const char *const carried[] = {"server", "port", "transport", "security", "flow", "tls-sni", "tls-alpn", NULL};
    g_autofree char *text = NULL;
    g_autofree char *lost = round_trip(PNV_SERVICE_VLESS, data, secrets, TRUE, carried, &text);

    g_assert_cmpstr(lost, ==, "");
    g_assert_nonnull(strstr(text, "type=tcp&security=tls&encryption=none&flow=xtls-rprx-vision"));
}

/* 10.8: TLS and the transports' own fields, and none of another transport's. */
static void test_vless_transports(void)
{
    const char *const ws[] = {"server", "ws.example.com", "port", "443", "schema", "4", "transport", "ws",
                              "security", "tls", "tls-sni", "ws.example.com", "tls-alpn", "http/1.1",
                              "ws-path", "/vl", "ws-host", "cdn.example.com", "tls-pin-sha256",
                              "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", NULL};
    const char *const grpc[] = {"server", "198.51.100.1", "port", "443", "schema", "4", "transport", "grpc",
                                "reality-pbk", "6lgzU9D_m5zHBBWGxPuMXCYjkmwrlbWLh4LyUOoOdXA", "tls-sni",
                                "www.stand.test", "grpc-service", "pnv-grpc", NULL};
    const char *const hu[] = {"server", "hu.example.com", "port", "8443", "schema", "4", "transport", "httpupgrade",
                              "security", "tls", "tls-sni", "hu.example.com", "httpupgrade-path", "/hu", NULL};
    const char *const secrets[] = {"uuid", UUID, NULL};
    const char *const ws_carried[] = {"server", "port", "transport", "security", "tls-sni", "tls-alpn", "ws-path",
                                      "ws-host", "tls-pin-sha256", NULL};
    const char *const grpc_carried[] = {"server", "port", "transport", "reality-pbk", "tls-sni", "grpc-service", NULL};
    const char *const hu_carried[] = {"server", "port", "transport", "security", "tls-sni", "httpupgrade-path", NULL};
    g_autofree char *a = NULL, *b = NULL, *c = NULL;
    g_autofree char *lost_a = round_trip(PNV_SERVICE_VLESS, ws, secrets, TRUE, ws_carried, &a);
    g_autofree char *lost_b = round_trip(PNV_SERVICE_VLESS, grpc, secrets, TRUE, grpc_carried, &b);
    g_autofree char *lost_c = round_trip(PNV_SERVICE_VLESS, hu, secrets, TRUE, hu_carried, &c);

    g_assert_cmpstr(lost_a, ==, "");
    g_assert_cmpstr(lost_b, ==, "");
    g_assert_cmpstr(lost_c, ==, "");
    g_assert_nonnull(strstr(a, "type=ws&security=tls&encryption=none&sni=ws.example.com&alpn=http%2F1.1&pcs="
                                "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08&path=%2Fvl"
                                "&host=cdn.example.com"));
    g_assert_nonnull(strstr(b, "type=grpc&security=reality&"));
    g_assert_nonnull(strstr(b, "&serviceName=pnv-grpc"));
    g_assert_nonnull(strstr(c, "type=httpupgrade&security=tls&"));
    g_assert_null(strstr(c, "serviceName"));
}

/* vmess:// (10.10): v2rayN's base64 JSON round-trips. */
static void test_vmess(void)
{
    const char *const ws[] = {"server", "vm.example.com", "port", "443", "schema", "4", "cipher", "chacha20-poly1305",
                              "security", "tls", "tls-sni", "vm.example.com", "tls-alpn", "http/1.1",
                              "tls-insecure", "yes", "tls-fingerprint", "firefox", "transport", "ws",
                              "ws-path", "/vm", "ws-host", "cdn.example.com", NULL};
    const char *const grpc[] = {"server", "198.51.100.1", "port", "8443", "schema", "4", "transport", "grpc",
                                "grpc-service", "pnv-grpc", "allow-lan", "no", NULL};
    const char *const secrets[] = {"uuid", UUID, NULL};
    const char *const ws_carried[] = {"server", "port", "cipher", "security", "tls-sni", "tls-alpn", "tls-insecure",
                                      "tls-fingerprint", "transport", "ws-path", "ws-host", NULL};
    const char *const grpc_carried[] = {"server", "port", "transport", "grpc-service", NULL};
    g_autofree char *a = NULL, *b = NULL, *plain = NULL;
    g_autofree char *lost_a = round_trip(PNV_SERVICE_VMESS, ws, secrets, TRUE, ws_carried, &a);
    g_autofree char *lost_b = round_trip(PNV_SERVICE_VMESS, grpc, secrets, TRUE, grpc_carried, &b);
    g_autofree char *lost_c = round_trip(PNV_SERVICE_VMESS, grpc, secrets, FALSE, grpc_carried, &plain);

    g_assert_cmpstr(lost_a, ==, "");
    g_assert_cmpstr(lost_b, ==, "export-lost:allow-lan");
    g_assert_true(g_str_has_prefix(a, "vmess://"));
    g_assert_null(strstr(plain, UUID));
    (void)lost_c;
}

static void test_amneziawg(void)
{
    const char *const data[] = {"server", "198.51.100.1", "port", "51820", "address", "100.64.0.2/24",
                                "dns", "203.0.113.1, 1.1.1.1", "mtu", "1420", "peer-public-key", KEY_A,
                                "allowed-ips", "0.0.0.0/0", "keepalive", "25", "awg-jc", "4",
                                "awg-h1", "1100000000-1199999999", "awg-i1", "<b 0xc2000000010840><r 32>",
                                "kill-switch", "yes", "allow-lan", "no", "private-key-flags", "0",
                                "preshared-key-flags", "4", NULL};
    const char *const secrets[] = {"private-key", KEY_B, "awg-headerprotectionkey", KEY_A, NULL};
    const char *const carried[] = {"server", "port", "address", "dns", "mtu", "peer-public-key", "allowed-ips",
                                   "keepalive", "awg-jc", "awg-h1", "awg-i1", NULL};
    g_autofree char *text = NULL, *plain = NULL;
    g_autofree char *lost = round_trip(PNV_SERVICE_AMNEZIAWG, data, secrets, TRUE, carried, &text);
    g_autofree char *lost2 = round_trip(PNV_SERVICE_AMNEZIAWG, data, secrets, FALSE, carried, &plain);

    g_assert_cmpstr(lost, ==, "export-lost:allow-lan export-lost:kill-switch");
    g_assert_nonnull(strstr(text, "Jc = 4\n"));
    g_assert_null(strstr(plain, "PrivateKey"));
    g_assert_null(strstr(plain, "HeaderProtectionKey"));
    g_assert_null(strstr(text, "PresharedKey"));
    /* No dns, no DNS line: the import leaves dns empty. */
    {
        const char *const bare[] = {"server", "h.example", "port", "51820", "address", "10.8.0.2/32",
                                    "peer-public-key", KEY_A, "allowed-ips", "10.0.0.0/8", NULL};
        const char *const none[] = {NULL};
        const char *const kept[] = {"dns", NULL};
        g_autofree char *conf = NULL;
        g_autofree char *l = round_trip(PNV_SERVICE_AMNEZIAWG, bare, none, TRUE, kept, &conf);
        g_assert_null(strstr(conf, "DNS"));
    }
}

/* Schema 2 (8.8): the IPv6 entries of a .conf come back; a link has no place for ipv6. */
static void test_ipv6_fields(void)
{
    const char *const conf_data[] = {"schema", "2", "server", "198.51.100.1", "port", "51820",
                                     "address", "100.64.0.2/24, 2001:db8:64::2/128", "dns", "203.0.113.1, 2001:db8:113::1",
                                     "peer-public-key", KEY_A, "allowed-ips", "0.0.0.0/0, ::/0", NULL};
    const char *const conf_secrets[] = {"private-key", KEY_B, NULL};
    const char *const conf_carried[] = {"server", "port", "address", "dns", "peer-public-key", "allowed-ips", NULL};
    const char *const link_data[] = {"schema", "2", "server", "srv.stand.test", "ports", "443", "ipv6", "yes", NULL};
    const char *const link_secrets[] = {"password", "pw", NULL};
    const char *const link_carried[] = {"server", "ports", NULL};
    g_autofree char *conf = NULL, *link = NULL;
    g_autofree char *conf_lost = round_trip(PNV_SERVICE_AMNEZIAWG, conf_data, conf_secrets, TRUE, conf_carried, &conf);
    g_autofree char *link_lost = round_trip(PNV_SERVICE_HYSTERIA2, link_data, link_secrets, TRUE, link_carried, &link);

    g_assert_cmpstr(conf_lost, ==, "");
    g_assert_nonnull(strstr(conf, "AllowedIPs = 0.0.0.0/0, ::/0\n"));
    g_assert_cmpstr(link_lost, ==, "export-lost:ipv6");
}

static void test_asked_secrets(void)
{
    const char *const data_pairs[] = {"server", "h.example", "ports", "443", "password-flags", "2",
                                      "obfs", "salamander", "obfs-password-flags", "4", NULL};
    const char *const none[] = {NULL};
    g_autoptr(GHashTable) data = table(data_pairs), secrets = table(none);
    g_autoptr(GArray) warnings = g_array_new(FALSE, TRUE, sizeof(PnvProblem));
    g_autofree char *text = NULL, *w = NULL;

    g_array_set_clear_func(warnings, clear_warning);
    text = pnv_export(PNV_SERVICE_HYSTERIA2, data, secrets, NULL, warnings);
    w = names(warnings);
    /* Asked every time: reported; not required and empty: simply left out. */
    g_assert_cmpstr(w, ==, "export-no-secret:password");
    g_assert_null(pnv_export("org.example.unknown", data, NULL, NULL, NULL));
}

/* The mode and the lists are the user's: no link format carries them (9.15). */
static void test_routing_lost(void)
{
    const char *const data_pairs[] = {"server", "h.example", "ports", "443", "schema", "3", "routing", "except-ru",
                                      "direct-subnets", "5.255.255.0/24", "routing-lists", "Банки", NULL};
    const char *const secret_pairs[] = {"password", "x", NULL};
    g_autoptr(GHashTable) data = table(data_pairs), secrets = table(secret_pairs);
    g_autoptr(GArray) warnings = g_array_new(FALSE, TRUE, sizeof(PnvProblem));
    g_autofree char *text = NULL, *w = NULL;

    g_array_set_clear_func(warnings, clear_warning);
    text = pnv_export(PNV_SERVICE_HYSTERIA2, data, secrets, NULL, warnings);
    w = names(warnings);
    g_assert_nonnull(text);
    g_assert_nonnull(strstr(w, "export-lost:routing"));
    g_assert_nonnull(strstr(w, "export-lost:direct-subnets"));
}

static void test_tuic(void)
{
    static const char *const data[] = {"server", "2001:db8::1", "port", "8443", "tls-sni", "srv.example.com",
                                       "tls-alpn", "h3", "tls-insecure", "yes", "congestion-control", "bbr",
                                       "udp-relay-mode", "stream", "zero-rtt", "yes", "heartbeat", "10",
                                       "kill-switch", "yes", "ipv6", "yes", "schema", "2", "password-flags", "0",
                                       "uuid-flags", "0", NULL};
    static const char *const quic[] = {"server", "srv.example.com", "port", "443", "udp-relay-mode", "quic",
                                       "password-flags", "0", "uuid-flags", "0", NULL};
    static const char *const secrets[] = {"uuid", "2dd61d93-75d8-4da4-ac0e-6aece7eac365", "password", "p@ss:w/rd",
                                          NULL};
    static const char *const carried[] = {"server", "port", "tls-sni", "tls-alpn", "tls-insecure", "congestion-control",
                                          "udp-relay-mode", "zero-rtt", "heartbeat", NULL};
    g_autofree char *text = NULL, *plain = NULL, *q = NULL;
    g_autofree char *lost = round_trip(PNV_SERVICE_TUIC, data, secrets, TRUE, carried, &text);
    g_autofree char *lost2 = round_trip(PNV_SERVICE_TUIC, data, secrets, FALSE, carried, &plain);
    g_autofree char *lost3 = round_trip(PNV_SERVICE_TUIC, quic, secrets, TRUE, carried, &q);

    g_assert_cmpstr(text, ==, "tuic://2dd61d93-75d8-4da4-ac0e-6aece7eac365:p%40ss%3Aw%2Frd@[2001:db8::1]:8443?"
                              "sni=srv.example.com&alpn=h3&congestion_control=bbr&udp_over_stream=1&allow_insecure=1"
                              "&zero_rtt_handshake=1&heartbeat=10s");
    g_assert_cmpstr(plain, ==, "tuic://[2001:db8::1]:8443?sni=srv.example.com&alpn=h3&congestion_control=bbr"
                               "&udp_over_stream=1&allow_insecure=1&zero_rtt_handshake=1&heartbeat=10s");
    g_assert_cmpstr(lost, ==, "export-lost:ipv6 export-lost:kill-switch");
    g_assert_cmpstr(lost2, ==, lost);
    g_assert_cmpstr(q, ==, "tuic://2dd61d93-75d8-4da4-ac0e-6aece7eac365:p%40ss%3Aw%2Frd@srv.example.com:443?"
                           "udp_relay_mode=quic");
    g_assert_cmpstr(lost3, ==, "");
}

static void test_anytls(void)
{
    static const char *const data[] = {"server", "srv.example.com", "port", "8443", "tls-sni", "cover.example.com",
                                       "tls-alpn", "h2,http/1.1", "tls-insecure", "yes", "tls-fingerprint", "firefox",
                                       "extra", "{\"min_idle_session\":2}", "dns", "203.0.113.1", "schema", "2",
                                       "password-flags", "0", NULL};
    static const char *const secrets[] = {"password", "a&b=c#d", NULL};
    static const char *const carried[] = {"server", "port", "tls-sni", "tls-alpn", "tls-insecure", "tls-fingerprint",
                                          NULL};
    g_autofree char *text = NULL, *plain = NULL;
    g_autofree char *lost = round_trip(PNV_SERVICE_ANYTLS, data, secrets, TRUE, carried, &text);
    g_autofree char *lost2 = round_trip(PNV_SERVICE_ANYTLS, data, secrets, FALSE, carried, &plain);

    g_assert_cmpstr(text, ==, "anytls://a%26b%3Dc%23d@srv.example.com:8443/?sni=cover.example.com&alpn=h2%2Chttp%2F1.1"
                              "&fp=firefox&insecure=1");
    g_assert_cmpstr(plain, ==, "anytls://srv.example.com:8443/?sni=cover.example.com&alpn=h2%2Chttp%2F1.1"
                               "&fp=firefox&insecure=1");
    g_assert_cmpstr(lost, ==, "export-lost:dns export-lost:extra");
    g_assert_cmpstr(lost2, ==, lost);
}

static void test_codes_named(void)
{
    for (int c = PNV_CODES_EXPORT_FIRST; c <= PNV_CODES_EXPORT_LAST; c++)
        g_assert_cmpstr(pnv_code_name(c), !=, "unknown-code");
}

/* trojan:// back as it came (9.16a). */
static void test_trojan(void)
{
    const char *const data_pairs[] = {"server", "h.example", "port", "2083", "schema", "3", "transport", "ws",
                                      "ws-path", "/trojan", "ws-host", "cdn.example", "tls-sni", "h.example",
                                      "tls-fingerprint", "chrome", "kill-switch", "yes", NULL};
    const char *const secret_pairs[] = {"password", "p@ss", NULL};
    g_autoptr(GHashTable) data = table(data_pairs), secrets = table(secret_pairs);
    g_autoptr(GArray) warnings = g_array_new(FALSE, TRUE, sizeof(PnvProblem));
    g_autofree char *text = NULL, *w = NULL;
    g_autoptr(PnvImport) back = NULL;
    g_auto(PnvProblem) p = {0};

    g_array_set_clear_func(warnings, clear_warning);
    text = pnv_export(PNV_SERVICE_TROJAN, data, secrets, NULL, warnings);
    w = names(warnings);
    g_assert_cmpstr(text, ==, "trojan://p%40ss@h.example:2083?type=ws&security=tls&sni=h.example&fp=chrome&path=%2Ftrojan"
                              "&host=cdn.example");
    g_assert_cmpstr(w, ==, "export-lost:kill-switch");
    back = pnv_import(text, NULL, NULL, &p);
    g_assert_nonnull(back);
    g_assert_cmpstr(g_hash_table_lookup(back->data, "ws-host"), ==, "cdn.example");
    g_assert_cmpstr(g_hash_table_lookup(back->secrets, "password"), ==, "p@ss");
}

/* ss:// back as it came (9.16b): a 2022 key in plain, an AEAD password in base64url. */
static void test_shadowsocks(void)
{
    const char *const k2022[] = {"server", "h.example", "port", "8388", "schema", "3", "ss-method",
                                 "2022-blake3-aes-128-gcm", "udp-over-tcp", "yes", NULL};
    const char *const kaead[] = {"server", "2001:db8::1", "port", "1080", "schema", "3", "ss-method",
                                 "chacha20-ietf-poly1305", NULL};
    const char *const s2022[] = {"password", "MTIzNDU2Nzg5MDEyMzQ1Ng==", NULL}, *const saead[] = {"password", "SsPass", NULL};
    g_autoptr(GHashTable) d1 = table(k2022), x1 = table(s2022), d2 = table(kaead), x2 = table(saead);
    g_autofree char *a = pnv_export(PNV_SERVICE_SHADOWSOCKS, d1, x1, NULL, NULL);
    g_autofree char *b = pnv_export(PNV_SERVICE_SHADOWSOCKS, d2, x2, NULL, NULL);
    g_auto(PnvProblem) p = {0};
    g_autoptr(PnvImport) back = NULL;

    g_assert_cmpstr(a, ==, "ss://2022-blake3-aes-128-gcm:MTIzNDU2Nzg5MDEyMzQ1Ng%3D%3D@h.example:8388?uot=1");
    g_assert_cmpstr(b, ==, "ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpTc1Bhc3M@[2001:db8::1]:1080");
    g_autoptr(PnvList) methods = pnv_list_parse("chacha20-ietf-poly1305\n", "methods", NULL), lists = pnv_list_new();
    pnv_list_merge(lists, methods, "ss-method/");
    back = pnv_import(b, NULL, lists, &p);
    g_assert_nonnull(back);
    g_assert_cmpstr(g_hash_table_lookup(back->secrets, "password"), ==, "SsPass");
}

int main(int argc, char **argv)
{
    g_test_init(&argc, &argv, NULL);
    g_assert_cmpint(argc, ==, 2);
    source = argv[1];
    g_test_add_func("/export/hysteria2", test_hysteria2);
    g_test_add_func("/export/ipv6-server", test_ipv6_server);
    g_test_add_func("/export/ipv6-fields", test_ipv6_fields);
    g_test_add_func("/export/vless", test_vless);
    g_test_add_func("/export/vless-vision", test_vless_vision);
    g_test_add_func("/export/vless-tcp-tls", test_vless_tcp_tls);
    g_test_add_func("/export/vless-transports", test_vless_transports);
    g_test_add_func("/export/vmess", test_vmess);
    g_test_add_func("/export/amneziawg", test_amneziawg);
    g_test_add_func("/export/asked-secrets", test_asked_secrets);
    g_test_add_func("/export/routing-lost", test_routing_lost);
    g_test_add_func("/export/trojan", test_trojan);
    g_test_add_func("/export/shadowsocks", test_shadowsocks);
    g_test_add_func("/export/tuic", test_tuic);
    g_test_add_func("/export/anytls", test_anytls);
    g_test_add_func("/export/codes-named", test_codes_named);
    return g_test_run();
}
