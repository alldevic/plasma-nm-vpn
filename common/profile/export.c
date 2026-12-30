/* SPDX-License-Identifier: MIT */
/* Export (design.md, "plasma-nm user interface"): the formats import reads, with what they cannot carry reported. */
#include <string.h>

#include "pnv-profile.h"

static const char *get(GHashTable *t, const char *key)
{
    const char *v = t ? g_hash_table_lookup(t, key) : NULL;
    return v && *v ? v : NULL;
}

static void warn(GArray *warnings, PnvCode code, const char *key)
{
    PnvProblem w = {code, g_strdup(key), NULL, 0, 0, 0};
    if (warnings)
        g_array_append_val(warnings, w);
}

/* A value the format has no place for; a field at its default (kill switch off, local network allowed, no IPv6)
 * is not lost.
 * carried: the keys the format writes, NULL-terminated. */
static void report_lost(GHashTable *data, const char *const *carried, GArray *warnings)
{
    g_autoptr(GList) keys = g_list_sort(g_hash_table_get_keys(data), (GCompareFunc)strcmp);

    for (GList *k = keys; k; k = k->next) {
        const char *key = k->data, *value = get(data, key);
        if (!value || g_str_equal(key, "schema") || g_str_has_suffix(key, "-flags") || g_strv_contains(carried, key))
            continue;
        if ((g_str_equal(key, "kill-switch") && g_str_equal(value, "no")) ||
            (g_str_equal(key, "allow-lan") && g_str_equal(value, "yes")) ||
            ((g_str_equal(key, "lan-discovery") || g_str_equal(key, "private-direct") ||
              g_str_equal(key, "proxied-udp") || g_str_equal(key, "run-apps")) && g_str_equal(value, "no")) ||
            (g_str_equal(key, "ipv6") && g_str_equal(value, "no")))
            continue;
        warn(warnings, PNV_W_EXPORT_LOST, key);
    }
}

/* A secret to write, or none: asked every time (NotSaved) is reported, not required and empty is left out. */
static const char *secret(GHashTable *data, GHashTable *secrets, const char *key, GArray *warnings)
{
    g_autofree char *flags_key = g_strconcat(key, "-flags", NULL);
    const char *flags = get(data, flags_key);

    if (!secrets)
        return NULL;
    if (get(secrets, key))
        return get(secrets, key);
    if (flags && (g_ascii_strtoull(flags, NULL, 10) & 2) && !(g_ascii_strtoull(flags, NULL, 10) & 4))
        warn(warnings, PNV_W_EXPORT_NO_SECRET, key);
    return NULL;
}

static char *escape(const char *value)
{
    return g_uri_escape_string(value, NULL, FALSE);
}

/* An IPv6 literal goes in brackets. */
static char *host(const char *server)
{
    return strchr(server, ':') ? g_strdup_printf("[%s]", server) : g_strdup(server);
}

static void param(GString *link, gboolean *first, const char *name, const char *value)
{
    g_autofree char *escaped = NULL;

    if (!value)
        return;
    escaped = escape(value);
    g_string_append_printf(link, "%c%s=%s", *first ? '?' : '&', name, escaped);
    *first = FALSE;
}

static char *export_hysteria2(GHashTable *data, GHashTable *secrets, GArray *warnings)
{
    static const char *const carried[] = {"server", "ports", "obfs", "tls-sni", "tls-insecure", NULL};
    const char *password = secret(data, secrets, "password", warnings);
    const char *obfs_password = secret(data, secrets, "obfs-password", warnings);
    g_autofree char *server = host(get(data, "server") ? get(data, "server") : "");
    GString *link = g_string_new("hysteria2://");
    gboolean first = TRUE;

    if (password) {
        g_autofree char *auth = escape(password);
        g_string_append_printf(link, "%s@", auth);
    }
    /* The ports are written as stored: one port or the link format's list. */
    g_string_append_printf(link, "%s:%s/", server, get(data, "ports") ? get(data, "ports") : "443");
    param(link, &first, "obfs", get(data, "obfs"));
    param(link, &first, "obfs-password", get(data, "obfs") ? obfs_password : NULL);
    param(link, &first, "sni", get(data, "tls-sni"));
    if (g_strcmp0(get(data, "tls-insecure"), "yes") == 0)
        param(link, &first, "insecure", "1");
    report_lost(data, carried, warnings);
    return g_string_free(link, FALSE);
}

static char *export_vless(GHashTable *data, GHashTable *secrets, GArray *warnings)
{
    static const struct {
        const char *param, *key, *transport; /* transport: the only one the field is for; NULL: any */
    } fields[] = {{"pbk", "reality-pbk"},     {"sid", "reality-sid"},        {"spx", "reality-spx"},
                  {"fp", "tls-fingerprint"},  {"sni", "tls-sni"},            {"alpn", "tls-alpn"},
                  {"pcs", "tls-pin-sha256"},
                  {"path", "xhttp-path", "xhttp"}, {"host", "xhttp-host", "xhttp"}, {"mode", "xhttp-mode", "xhttp"},
                  {"extra", "xhttp-extra", "xhttp"}, {"path", "ws-path", "ws"}, {"host", "ws-host", "ws"},
                  {"serviceName", "grpc-service", "grpc"}, {"path", "httpupgrade-path", "httpupgrade"},
                  {"host", "httpupgrade-host", "httpupgrade"}};
    static const char *const carried[] = {"server", "port", "encryption", "reality-pbk", "reality-sid", "reality-spx",
                                          "tls-fingerprint", "tls-sni", "tls-alpn", "xhttp-path", "xhttp-host",
                                          "xhttp-mode", "xhttp-extra", "transport", "flow", "security", "ws-path",
                                          "ws-host", "grpc-service", "httpupgrade-path", "httpupgrade-host",
                                          "tls-pin-sha256", NULL};
    const char *transport = get(data, "transport") ? get(data, "transport") : "xhttp";
    gboolean raw = g_str_equal(transport, "raw");
    const char *uuid = secret(data, secrets, "uuid", warnings);
    g_autofree char *server = host(get(data, "server") ? get(data, "server") : "");
    GString *link = g_string_new("vless://");
    gboolean first = TRUE;

    if (uuid) {
        g_autofree char *id = escape(uuid);
        g_string_append_printf(link, "%s@", id);
    }
    g_string_append_printf(link, "%s:%s", server, get(data, "port") ? get(data, "port") : "443");
    /* TCP as v2rayN and the panels write it (9.10), with its flow. */
    param(link, &first, "type", raw ? "tcp" : transport);
    param(link, &first, "security", get(data, "security") ? get(data, "security") : "reality");
    /* encryption as stored: none or the ML-KEM client string. */
    param(link, &first, "encryption", get(data, "encryption") ? get(data, "encryption") : "none");
    if (raw)
        param(link, &first, "flow", get(data, "flow"));
    /* A transport's fields only for it: the validator refuses them on another. */
    for (guint i = 0; i < G_N_ELEMENTS(fields); i++)
        if (!fields[i].transport || g_str_equal(fields[i].transport, transport))
            param(link, &first, fields[i].param, get(data, fields[i].key));
    report_lost(data, carried, warnings);
    return g_string_free(link, FALSE);
}

/* tuic://UUID:PASSWORD@host:port (8.17), the parameters v2rayN and Throne write; stream as udp_over_stream. */
static char *export_tuic(GHashTable *data, GHashTable *secrets, GArray *warnings)
{
    static const char *const carried[] = {"server", "port", "tls-sni", "tls-alpn", "tls-insecure", "congestion-control",
                                          "udp-relay-mode", "zero-rtt", "heartbeat", NULL};
    const char *uuid = secret(data, secrets, "uuid", warnings);
    const char *password = secret(data, secrets, "password", warnings);
    const char *relay = get(data, "udp-relay-mode");
    g_autofree char *server = host(get(data, "server") ? get(data, "server") : "");
    GString *link = g_string_new("tuic://");
    gboolean first = TRUE;

    if (uuid) {
        g_autofree char *id = escape(uuid);
        g_string_append(link, id);
        if (password) {
            g_autofree char *pass = escape(password);
            g_string_append_printf(link, ":%s", pass);
        }
        g_string_append_c(link, '@');
    }
    g_string_append_printf(link, "%s:%s", server, get(data, "port") ? get(data, "port") : "443");
    param(link, &first, "sni", get(data, "tls-sni"));
    param(link, &first, "alpn", get(data, "tls-alpn"));
    param(link, &first, "congestion_control", get(data, "congestion-control"));
    if (g_strcmp0(relay, "stream") == 0)
        param(link, &first, "udp_over_stream", "1");
    else
        param(link, &first, "udp_relay_mode", relay);
    if (g_strcmp0(get(data, "tls-insecure"), "yes") == 0)
        param(link, &first, "allow_insecure", "1");
    if (g_strcmp0(get(data, "zero-rtt"), "yes") == 0)
        param(link, &first, "zero_rtt_handshake", "1");
    if (get(data, "heartbeat")) {
        g_autofree char *heartbeat = g_strconcat(get(data, "heartbeat"), "s", NULL);
        param(link, &first, "heartbeat", heartbeat);
    }
    report_lost(data, carried, warnings);
    return g_string_free(link, FALSE);
}

/* ss:// per SIP002 (9.16b): method:password percent-encoded for a 2022 method, as SIP022 requires, else base64url. */
static char *export_shadowsocks(GHashTable *data, GHashTable *secrets, GArray *warnings)
{
    static const char *const carried[] = {"server", "port", "ss-method", "udp-over-tcp", NULL};
    const char *password = secret(data, secrets, "password", warnings);
    const char *method = get(data, "ss-method") ? get(data, "ss-method") : "";
    g_autofree char *server = host(get(data, "server") ? get(data, "server") : "");
    GString *link = g_string_new("ss://");
    gboolean first = TRUE;

    if (g_str_has_prefix(method, "2022-")) {
        g_autofree char *pass = escape(password ? password : "");
        g_string_append_printf(link, "%s:%s@", method, pass);
    } else {
        g_autofree char *plain = g_strconcat(method, ":", password ? password : "", NULL);
        g_autofree char *b64 = g_base64_encode((const guchar *)plain, strlen(plain));
        g_strdelimit(b64, "+", '-');
        g_strdelimit(b64, "/", '_');
        g_strdelimit(b64, "=", '\0');
        g_string_append_printf(link, "%s@", b64);
    }
    g_string_append_printf(link, "%s:%s", server, get(data, "port") ? get(data, "port") : "");
    if (g_strcmp0(get(data, "udp-over-tcp"), "yes") == 0)
        param(link, &first, "uot", "1");
    report_lost(data, carried, warnings);
    return g_string_free(link, FALSE);
}

/* trojan://password@host:port?type=&security=&... as Xray writes it (9.16a). */
static char *export_trojan(GHashTable *data, GHashTable *secrets, GArray *warnings)
{
    static const char *const carried[] = {"server",      "port",         "tls-sni",      "tls-alpn",  "tls-insecure",
                                          "tls-fingerprint", "reality-pbk", "reality-sid", "transport", "ws-path",
                                          "ws-host",     "grpc-service", NULL};
    const char *password = secret(data, secrets, "password", warnings);
    const char *transport = get(data, "transport") ? get(data, "transport") : "tcp";
    g_autofree char *server = host(get(data, "server") ? get(data, "server") : "");
    GString *link = g_string_new("trojan://");
    gboolean first = TRUE;

    if (password) {
        g_autofree char *pass = escape(password);
        g_string_append_printf(link, "%s@", pass);
    }
    g_string_append_printf(link, "%s:%s", server, get(data, "port") ? get(data, "port") : "443");
    param(link, &first, "type", transport);
    param(link, &first, "security", get(data, "reality-pbk") ? "reality" : "tls");
    param(link, &first, "sni", get(data, "tls-sni"));
    param(link, &first, "alpn", get(data, "tls-alpn"));
    param(link, &first, "fp", get(data, "tls-fingerprint"));
    param(link, &first, "pbk", get(data, "reality-pbk"));
    param(link, &first, "sid", get(data, "reality-sid"));
    if (g_str_equal(transport, "ws")) {
        param(link, &first, "path", get(data, "ws-path") ? get(data, "ws-path") : "/");
        param(link, &first, "host", get(data, "ws-host"));
    }
    param(link, &first, "serviceName", get(data, "grpc-service"));
    if (g_strcmp0(get(data, "tls-insecure"), "yes") == 0)
        param(link, &first, "allowInsecure", "1");
    report_lost(data, carried, warnings);
    return g_string_free(link, FALSE);
}

/* anytls://password@host:port/ (anytls-go docs/uri_scheme.md, 8.17), with v2rayN's alpn and fp. */
static char *export_anytls(GHashTable *data, GHashTable *secrets, GArray *warnings)
{
    static const char *const carried[] = {"server", "port", "tls-sni", "tls-alpn", "tls-insecure", "tls-fingerprint",
                                          NULL};
    const char *password = secret(data, secrets, "password", warnings);
    g_autofree char *server = host(get(data, "server") ? get(data, "server") : "");
    GString *link = g_string_new("anytls://");
    gboolean first = TRUE;

    if (password) {
        g_autofree char *pass = escape(password);
        g_string_append_printf(link, "%s@", pass);
    }
    g_string_append_printf(link, "%s:%s/", server, get(data, "port") ? get(data, "port") : "443");
    param(link, &first, "sni", get(data, "tls-sni"));
    param(link, &first, "alpn", get(data, "tls-alpn"));
    param(link, &first, "fp", get(data, "tls-fingerprint"));
    if (g_strcmp0(get(data, "tls-insecure"), "yes") == 0)
        param(link, &first, "insecure", "1");
    report_lost(data, carried, warnings);
    return g_string_free(link, FALSE);
}

/* The awg config key of an awg-<parameter>, from the allowlist. */
static const char *awg_name(const PnvList *lists, const char *key)
{
    g_autofree char *entry = g_strconcat("awg/", key, NULL);
    const char *const *fields = lists ? pnv_list_fields(lists, entry) : NULL;
    return fields && fields[0] ? fields[0] : NULL;
}

static char *export_amneziawg(GHashTable *data, GHashTable *secrets, const PnvList *lists, GArray *warnings)
{
    static const char *const carried[] = {"server",      "port",      "address", "dns",
                                          "mtu",         "peer-public-key", "allowed-ips", "keepalive", NULL};
    const char *private_key = secret(data, secrets, "private-key", warnings);
    const char *preshared_key = secret(data, secrets, "preshared-key", warnings);
    const char *header_key = secret(data, secrets, "awg-headerprotectionkey", warnings);
    g_autoptr(GList) keys = g_list_sort(g_hash_table_get_keys(data), (GCompareFunc)strcmp);
    g_autofree char *server = host(get(data, "server") ? get(data, "server") : "");
    g_autoptr(GPtrArray) params = g_ptr_array_new();
    GString *conf = g_string_new("[Interface]\n");

    if (private_key)
        g_string_append_printf(conf, "PrivateKey = %s\n", private_key);
    if (get(data, "address"))
        g_string_append_printf(conf, "Address = %s\n", get(data, "address"));
    /* No DNS line without dns: on import that leaves dns empty again. */
    if (get(data, "dns"))
        g_string_append_printf(conf, "DNS = %s\n", get(data, "dns"));
    if (get(data, "mtu"))
        g_string_append_printf(conf, "MTU = %s\n", get(data, "mtu"));
    for (GList *k = keys; k; k = k->next) {
        const char *key = k->data, *name = g_str_has_prefix(key, "awg-") ? awg_name(lists, key) : NULL;
        if (name && get(data, key)) {
            g_string_append_printf(conf, "%s = %s\n", name, get(data, key));
            g_ptr_array_add(params, k->data);
        }
    }
    if (header_key)
        g_string_append_printf(conf, "HeaderProtectionKey = %s\n", header_key);
    g_string_append(conf, "\n[Peer]\n");
    if (get(data, "peer-public-key"))
        g_string_append_printf(conf, "PublicKey = %s\n", get(data, "peer-public-key"));
    if (preshared_key)
        g_string_append_printf(conf, "PresharedKey = %s\n", preshared_key);
    g_string_append_printf(conf, "Endpoint = %s:%s\n", server, get(data, "port") ? get(data, "port") : "");
    if (get(data, "allowed-ips"))
        g_string_append_printf(conf, "AllowedIPs = %s\n", get(data, "allowed-ips"));
    if (get(data, "keepalive"))
        g_string_append_printf(conf, "PersistentKeepalive = %s\n", get(data, "keepalive"));
    {
        g_autoptr(GPtrArray) all = g_ptr_array_new();
        for (guint i = 0; carried[i]; i++)
            g_ptr_array_add(all, (gpointer)carried[i]);
        for (guint i = 0; i < params->len; i++)
            g_ptr_array_add(all, params->pdata[i]);
        g_ptr_array_add(all, NULL);
        report_lost(data, (const char *const *)all->pdata, warnings);
    }
    return g_string_free(conf, FALSE);
}

/* vmess:// (10.10): base64 of v2rayN's JSON (v 2), aid 0; gRPC's service name in path, as v2rayN writes it. */
static char *export_vmess(GHashTable *data, GHashTable *secrets, GArray *warnings)
{
    static const char *const carried[] = {"server", "port", "cipher", "security", "tls-sni", "tls-alpn", "tls-insecure",
                                          "tls-fingerprint", "transport", "ws-path", "ws-host", "grpc-service",
                                          "httpupgrade-path", "httpupgrade-host", NULL};
    const char *transport = get(data, "transport") ? get(data, "transport") : "tcp";
    gboolean ws = g_str_equal(transport, "ws"), hu = g_str_equal(transport, "httpupgrade");
    gboolean tls = g_strcmp0(get(data, "security"), "tls") == 0;
    const char *uuid = secret(data, secrets, "uuid", warnings);
    g_autoptr(JsonBuilder) b = json_builder_new();
    g_autoptr(JsonGenerator) gen = json_generator_new();
    g_autoptr(JsonNode) root = NULL;
    g_autofree char *text = NULL, *b64 = NULL;
    const char *path, *host;

#define MEMBER(name, value)                                                                                        \
    do {                                                                                                           \
        json_builder_set_member_name(b, name);                                                                     \
        json_builder_add_string_value(b, value);                                                                   \
    } while (0)
    json_builder_begin_object(b);
    MEMBER("v", "2");
    MEMBER("add", get(data, "server") ? get(data, "server") : "");
    MEMBER("port", get(data, "port") ? get(data, "port") : "");
    MEMBER("id", uuid ? uuid : "");
    MEMBER("aid", "0");
    MEMBER("scy", get(data, "cipher") ? get(data, "cipher") : "auto");
    MEMBER("net", transport);
    MEMBER("type", g_str_equal(transport, "tcp") ? "none" : "");
    path = ws ? get(data, "ws-path") : hu ? get(data, "httpupgrade-path") : get(data, "grpc-service");
    host = ws ? get(data, "ws-host") : hu ? get(data, "httpupgrade-host") : NULL;
    MEMBER("host", host ? host : "");
    MEMBER("path", path ? path : "");
    MEMBER("tls", tls ? "tls" : "");
    if (tls) {
        MEMBER("sni", get(data, "tls-sni") ? get(data, "tls-sni") : "");
        MEMBER("alpn", get(data, "tls-alpn") ? get(data, "tls-alpn") : "");
        MEMBER("fp", get(data, "tls-fingerprint") ? get(data, "tls-fingerprint") : "");
        if (g_strcmp0(get(data, "tls-insecure"), "yes") == 0)
            MEMBER("allowInsecure", "1");
    }
#undef MEMBER
    json_builder_end_object(b);
    root = json_builder_get_root(b);
    json_generator_set_root(gen, root);
    text = json_generator_to_data(gen, NULL);
    b64 = g_base64_encode((const guchar *)text, strlen(text));
    report_lost(data, carried, warnings);
    return g_strconcat("vmess://", b64, NULL);
}

char *pnv_export(const char *service, GHashTable *data, GHashTable *secrets, const PnvList *lists, GArray *warnings)
{
    if (g_strcmp0(service, PNV_SERVICE_HYSTERIA2) == 0)
        return export_hysteria2(data, secrets, warnings);
    if (g_strcmp0(service, PNV_SERVICE_VLESS) == 0)
        return export_vless(data, secrets, warnings);
    if (g_strcmp0(service, PNV_SERVICE_AMNEZIAWG) == 0)
        return export_amneziawg(data, secrets, lists, warnings);
    if (g_strcmp0(service, PNV_SERVICE_TUIC) == 0)
        return export_tuic(data, secrets, warnings);
    if (g_strcmp0(service, PNV_SERVICE_ANYTLS) == 0)
        return export_anytls(data, secrets, warnings);
    if (g_strcmp0(service, PNV_SERVICE_TROJAN) == 0)
        return export_trojan(data, secrets, warnings);
    if (g_strcmp0(service, PNV_SERVICE_SHADOWSOCKS) == 0)
        return export_shadowsocks(data, secrets, warnings);
    if (g_strcmp0(service, PNV_SERVICE_VMESS) == 0)
        return export_vmess(data, secrets, warnings);
    return NULL;
}
