/* SPDX-License-Identifier: MIT */
/* Client configs of xray and sing-box pasted as they are (8.20; design.md, "plasma-nm user interface"), and the
 * JSON reading that vpn:// shares (8.18, 8.19). The outbound is the one the default route takes: xray's first
 * outbound, sing-box's route.final or its first outbound, a selector's default. A chain longer than the profile
 * holds (dialerProxy, detour) is refused, as is a server picked by the core (urltest). Fields without a profile
 * key go through the protocol's extra allowlist one by one, or are listed as dropped. */
#include <string.h>

#include <json-glib/json-glib.h>

#include "private.h"

#define MAX_DEPTH 16
/* Following detours and selectors: a profile holds one outbound, two for ShadowTLS. */
#define MAX_HOPS 8

static gboolean fail(PnvProblem *p, PnvCode code, const char *key, const char *detail, gint64 position, gint64 max)
{
    if (p) {
        pnv_problem_clear(p);
        *p = (PnvProblem){code, g_strdup(key), g_strdup(detail), position, 0, max};
    }
    return FALSE;
}

static void warn(PnvImport *import, PnvCode code, const char *key, const char *detail)
{
    PnvProblem w = {code, g_strdup(key), g_strdup(detail), 0, 0, 0};
    g_array_append_val(import->warnings, w);
}

JsonParser *pnv_json_parse(const char *key, const char *text, gsize size, PnvCode array_code, JsonObject **out,
                           PnvProblem *p)
{
    g_autoptr(JsonParser) parser = NULL;
    const char *end;
    JsonNode *root;

    if ((end = memchr(text, '\0', size)))
        return fail(p, PNV_E_CONTROL_CHAR, key, NULL, end - text, 0), NULL;
    if (!g_utf8_validate_len(text, size, &end))
        return fail(p, PNV_E_NOT_UTF8, key, NULL, end - text, 0), NULL;
    for (gsize i = 0; i < size; i++)
        if ((guchar)text[i] < 0x20 && !strchr("\t\n\r", text[i]))
            return fail(p, PNV_E_CONTROL_CHAR, key, NULL, i, 0), NULL;
    if (pnv_json_nesting(text) > MAX_DEPTH)
        return fail(p, PNV_E_JSON_TOO_DEEP, key, NULL, 0, MAX_DEPTH), NULL;
    parser = json_parser_new();
    if (!json_parser_load_from_data(parser, text, size, NULL))
        return fail(p, PNV_E_BAD_JSON, key, NULL, 0, 0), NULL;
    root = json_parser_get_root(parser);
    if (root && JSON_NODE_HOLDS_ARRAY(root))
        return fail(p, array_code, array_code == PNV_E_JSON_NOT_OBJECT ? key : NULL, NULL, 0, 0), NULL;
    if (!root || !JSON_NODE_HOLDS_OBJECT(root))
        return fail(p, PNV_E_JSON_NOT_OBJECT, key, NULL, 0, 0), NULL;
    *out = json_node_get_object(root);
    return g_steal_pointer(&parser);
}

char *pnv_json_scalar(JsonObject *o, const char *name)
{
    JsonNode *n = o ? json_object_get_member(o, name) : NULL;

    if (!n || !JSON_NODE_HOLDS_VALUE(n))
        return NULL;
    if (json_node_get_value_type(n) == G_TYPE_STRING)
        return *json_node_get_string(n) ? g_strdup(json_node_get_string(n)) : NULL;
    if (json_node_get_value_type(n) == G_TYPE_INT64)
        return g_strdup_printf("%" G_GINT64_FORMAT, json_node_get_int(n));
    return NULL;
}

JsonObject *pnv_json_object(JsonObject *o, const char *name)
{
    JsonNode *n = o ? json_object_get_member(o, name) : NULL;
    return n && JSON_NODE_HOLDS_OBJECT(n) ? json_node_get_object(n) : NULL;
}

static JsonArray *array(JsonObject *o, const char *name)
{
    JsonNode *n = o ? json_object_get_member(o, name) : NULL;
    return n && JSON_NODE_HOLDS_ARRAY(n) ? json_node_get_array(n) : NULL;
}

static JsonObject *element(JsonArray *a, guint i)
{
    JsonNode *e = a && i < json_array_get_length(a) ? json_array_get_element(a, i) : NULL;
    return e && JSON_NODE_HOLDS_OBJECT(e) ? json_node_get_object(e) : NULL;
}

static gboolean is_true(JsonObject *o, const char *name)
{
    JsonNode *n = o ? json_object_get_member(o, name) : NULL;
    return n && JSON_NODE_HOLDS_VALUE(n) && json_node_get_value_type(n) == G_TYPE_BOOLEAN && json_node_get_boolean(n);
}

/* Takes value. */
static void put(GHashTable *table, const char *key, char *value)
{
    if (value && *value)
        g_hash_table_replace(table, g_strdup(key), value);
    else
        g_free(value);
}

static void set_path(JsonObject *root, const char *path, JsonNode *value)
{
    g_auto(GStrv) parts = g_strsplit(path, ".", -1);
    guint last = g_strv_length(parts) - 1;
    JsonObject *o = root;

    for (guint i = 0; i < last; i++) {
        if (!pnv_json_object(o, parts[i]))
            json_object_set_object_member(o, parts[i], json_object_new());
        o = pnv_json_object(o, parts[i]);
    }
    json_object_set_member(o, parts[last], json_node_copy(value));
}

/* value at path goes into extra when the allowlist (prefix) takes it on its own, so that one unknown member does
 * not fail the whole import; otherwise it is dropped with a warning. */
static void to_extra(PnvImport *import, JsonObject *extra, const char *key, const char *prefix, const char *path,
                     JsonNode *value, const PnvList *lists)
{
    g_autoptr(JsonObject) one = json_object_new();
    g_autoptr(JsonNode) node = NULL;
    g_autofree char *text = NULL;

    /* A member named "" (or with an empty part) has no allowlist entry, and no path to set. */
    if (!*path || *path == '.' || g_str_has_suffix(path, ".") || strstr(path, "..")) {
        warn(import, PNV_W_DROPPED, path, NULL);
        return;
    }
    set_path(one, path, value);
    node = json_node_init_object(json_node_alloc(), one);
    text = json_to_string(node, FALSE);
    if (lists && pnv_parse_extra(key, text, lists, prefix, NULL, NULL))
        set_path(extra, path, value);
    else
        warn(import, PNV_W_DROPPED, path, NULL);
}

/* Every member of o not in known goes to extra under path (NULL: top level). */
static void rest_to_extra(PnvImport *import, JsonObject *extra, JsonObject *o, const char *path,
                          const char *const *known, const PnvList *lists)
{
    JsonObjectIter it;
    const char *name;
    JsonNode *node;

    if (!o)
        return;
    json_object_iter_init_ordered(&it, o);
    while (json_object_iter_next_ordered(&it, &name, &node)) {
        g_autofree char *full = path ? g_strconcat(path, ".", name, NULL) : g_strdup(name);
        if (!g_strv_contains(known, name))
            to_extra(import, extra, "extra", "extra/", full, node, lists);
    }
}

static void put_json(PnvImport *import, const char *key, JsonObject *o)
{
    g_autoptr(JsonNode) node = NULL;

    if (!json_object_get_size(o))
        return;
    node = json_node_init_object(json_node_alloc(), o);
    put(import->data, key, json_to_string(node, FALSE));
}

static void put_fingerprint(PnvImport *import, char *fingerprint, const char *name, const PnvList *lists)
{
    g_autofree char *owned = fingerprint, *entry = NULL;

    if (!owned)
        return;
    entry = g_strconcat("tls-fingerprint/", owned, NULL);
    if (lists && pnv_list_contains(lists, entry))
        put(import->data, "tls-fingerprint", g_steal_pointer(&owned));
    else
        warn(import, PNV_W_DROPPED, name, NULL);
}

/* "30s", "2m" or a number of seconds; NULL otherwise. */
static char *seconds(JsonObject *o, const char *name)
{
    g_autofree char *value = pnv_json_scalar(o, name);
    gsize digits = value ? strspn(value, "0123456789") : 0;
    guint64 n;

    if (!digits || digits > 6 || (value[digits] && !g_str_equal(value + digits, "s") && !g_str_equal(value + digits, "m")))
        return NULL;
    n = g_ascii_strtoull(value, NULL, 10) * (value[digits] == 'm' ? 60 : 1);
    return g_strdup_printf("%" G_GUINT64_FORMAT, n);
}

/* The DNS servers that are IP addresses: xray's strings or {"address"}, sing-box's {"server"} (1.12) or
 * {"address"} with or without udp:// or tcp://. Others (DoH, names, fakeip) are dropped with one warning. */
static void take_dns(PnvImport *import, JsonObject *root)
{
    JsonArray *servers = array(pnv_json_object(root, "dns"), "servers");
    g_autoptr(GPtrArray) kept = g_ptr_array_new_with_free_func(g_free);
    guint dropped = 0;

    for (guint i = 0; servers && i < json_array_get_length(servers); i++) {
        JsonNode *e = json_array_get_element(servers, i);
        JsonObject *o = JSON_NODE_HOLDS_OBJECT(e) ? json_node_get_object(e) : NULL;
        g_autofree char *value = NULL;
        const char *address;

        if (o && !(value = pnv_json_scalar(o, "server")))
            value = pnv_json_scalar(o, "address");
        else if (JSON_NODE_HOLDS_VALUE(e) && json_node_get_value_type(e) == G_TYPE_STRING)
            value = g_strdup(json_node_get_string(e));
        address = value && (g_str_has_prefix(value, "udp://") || g_str_has_prefix(value, "tcp://")) ? value + 6 : value;
        if (address && g_hostname_is_ip_address(address))
            g_ptr_array_add(kept, g_strdup(address));
        else
            dropped++;
    }
    if (dropped)
        warn(import, PNV_W_DROPPED, "dns", NULL);
    g_ptr_array_add(kept, NULL);
    put(import->data, "dns", g_strjoinv(", ", (char **)kept->pdata));
}

/* ---- xray ---- */

/* A provider's routing is not taken over (9.15): the profile routes by the user's mode and lists. */
static void routing_skipped(PnvImport *import, JsonArray *rules)
{
    if (rules && json_array_get_length(rules))
        warn(import, PNV_W_ROUTING_NOT_IMPORTED, NULL, NULL);
}

static gboolean xray_proxy(JsonObject *o)
{
    g_autofree char *protocol = pnv_json_scalar(o, "protocol");
    return protocol && !g_strv_contains((const char *const[]){"freedom", "blackhole", "dns", "loopback", NULL}, protocol);
}

static char *name_of(JsonObject *o, const char *kind)
{
    char *tag = pnv_json_scalar(o, "tag");
    return tag ? tag : pnv_json_scalar(o, kind);
}

/* The VLESS outbound (xray-core's infra/conf): vnext[0].users[0] or the flat settings of newer Xray; Reality over
 * XHTTP or, from 9.10, over TCP (raw, xray's default network) with its flow. */
static PnvImport *xray_vless(JsonObject *out, const PnvList *lists, PnvProblem *p)
{
    static const char *const outbound_known[] = {"protocol", "settings", "streamSettings", "mux", "tag", NULL};
    static const char *const stream_known[] = {"network", "security", "realitySettings", "xhttpSettings", "sockopt",
                                               "rawSettings", "tcpSettings", "tlsSettings", "wsSettings",
                                               "grpcSettings", "httpupgradeSettings", NULL};
    static const char *const networks[] = {"xhttp", "ws", "grpc", "httpupgrade", NULL};
    static const char *const reality_known[] = {"serverName", "publicKey", "shortId", "spiderX", "fingerprint", NULL};
    static const char *const xhttp_known[] = {"host", "path", "mode", "extra", NULL};
    static const char *const mux_known[] = {"enabled", "concurrency", "xudpConcurrency", "xudpProxyUDP443", NULL};
    g_autoptr(PnvImport) import = pnv_import_new(PNV_SERVICE_VLESS);
    g_autoptr(JsonObject) extra = json_object_new(), xhttp_extra = json_object_new(), legacy = NULL;
    g_autofree char *network = NULL, *security = NULL, *header = NULL;
    JsonObject *settings, *server, *user, *stream, *reality, *xhttp, *raw_settings, *mux;
    gboolean raw, tls;
    JsonObjectIter it;
    const char *name;
    JsonNode *node;

    settings = pnv_json_object(out, "settings");
    server = element(array(settings, "vnext"), 0);
    server = server ? server : settings;
    user = server == settings ? settings : element(array(server, "users"), 0);
    stream = pnv_json_object(out, "streamSettings");
    network = pnv_json_scalar(stream, "network");
    security = pnv_json_scalar(stream, "security");
    raw = !network || g_str_equal(network, "raw") || g_str_equal(network, "tcp");
    if (!raw && !g_strv_contains(networks, network))
        return fail(p, PNV_E_IMPORT_NOT_REALITY, "network", NULL, 0, 0), NULL;
    /* As the vless:// import (10.8): Reality over raw, XHTTP and gRPC; TLS over all of them (raw from 0.6.1). */
    tls = g_strcmp0(security, "tls") == 0;
    if ((!tls && g_strcmp0(security, "reality") != 0) ||
        (!tls && (g_strcmp0(network, "ws") == 0 || g_strcmp0(network, "httpupgrade") == 0)))
        return fail(p, PNV_E_IMPORT_NOT_REALITY, "security", NULL, 0, 0), NULL;
    /* TCP's HTTP header obfuscation is a transport of its own, which the profile does not carry. */
    raw_settings = pnv_json_object(stream, "rawSettings") ? pnv_json_object(stream, "rawSettings")
                                                          : pnv_json_object(stream, "tcpSettings");
    header = pnv_json_scalar(pnv_json_object(raw_settings, "header"), "type");
    if (raw && header && !g_str_equal(header, "none"))
        return fail(p, PNV_E_IMPORT_UNSUPPORTED, NULL, "header", 0, 0), NULL;

    put(import->data, "server", pnv_json_scalar(server, "address"));
    put(import->data, "port", pnv_json_scalar(server, "port"));
    put(import->secrets, "uuid", pnv_json_scalar(user, "id"));
    put(import->data, "encryption", pnv_json_scalar(user, "encryption"));
    if (raw) {
        g_autofree char *flow = pnv_json_scalar(user, "flow");
        put(import->data, "transport", g_strdup("raw"));
        /* An empty flow is how clients write none. */
        if (flow && *flow)
            put(import->data, "flow", g_steal_pointer(&flow));
    } else if (user && json_object_has_member(user, "flow")) {
        /* Vision is for raw TCP. */
        warn(import, PNV_W_DROPPED, "flow", NULL);
    }

    if (!raw && !g_str_equal(network, "xhttp"))
        put(import->data, "transport", g_strdup(network));
    if (tls) {
        static const char *const tls_known[] = {"serverName", "fingerprint", "alpn", "allowInsecure",
                                                "pinnedPeerCertSha256", NULL};
        JsonObject *t = pnv_json_object(stream, "tlsSettings");
        JsonArray *alpn = array(t, "alpn");
        /* xray 26 checks every certificate: a pin the profile cannot carry, or no check at all, is refused. */
        if (is_true(t, "allowInsecure"))
            return fail(p, PNV_E_IMPORT_INSECURE, "allowInsecure", NULL, 0, 0), NULL;
        g_autofree char *pin = pnv_json_scalar(t, "pinnedPeerCertSha256");
        /* One pin, as the profile carries (10.9). */
        if (pin && strchr(pin, ','))
            return fail(p, PNV_E_IMPORT_UNSUPPORTED, NULL, "pinnedPeerCertSha256", 0, 0), NULL;
        put(import->data, "tls-pin-sha256", g_steal_pointer(&pin));
        put(import->data, "security", g_strdup("tls"));
        put(import->data, "tls-sni", pnv_json_scalar(t, "serverName"));
        put_fingerprint(import, pnv_json_scalar(t, "fingerprint"), "fingerprint", lists);
        if (alpn) {
            g_autoptr(GString) s = g_string_new(NULL);
            for (guint i = 0; i < json_array_get_length(alpn); i++)
                g_string_append_printf(s, "%s%s", s->len ? "," : "", json_array_get_string_element(alpn, i));
            put(import->data, "tls-alpn", g_strdup(s->str));
        }
        rest_to_extra(import, extra, t, "streamSettings.tlsSettings", tls_known, lists);
    } else {
        reality = pnv_json_object(stream, "realitySettings");
        put(import->data, "tls-sni", pnv_json_scalar(reality, "serverName"));
        put(import->data, "reality-pbk", pnv_json_scalar(reality, "publicKey"));
        put(import->data, "reality-sid", pnv_json_scalar(reality, "shortId"));
        put(import->data, "reality-spx", pnv_json_scalar(reality, "spiderX"));
        put_fingerprint(import, pnv_json_scalar(reality, "fingerprint"), "fingerprint", lists);
        rest_to_extra(import, extra, reality, "streamSettings.realitySettings", reality_known, lists);
    }
    if (g_strcmp0(network, "ws") == 0 || g_strcmp0(network, "httpupgrade") == 0) {
        gboolean ws = g_str_equal(network, "ws");
        JsonObject *w = pnv_json_object(stream, ws ? "wsSettings" : "httpupgradeSettings");
        g_autofree char *host = pnv_json_scalar(w, "host");
        put(import->data, ws ? "ws-path" : "httpupgrade-path", pnv_json_scalar(w, "path"));
        put(import->data, ws ? "ws-host" : "httpupgrade-host",
            host ? g_steal_pointer(&host) : pnv_json_scalar(pnv_json_object(w, "headers"), "Host"));
    } else if (g_strcmp0(network, "grpc") == 0) {
        put(import->data, "grpc-service", pnv_json_scalar(pnv_json_object(stream, "grpcSettings"), "serviceName"));
    }

    xhttp = pnv_json_object(stream, "xhttpSettings");
    if (raw && xhttp) {
        warn(import, PNV_W_DROPPED, "xhttpSettings", NULL);
        xhttp = NULL;
    }
    put(import->data, "xhttp-host", pnv_json_scalar(xhttp, "host"));
    put(import->data, "xhttp-path", pnv_json_scalar(xhttp, "path"));
    put(import->data, "xhttp-mode", pnv_json_scalar(xhttp, "mode"));
    /* xhttpSettings.extra holds the same settings. */
    for (JsonObject *o = xhttp, *next = pnv_json_object(xhttp, "extra"); o; o = next, next = NULL) {
        json_object_iter_init_ordered(&it, o);
        while (json_object_iter_next_ordered(&it, &name, &node))
            if (!g_strv_contains(xhttp_known, name))
                to_extra(import, xhttp_extra, "xhttp-extra", "xhttp-extra/", name, node, lists);
    }

    /* Xray 26.12's settings.multiplex, or the legacy mux as what it did (0.6.2). */
    mux = pnv_json_object(out, "mux");
    legacy = pnv_json_object(settings, "multiplex") ? NULL : pnv_xray_multiplex(mux);
    rest_to_extra(import, extra, legacy ? legacy : pnv_json_object(settings, "multiplex"), "settings.multiplex",
                  (const char *const[]){NULL}, lists);
    if (mux) {
        json_object_iter_init_ordered(&it, mux);
        while (json_object_iter_next_ordered(&it, &name, &node))
            if (!g_strv_contains(mux_known, name)) {
                g_autofree char *full = g_strconcat("mux.", name, NULL);
                warn(import, PNV_W_DROPPED, full, NULL);
            }
    }
    rest_to_extra(import, extra, pnv_json_object(stream, "sockopt"), "streamSettings.sockopt",
                  (const char *const[]){NULL}, lists);
    json_object_iter_init_ordered(&it, out);
    while (json_object_iter_next_ordered(&it, &name, &node))
        if (!g_strv_contains(outbound_known, name))
            warn(import, PNV_W_DROPPED, name, NULL);
    if (stream) {
        json_object_iter_init_ordered(&it, stream);
        while (json_object_iter_next_ordered(&it, &name, &node))
            if (!g_strv_contains(stream_known, name))
                warn(import, PNV_W_DROPPED, name, NULL);
    }
    put_json(import, "extra", extra);
    put_json(import, "xhttp-extra", xhttp_extra);
    return g_steal_pointer(&import);
}

/* xray's Trojan (9.16a): servers[0] or the flat settings of newer Xray; network tcp, ws or grpc; security tls or
 * reality. */
static PnvImport *xray_trojan(JsonObject *out, const PnvList *lists, PnvProblem *p)
{
    static const char *const stream_known[] = {"network", "security", "tlsSettings", "realitySettings", "wsSettings",
                                               "grpcSettings", "sockopt", "rawSettings", "tcpSettings", NULL};
    g_autoptr(PnvImport) import = pnv_import_new(PNV_SERVICE_TROJAN);
    JsonObject *settings = pnv_json_object(out, "settings"), *server = element(array(settings, "servers"), 0);
    JsonObject *stream = pnv_json_object(out, "streamSettings"), *tls, *reality;
    g_autofree char *network = pnv_json_scalar(stream, "network"), *security = pnv_json_scalar(stream, "security");
    gboolean ws = g_strcmp0(network, "ws") == 0, grpc = g_strcmp0(network, "grpc") == 0;
    JsonObjectIter it;
    const char *name;
    JsonNode *node;

    server = server ? server : settings;
    if (network && !ws && !grpc && !g_str_equal(network, "tcp") && !g_str_equal(network, "raw")) {
        g_autofree char *what = g_strconcat("trojan over ", network, NULL);
        return fail(p, PNV_E_IMPORT_UNSUPPORTED, NULL, what, 0, 0), NULL;
    }
    if (g_strcmp0(security, "tls") != 0 && g_strcmp0(security, "reality") != 0)
        return fail(p, PNV_E_IMPORT_UNSUPPORTED, NULL, "trojan without tls", 0, 0), NULL;
    put(import->data, "server", pnv_json_scalar(server, "address"));
    put(import->data, "port", pnv_json_scalar(server, "port"));
    put(import->secrets, "password", pnv_json_scalar(server, "password"));
    if (ws || grpc)
        put(import->data, "transport", g_strdup(network));
    tls = pnv_json_object(stream, "tlsSettings");
    reality = pnv_json_object(stream, "realitySettings");
    if (g_str_equal(security, "reality")) {
        put(import->data, "tls-sni", pnv_json_scalar(reality, "serverName"));
        put(import->data, "reality-pbk", pnv_json_scalar(reality, "publicKey"));
        put(import->data, "reality-sid", pnv_json_scalar(reality, "shortId"));
        put_fingerprint(import, pnv_json_scalar(reality, "fingerprint"), "fingerprint", lists);
    } else {
        JsonArray *alpn = array(tls, "alpn");
        put(import->data, "tls-sni", pnv_json_scalar(tls, "serverName"));
        put_fingerprint(import, pnv_json_scalar(tls, "fingerprint"), "fingerprint", lists);
        if (is_true(tls, "allowInsecure"))
            put(import->data, "tls-insecure", g_strdup("yes"));
        if (alpn) {
            g_autoptr(GString) s = g_string_new(NULL);
            for (guint i = 0; i < json_array_get_length(alpn); i++)
                g_string_append_printf(s, "%s%s", s->len ? "," : "", json_array_get_string_element(alpn, i));
            put(import->data, "tls-alpn", g_strdup(s->str));
        }
    }
    if (ws) {
        JsonObject *w = pnv_json_object(stream, "wsSettings");
        g_autofree char *host = pnv_json_scalar(w, "host");
        put(import->data, "ws-path", pnv_json_scalar(w, "path"));
        put(import->data, "ws-host", host ? g_steal_pointer(&host) : pnv_json_scalar(pnv_json_object(w, "headers"), "Host"));
    }
    if (grpc)
        put(import->data, "grpc-service", pnv_json_scalar(pnv_json_object(stream, "grpcSettings"), "serviceName"));
    json_object_iter_init_ordered(&it, stream);
    while (stream && json_object_iter_next_ordered(&it, &name, &node))
        if (!g_strv_contains(stream_known, name))
            warn(import, PNV_W_DROPPED, name, NULL);
    return g_steal_pointer(&import);
}

/* xray's VMess (10.10): vnext[0] or the flat settings of newer Xray, AEAD (alterId 0); network tcp without a header, ws, grpc or httpupgrade; security
 * tls or none. */
static PnvImport *xray_vmess(JsonObject *out, const PnvList *lists, PnvProblem *p)
{
    static const char *const stream_known[] = {"network", "security", "tlsSettings", "wsSettings", "grpcSettings",
                                               "httpupgradeSettings", "sockopt", "rawSettings", "tcpSettings", NULL};
    static const char *const networks[] = {"tcp", "raw", "ws", "grpc", "httpupgrade", NULL};
    g_autoptr(PnvImport) import = pnv_import_new(PNV_SERVICE_VMESS);
    JsonObject *settings = pnv_json_object(out, "settings"), *server = element(array(settings, "vnext"), 0);
    JsonObject *user = server ? element(array(server, "users"), 0) : settings;
    JsonObject *stream = pnv_json_object(out, "streamSettings");
    g_autofree char *network = pnv_json_scalar(stream, "network"), *security = pnv_json_scalar(stream, "security");
    g_autofree char *aid = pnv_json_scalar(user, "alterId"), *header = NULL;
    JsonObjectIter it;
    const char *name;
    JsonNode *node;

    server = server ? server : settings;
    if (network && !g_strv_contains(networks, network)) {
        g_autofree char *what = g_strconcat("vmess over ", network, NULL);
        return fail(p, PNV_E_IMPORT_UNSUPPORTED, NULL, what, 0, 0), NULL;
    }
    header = pnv_json_scalar(pnv_json_object(pnv_json_object(stream, pnv_json_object(stream, "rawSettings")
                                                                          ? "rawSettings" : "tcpSettings"), "header"),
                             "type");
    if (header && !g_str_equal(header, "none"))
        return fail(p, PNV_E_IMPORT_UNSUPPORTED, NULL, "header", 0, 0), NULL;
    if (aid && !g_str_equal(aid, "0"))
        return fail(p, PNV_E_IMPORT_UNSUPPORTED, NULL, "alterId", 0, 0), NULL;
    if (security && !g_str_equal(security, "tls") && !g_str_equal(security, "none")) {
        g_autofree char *what = g_strconcat("vmess with security=", security, NULL);
        return fail(p, PNV_E_IMPORT_UNSUPPORTED, NULL, what, 0, 0), NULL;
    }
    put(import->data, "server", pnv_json_scalar(server, "address"));
    put(import->data, "port", pnv_json_scalar(server, "port"));
    put(import->secrets, "uuid", pnv_json_scalar(user, "id"));
    put(import->data, "cipher", pnv_json_scalar(user, "security"));
    if (network && !g_str_equal(network, "tcp") && !g_str_equal(network, "raw"))
        put(import->data, "transport", g_strdup(network));
    if (g_strcmp0(security, "tls") == 0) {
        JsonObject *tls = pnv_json_object(stream, "tlsSettings");
        JsonArray *alpn = array(tls, "alpn");
        put(import->data, "security", g_strdup("tls"));
        put(import->data, "tls-sni", pnv_json_scalar(tls, "serverName"));
        put_fingerprint(import, pnv_json_scalar(tls, "fingerprint"), "fingerprint", lists);
        if (is_true(tls, "allowInsecure"))
            put(import->data, "tls-insecure", g_strdup("yes"));
        if (alpn) {
            g_autoptr(GString) s = g_string_new(NULL);
            for (guint i = 0; i < json_array_get_length(alpn); i++)
                g_string_append_printf(s, "%s%s", s->len ? "," : "", json_array_get_string_element(alpn, i));
            put(import->data, "tls-alpn", g_strdup(s->str));
        }
    }
    if (g_strcmp0(network, "ws") == 0 || g_strcmp0(network, "httpupgrade") == 0) {
        gboolean ws = g_str_equal(network, "ws");
        JsonObject *w = pnv_json_object(stream, ws ? "wsSettings" : "httpupgradeSettings");
        g_autofree char *host = pnv_json_scalar(w, "host");
        put(import->data, ws ? "ws-path" : "httpupgrade-path", pnv_json_scalar(w, "path"));
        put(import->data, ws ? "ws-host" : "httpupgrade-host",
            host ? g_steal_pointer(&host) : pnv_json_scalar(pnv_json_object(w, "headers"), "Host"));
    } else if (g_strcmp0(network, "grpc") == 0) {
        put(import->data, "grpc-service", pnv_json_scalar(pnv_json_object(stream, "grpcSettings"), "serviceName"));
    }
    if (stream) {
        json_object_iter_init_ordered(&it, stream);
        while (json_object_iter_next_ordered(&it, &name, &node))
            if (!g_strv_contains(stream_known, name))
                warn(import, PNV_W_DROPPED, name, NULL);
    }
    return g_steal_pointer(&import);
}

/* xray's Shadowsocks (9.16b): servers[0] over plain TCP and UDP. */
static PnvImport *xray_shadowsocks(JsonObject *out, PnvProblem *p)
{
    g_autoptr(PnvImport) import = pnv_import_new(PNV_SERVICE_SHADOWSOCKS);
    JsonObject *server = element(array(pnv_json_object(out, "settings"), "servers"), 0);
    JsonObject *stream = pnv_json_object(out, "streamSettings");
    g_autofree char *network = pnv_json_scalar(stream, "network"), *security = pnv_json_scalar(stream, "security");

    if ((network && !g_str_equal(network, "tcp") && !g_str_equal(network, "raw")) ||
        (security && !g_str_equal(security, "none")))
        return fail(p, PNV_E_IMPORT_UNSUPPORTED, NULL, "shadowsocks over a transport", 0, 0), NULL;
    put(import->data, "server", pnv_json_scalar(server, "address"));
    put(import->data, "port", pnv_json_scalar(server, "port"));
    put(import->data, "ss-method", pnv_json_scalar(server, "method"));
    put(import->secrets, "password", pnv_json_scalar(server, "password"));
    if (is_true(server, "uot"))
        put(import->data, "udp-over-tcp", g_strdup("yes"));
    return g_steal_pointer(&import);
}

PnvImport *pnv_import_xray(JsonObject *root, const char *prefer, const PnvList *lists, PnvProblem *p)
{
    JsonArray *outbounds = array(root, "outbounds");
    guint length = outbounds ? json_array_get_length(outbounds) : 0;
    JsonObject *out = element(outbounds, 0), *stream;
    g_autofree char *protocol = NULL, *chain = NULL;
    const char *service;
    PnvImport *import;

    /* xray's default route is its first outbound; a direct or blocking one first means the proxy is elsewhere. */
    for (guint i = 0; out && !xray_proxy(out) && i < length; i++)
        out = element(outbounds, i);
    if (!out || !xray_proxy(out))
        return fail(p, PNV_E_MISSING, "outbounds", NULL, 0, 0), NULL;
    protocol = pnv_json_scalar(out, "protocol");
    if (!g_str_equal(protocol, "vless") && !g_str_equal(protocol, "trojan") && !g_str_equal(protocol, "shadowsocks") &&
        !g_str_equal(protocol, "vmess")) {
        g_autofree char *what = g_strconcat("xray ", protocol, NULL);
        return fail(p, PNV_E_IMPORT_UNSUPPORTED, NULL, what, 0, 0), NULL;
    }
    service = g_str_equal(protocol, "trojan")        ? PNV_SERVICE_TROJAN
              : g_str_equal(protocol, "shadowsocks") ? PNV_SERVICE_SHADOWSOCKS
              : g_str_equal(protocol, "vmess")       ? PNV_SERVICE_VMESS
                                                     : PNV_SERVICE_VLESS;
    if (prefer && !g_str_equal(prefer, service))
        return fail(p, PNV_E_IMPORT_OTHER_SERVICE, NULL, service, 0, 0), NULL;
    stream = pnv_json_object(out, "streamSettings");
    chain = pnv_json_scalar(pnv_json_object(stream, "sockopt"), "dialerProxy");
    if (!chain)
        chain = pnv_json_scalar(pnv_json_object(out, "proxySettings"), "tag");
    if (chain)
        return fail(p, PNV_E_IMPORT_CHAIN, NULL, chain, 0, 0), NULL;
    if (!(import = g_str_equal(service, PNV_SERVICE_TROJAN)        ? xray_trojan(out, lists, p)
                   : g_str_equal(service, PNV_SERVICE_SHADOWSOCKS) ? xray_shadowsocks(out, p)
                   : g_str_equal(service, PNV_SERVICE_VMESS)       ? xray_vmess(out, lists, p)
                                                                   : xray_vless(out, lists, p)))
        return NULL;
    for (guint i = 0; i < length; i++) {
        JsonObject *o = element(outbounds, i);
        if (o && o != out && xray_proxy(o)) {
            g_autofree char *name = name_of(o, "protocol");
            warn(import, PNV_W_OUTBOUND_SKIPPED, NULL, name);
        }
    }
    take_dns(import, root);
    routing_skipped(import, array(pnv_json_object(root, "routing"), "rules"));
    return import;
}

/* ---- sing-box ---- */

static const char *const sb_not_proxy[] = {"direct", "block", "dns", "selector", "urltest", NULL};

static JsonObject *sb_tagged(JsonArray *outbounds, const char *tag)
{
    for (guint i = 0; tag && outbounds && i < json_array_get_length(outbounds); i++) {
        JsonObject *o = element(outbounds, i);
        g_autofree char *t = pnv_json_scalar(o, "tag");
        if (g_strcmp0(t, tag) == 0)
            return o;
    }
    return NULL;
}

static gboolean sb_is(JsonObject *o, const char *type)
{
    g_autofree char *t = pnv_json_scalar(o, "type");
    return g_strcmp0(t, type) == 0;
}

static gboolean sb_proxy(JsonObject *o)
{
    g_autofree char *t = pnv_json_scalar(o, "type");
    return t && !g_strv_contains(sb_not_proxy, t) && !g_str_equal(t, "shadowtls");
}

/* The outbound the default route ends in: route.final or the first outbound, through selectors (their default or
 * first member). urltest lets the core pick the server, so it is refused unless it has one member. */
static JsonObject *sb_default(JsonObject *root, JsonArray *outbounds, PnvProblem *p)
{
    g_autofree char *final = pnv_json_scalar(pnv_json_object(root, "route"), "final");
    JsonObject *o = final ? sb_tagged(outbounds, final) : element(outbounds, 0);

    if (final && !o)
        return fail(p, PNV_E_MISSING, final, NULL, 0, 0), NULL;
    for (guint hop = 0; o && (sb_is(o, "selector") || sb_is(o, "urltest")); hop++) {
        JsonArray *members = array(o, "outbounds");
        g_autofree char *tag = pnv_json_scalar(o, "tag");
        g_autofree char *next = sb_is(o, "selector") ? pnv_json_scalar(o, "default") : NULL;

        if (hop >= MAX_HOPS)
            return fail(p, PNV_E_IMPORT_CHAIN, NULL, tag, 0, 0), NULL;
        if (sb_is(o, "urltest") && members && json_array_get_length(members) > 1)
            return fail(p, PNV_E_IMPORT_SEVERAL, NULL, tag, 0, 0), NULL;
        if (!next && members && json_array_get_length(members))
            next = g_strdup(json_array_get_string_element(members, 0));
        if (!(o = sb_tagged(outbounds, next)))
            return fail(p, PNV_E_MISSING, next ? next : tag, NULL, 0, 0), NULL;
    }
    /* A direct default with the proxy behind rules: the first proxy outbound. */
    for (guint i = 0; o && !sb_proxy(o) && i < json_array_get_length(outbounds); i++)
        o = element(outbounds, i);
    if (!o || !sb_proxy(o))
        return fail(p, PNV_E_MISSING, "outbounds", NULL, 0, 0), NULL;
    return o;
}

/* tls: server_name, alpn, insecure, and the uTLS fingerprint where the profile has one; the rest through extra. */
static void sb_tls(PnvImport *import, JsonObject *extra, JsonObject *tls, gboolean utls, const PnvList *lists)
{
    static const char *const known[] = {"enabled", "server_name", "alpn", "insecure", "utls", NULL};
    g_autofree char *sni = pnv_json_scalar(tls, "server_name");
    JsonArray *alpn = array(tls, "alpn");

    if (!tls)
        return;
    /* TLS sends no SNI for an address. */
    if (sni && g_hostname_is_ip_address(sni))
        warn(import, PNV_W_DROPPED, "tls.server_name", NULL);
    else
        put(import->data, "tls-sni", g_steal_pointer(&sni));
    if (alpn) {
        g_autoptr(GString) s = g_string_new(NULL);
        for (guint i = 0; i < json_array_get_length(alpn); i++) {
            JsonNode *e = json_array_get_element(alpn, i);
            if (JSON_NODE_HOLDS_VALUE(e) && json_node_get_value_type(e) == G_TYPE_STRING)
                g_string_append_printf(s, "%s%s", s->len ? "," : "", json_node_get_string(e));
        }
        put(import->data, "tls-alpn", g_strdup(s->str));
    } else {
        put(import->data, "tls-alpn", pnv_json_scalar(tls, "alpn"));
    }
    if (is_true(tls, "insecure"))
        put(import->data, "tls-insecure", g_strdup("yes"));
    if (pnv_json_object(tls, "utls")) {
        if (utls && is_true(pnv_json_object(tls, "utls"), "enabled"))
            put_fingerprint(import, pnv_json_scalar(pnv_json_object(tls, "utls"), "fingerprint"), "tls.utls", lists);
        else if (!utls)
            warn(import, PNV_W_DROPPED, "tls.utls", NULL);
    }
    rest_to_extra(import, extra, tls, "tls", known, lists);
}

static void sb_server(PnvImport *import, JsonObject *o)
{
    put(import->data, "server", pnv_json_scalar(o, "server"));
    put(import->data, "port", pnv_json_scalar(o, "server_port"));
}

static PnvImport *sb_hysteria2(JsonObject *o, const PnvList *lists, PnvProblem *p)
{
    static const char *const known[] = {"type", "tag", "server", "server_port", "server_ports", "hop_interval",
                                        "password", "up_mbps", "down_mbps", "obfs", "tls", NULL};
    g_autoptr(PnvImport) import = pnv_import_new(PNV_SERVICE_HYSTERIA2);
    g_autoptr(JsonObject) extra = json_object_new();
    JsonArray *ranges = array(o, "server_ports");
    JsonObject *obfs = pnv_json_object(o, "obfs");

    put(import->data, "server", pnv_json_scalar(o, "server"));
    if (ranges) {
        g_autoptr(GString) s = g_string_new(NULL);
        for (guint i = 0; i < json_array_get_length(ranges); i++) {
            JsonNode *e = json_array_get_element(ranges, i);
            g_auto(GStrv) ends = NULL;
            if (!JSON_NODE_HOLDS_VALUE(e) || json_node_get_value_type(e) != G_TYPE_STRING)
                return fail(p, PNV_E_BAD_PORTS, "server_ports", NULL, i, 0), NULL;
            /* sing-box writes a:b; a:a is one port. */
            ends = g_strsplit(json_node_get_string(e), ":", 2);
            g_string_append_printf(s, "%s%s", s->len ? "," : "", ends[0]);
            if (ends[0] && ends[1] && !g_str_equal(ends[0], ends[1]))
                g_string_append_printf(s, "-%s", ends[1]);
        }
        put(import->data, "ports", g_strdup(s->str));
    } else {
        put(import->data, "ports", pnv_json_scalar(o, "server_port"));
    }
    if (json_object_has_member(o, "hop_interval")) {
        char *interval = seconds(o, "hop_interval");
        if (interval)
            put(import->data, "hop-interval", interval);
        else
            warn(import, PNV_W_DROPPED, "hop_interval", NULL);
    }
    put(import->secrets, "password", pnv_json_scalar(o, "password"));
    put(import->data, "up-mbps", pnv_json_scalar(o, "up_mbps"));
    put(import->data, "down-mbps", pnv_json_scalar(o, "down_mbps"));
    if (obfs) {
        g_autofree char *type = pnv_json_scalar(obfs, "type");
        if (g_strcmp0(type, "salamander") != 0)
            return fail(p, PNV_E_IMPORT_UNSUPPORTED, NULL, type ? type : "obfs", 0, 0), NULL;
        put(import->data, "obfs", g_steal_pointer(&type));
        put(import->secrets, "obfs-password", pnv_json_scalar(obfs, "password"));
    }
    sb_tls(import, extra, pnv_json_object(o, "tls"), FALSE, lists);
    rest_to_extra(import, extra, o, NULL, known, lists);
    put_json(import, "extra", extra);
    return g_steal_pointer(&import);
}

static PnvImport *sb_tuic(JsonObject *o, const PnvList *lists, PnvProblem *p)
{
    static const char *const known[] = {"type", "tag", "server", "server_port", "uuid", "password",
                                        "congestion_control", "udp_relay_mode", "udp_over_stream",
                                        "zero_rtt_handshake", "heartbeat", "tls", NULL};
    g_autoptr(PnvImport) import = pnv_import_new(PNV_SERVICE_TUIC);
    g_autoptr(JsonObject) extra = json_object_new();
    g_autofree char *relay = pnv_json_scalar(o, "udp_relay_mode");

    sb_server(import, o);
    put(import->secrets, "uuid", pnv_json_scalar(o, "uuid"));
    put(import->secrets, "password", pnv_json_scalar(o, "password"));
    put(import->data, "congestion-control", pnv_json_scalar(o, "congestion_control"));
    if (is_true(o, "udp_over_stream")) {
        /* sing-box refuses both. */
        if (relay)
            return fail(p, PNV_E_IMPORT_UNSUPPORTED, NULL, "udp_over_stream with udp_relay_mode", 0, 0), NULL;
        relay = g_strdup("stream");
    }
    put(import->data, "udp-relay-mode", g_steal_pointer(&relay));
    if (is_true(o, "zero_rtt_handshake"))
        put(import->data, "zero-rtt", g_strdup("yes"));
    if (json_object_has_member(o, "heartbeat")) {
        char *heartbeat = seconds(o, "heartbeat");
        if (heartbeat)
            put(import->data, "heartbeat", heartbeat);
        else
            warn(import, PNV_W_DROPPED, "heartbeat", NULL);
    }
    sb_tls(import, extra, pnv_json_object(o, "tls"), FALSE, lists);
    rest_to_extra(import, extra, o, NULL, known, lists);
    put_json(import, "extra", extra);
    return g_steal_pointer(&import);
}

/* sing-box's Shadowsocks alone (9.16b); a plugin runs a program, so it is refused. */
static PnvImport *sb_shadowsocks(JsonObject *o, const PnvList *lists, PnvProblem *p)
{
    static const char *const known[] = {"type", "tag", "server", "server_port", "method", "password", "udp_over_tcp",
                                        NULL};
    g_autoptr(PnvImport) import = pnv_import_new(PNV_SERVICE_SHADOWSOCKS);
    g_autoptr(JsonObject) extra = json_object_new();
    JsonNode *uot = json_object_get_member(o, "udp_over_tcp");

    if (json_object_has_member(o, "plugin"))
        return fail(p, PNV_E_IMPORT_UNSUPPORTED, NULL, "shadowsocks with a plugin", 0, 0), NULL;
    sb_server(import, o);
    put(import->data, "ss-method", pnv_json_scalar(o, "method"));
    put(import->secrets, "password", pnv_json_scalar(o, "password"));
    /* udp_over_tcp is true or an object with enabled. */
    if (uot && ((JSON_NODE_HOLDS_VALUE(uot) && json_node_get_value_type(uot) == G_TYPE_BOOLEAN && json_node_get_boolean(uot)) ||
                (JSON_NODE_HOLDS_OBJECT(uot) && is_true(json_node_get_object(uot), "enabled"))))
        put(import->data, "udp-over-tcp", g_strdup("yes"));
    rest_to_extra(import, extra, o, NULL, known, lists);
    put_json(import, "extra", extra);
    return g_steal_pointer(&import);
}

/* sing-box's Trojan (9.16a): TLS or Reality; no transport, ws or grpc. */
static PnvImport *sb_trojan(JsonObject *o, const PnvList *lists, PnvProblem *p)
{
    static const char *const known[] = {"type", "tag", "server", "server_port", "password", "tls", "transport", NULL};
    g_autoptr(PnvImport) import = pnv_import_new(PNV_SERVICE_TROJAN);
    g_autoptr(JsonObject) extra = json_object_new();
    JsonObject *tls = pnv_json_object(o, "tls"), *reality = pnv_json_object(tls, "reality");
    JsonObject *transport = pnv_json_object(o, "transport");
    g_autofree char *type = pnv_json_scalar(transport, "type");

    if (!tls || !is_true(tls, "enabled"))
        return fail(p, PNV_E_IMPORT_UNSUPPORTED, NULL, "trojan without tls", 0, 0), NULL;
    if (transport && g_strcmp0(type, "ws") != 0 && g_strcmp0(type, "grpc") != 0) {
        g_autofree char *what = g_strconcat("sing-box trojan over ", type ? type : "a transport", NULL);
        return fail(p, PNV_E_IMPORT_UNSUPPORTED, NULL, what, 0, 0), NULL;
    }
    sb_server(import, o);
    put(import->secrets, "password", pnv_json_scalar(o, "password"));
    if (reality && is_true(reality, "enabled")) {
        put(import->data, "reality-pbk", pnv_json_scalar(reality, "public_key"));
        put(import->data, "reality-sid", pnv_json_scalar(reality, "short_id"));
        json_object_remove_member(tls, "reality");
    }
    sb_tls(import, extra, tls, TRUE, lists);
    if (type) {
        put(import->data, "transport", g_strdup(type));
        if (g_str_equal(type, "ws")) {
            put(import->data, "ws-path", pnv_json_scalar(transport, "path"));
            put(import->data, "ws-host", pnv_json_scalar(pnv_json_object(transport, "headers"), "Host"));
        } else {
            put(import->data, "grpc-service", pnv_json_scalar(transport, "service_name"));
        }
    }
    rest_to_extra(import, extra, o, NULL, known, lists);
    put_json(import, "extra", extra);
    return g_steal_pointer(&import);
}

static PnvImport *sb_anytls(JsonObject *o, const PnvList *lists)
{
    static const char *const known[] = {"type", "tag", "server", "server_port", "password", "tls", NULL};
    g_autoptr(PnvImport) import = pnv_import_new(PNV_SERVICE_ANYTLS);
    g_autoptr(JsonObject) extra = json_object_new();

    sb_server(import, o);
    put(import->secrets, "password", pnv_json_scalar(o, "password"));
    sb_tls(import, extra, pnv_json_object(o, "tls"), TRUE, lists);
    rest_to_extra(import, extra, o, NULL, known, lists);
    put_json(import, "extra", extra);
    return g_steal_pointer(&import);
}

/* VLESS (9.10, 10.8): sing-box has no XHTTP; Reality without a transport or over gRPC, TLS without one (from 0.6.1)
 * or over ws, grpc or httpupgrade, as the vless:// import takes them. */
static PnvImport *sb_vless(JsonObject *o, const PnvList *lists, PnvProblem *p)
{
    static const char *const known[] = {"type", "tag", "server", "server_port", "uuid", "flow", "packet_encoding",
                                        "tls", "transport", NULL};
    static const char *const tls_known[] = {"enabled", "server_name", "utls", "reality", "alpn", "insecure", NULL};
    static const char *const transports[] = {"ws", "grpc", "httpupgrade", NULL};
    g_autoptr(PnvImport) import = pnv_import_new(PNV_SERVICE_VLESS);
    g_autoptr(JsonObject) extra = json_object_new();
    JsonObject *tls = pnv_json_object(o, "tls"), *reality = pnv_json_object(tls, "reality");
    JsonObject *transport = pnv_json_object(o, "transport");
    g_autofree char *flow = pnv_json_scalar(o, "flow"), *type = pnv_json_scalar(transport, "type");
    gboolean is_reality = reality && is_true(reality, "enabled");
    JsonObjectIter it;
    const char *name;
    JsonNode *node;

    if (transport && !g_strv_contains(transports, type ? type : "")) {
        g_autofree char *what = g_strconcat("sing-box vless over ", type ? type : "a transport", NULL);
        return fail(p, PNV_E_IMPORT_UNSUPPORTED, NULL, what, 0, 0), NULL;
    }
    if (!tls || !is_true(tls, "enabled") || (is_reality && type && !g_str_equal(type, "grpc")))
        return fail(p, PNV_E_IMPORT_NOT_REALITY, "tls", NULL, 0, 0), NULL;
    if (!is_reality && is_true(tls, "insecure"))
        return fail(p, PNV_E_IMPORT_INSECURE, "tls.insecure", NULL, 0, 0), NULL;
    sb_server(import, o);
    put(import->data, "transport", g_strdup(type ? type : "raw"));
    if (!transport && flow && *flow)
        put(import->data, "flow", g_steal_pointer(&flow));
    else if (flow && *flow)
        warn(import, PNV_W_DROPPED, "flow", NULL);
    put(import->secrets, "uuid", pnv_json_scalar(o, "uuid"));
    put(import->data, "tls-sni", pnv_json_scalar(tls, "server_name"));
    if (is_reality) {
        put(import->data, "reality-pbk", pnv_json_scalar(reality, "public_key"));
        put(import->data, "reality-sid", pnv_json_scalar(reality, "short_id"));
    } else {
        JsonArray *alpn = array(tls, "alpn");
        put(import->data, "security", g_strdup("tls"));
        if (alpn) {
            g_autoptr(GString) s = g_string_new(NULL);
            for (guint i = 0; i < json_array_get_length(alpn); i++)
                g_string_append_printf(s, "%s%s", s->len ? "," : "", json_array_get_string_element(alpn, i));
            put(import->data, "tls-alpn", g_strdup(s->str));
        }
    }
    if (is_true(pnv_json_object(tls, "utls"), "enabled"))
        put_fingerprint(import, pnv_json_scalar(pnv_json_object(tls, "utls"), "fingerprint"), "tls.utls", lists);
    if (g_strcmp0(type, "ws") == 0 || g_strcmp0(type, "httpupgrade") == 0) {
        gboolean ws = g_str_equal(type, "ws");
        g_autofree char *host = pnv_json_scalar(transport, "host");
        put(import->data, ws ? "ws-path" : "httpupgrade-path", pnv_json_scalar(transport, "path"));
        put(import->data, ws ? "ws-host" : "httpupgrade-host",
            host ? g_steal_pointer(&host) : pnv_json_scalar(pnv_json_object(transport, "headers"), "Host"));
    } else if (g_strcmp0(type, "grpc") == 0) {
        put(import->data, "grpc-service", pnv_json_scalar(transport, "service_name"));
    }
    json_object_iter_init_ordered(&it, tls);
    while (json_object_iter_next_ordered(&it, &name, &node))
        if (!g_strv_contains(tls_known, name))
            warn(import, PNV_W_DROPPED, name, NULL);
    /* packet_encoding is xudp, which xray uses for VLESS by itself. */
    json_object_iter_init_ordered(&it, o);
    while (json_object_iter_next_ordered(&it, &name, &node))
        if (!g_strv_contains(known, name))
            warn(import, PNV_W_DROPPED, name, NULL);
    put_json(import, "extra", extra);
    return g_steal_pointer(&import);
}

/* sing-box's VMess (10.10): alter_id 0; no transport, ws, grpc or httpupgrade; TLS or none. */
static PnvImport *sb_vmess(JsonObject *o, const PnvList *lists, PnvProblem *p)
{
    static const char *const known[] = {"type", "tag", "server", "server_port", "uuid", "security", "alter_id", "tls",
                                        "transport", "packet_encoding", NULL};
    static const char *const transports[] = {"ws", "grpc", "httpupgrade", NULL};
    g_autoptr(PnvImport) import = pnv_import_new(PNV_SERVICE_VMESS);
    g_autoptr(JsonObject) extra = json_object_new();
    JsonObject *tls = pnv_json_object(o, "tls"), *transport = pnv_json_object(o, "transport");
    g_autofree char *type = pnv_json_scalar(transport, "type"), *aid = pnv_json_scalar(o, "alter_id");

    if (transport && !g_strv_contains(transports, type ? type : "")) {
        g_autofree char *what = g_strconcat("sing-box vmess over ", type ? type : "a transport", NULL);
        return fail(p, PNV_E_IMPORT_UNSUPPORTED, NULL, what, 0, 0), NULL;
    }
    if (aid && !g_str_equal(aid, "0"))
        return fail(p, PNV_E_IMPORT_UNSUPPORTED, NULL, "alterId", 0, 0), NULL;
    if (pnv_json_object(tls, "reality"))
        return fail(p, PNV_E_IMPORT_UNSUPPORTED, NULL, "vmess with reality", 0, 0), NULL;
    sb_server(import, o);
    put(import->secrets, "uuid", pnv_json_scalar(o, "uuid"));
    put(import->data, "cipher", pnv_json_scalar(o, "security"));
    if (type)
        put(import->data, "transport", g_strdup(type));
    if (tls && is_true(tls, "enabled")) {
        put(import->data, "security", g_strdup("tls"));
        sb_tls(import, extra, tls, TRUE, lists);
    }
    if (g_strcmp0(type, "ws") == 0) {
        put(import->data, "ws-path", pnv_json_scalar(transport, "path"));
        put(import->data, "ws-host", pnv_json_scalar(pnv_json_object(transport, "headers"), "Host"));
    } else if (g_strcmp0(type, "httpupgrade") == 0) {
        put(import->data, "httpupgrade-path", pnv_json_scalar(transport, "path"));
        put(import->data, "httpupgrade-host", pnv_json_scalar(transport, "host"));
    } else if (g_strcmp0(type, "grpc") == 0) {
        put(import->data, "grpc-service", pnv_json_scalar(transport, "service_name"));
    }
    rest_to_extra(import, extra, o, NULL, known, lists);
    put_json(import, "extra", extra);
    return g_steal_pointer(&import);
}

/* The pair the daemon writes (8.15): Shadowsocks, detouring through ShadowTLS, which dials the server. */
static PnvImport *sb_shadowtls(JsonObject *ss, JsonObject *stls, const PnvList *lists, PnvProblem *p)
{
    static const char *const ss_known[] = {"type", "tag", "detour", "method", "password", "udp_over_tcp", NULL};
    static const char *const known[] = {"type", "tag", "server", "server_port", "version", "password", "tls", NULL};
    g_autoptr(PnvImport) import = pnv_import_new(PNV_SERVICE_SHADOWTLS);
    g_autoptr(JsonObject) extra = json_object_new();
    JsonObjectIter it;
    const char *name;
    JsonNode *node;

    if (json_object_has_member(ss, "plugin"))
        return fail(p, PNV_E_IMPORT_UNSUPPORTED, NULL, "shadowsocks plugin", 0, 0), NULL;
    put(import->data, "ss-method", pnv_json_scalar(ss, "method"));
    put(import->secrets, "ss-password", pnv_json_scalar(ss, "password"));
    json_object_iter_init_ordered(&it, ss);
    while (json_object_iter_next_ordered(&it, &name, &node))
        if (!g_strv_contains(ss_known, name))
            warn(import, PNV_W_DROPPED, name, NULL);
    sb_server(import, stls);
    put(import->data, "shadowtls-version", pnv_json_scalar(stls, "version"));
    put(import->secrets, "password", pnv_json_scalar(stls, "password"));
    sb_tls(import, extra, pnv_json_object(stls, "tls"), TRUE, lists);
    rest_to_extra(import, extra, stls, NULL, known, lists);
    put_json(import, "extra", extra);
    return g_steal_pointer(&import);
}

static PnvImport *import_singbox(JsonObject *root, const char *prefer, const PnvList *lists, PnvProblem *p)
{
    static const struct {
        const char *type, *service;
    } types[] = {{"hysteria2", PNV_SERVICE_HYSTERIA2},
                 {"tuic", PNV_SERVICE_TUIC},
                 {"anytls", PNV_SERVICE_ANYTLS},
                 {"trojan", PNV_SERVICE_TROJAN},
                 {"shadowsocks", PNV_SERVICE_SHADOWTLS},
                 {"vless", PNV_SERVICE_VLESS},
                 {"vmess", PNV_SERVICE_VMESS}};
    JsonArray *outbounds = array(root, "outbounds");
    JsonObject *o = sb_default(root, outbounds, p), *via = NULL;
    g_autofree char *type = NULL, *tag = NULL, *detour = NULL;
    const char *service = NULL;
    PnvImport *import;

    if (!o)
        return NULL;
    type = pnv_json_scalar(o, "type");
    tag = pnv_json_scalar(o, "tag");
    detour = pnv_json_scalar(o, "detour");
    via = detour ? sb_tagged(outbounds, detour) : NULL;
    if (detour && !via)
        return fail(p, PNV_E_MISSING, detour, NULL, 0, 0), NULL;
    for (guint i = 0; i < G_N_ELEMENTS(types); i++)
        if (g_str_equal(type, types[i].type))
            service = types[i].service;
    if (via && sb_is(via, "shadowtls") && !g_str_equal(type, "shadowsocks")) {
        g_autofree char *what = g_strconcat("shadowtls with ", type, NULL);
        return fail(p, PNV_E_IMPORT_UNSUPPORTED, NULL, what, 0, 0), NULL;
    }
    /* Shadowsocks alone (9.16b), or under ShadowTLS. */
    if (g_str_equal(type, "shadowsocks") && !(via && sb_is(via, "shadowtls")))
        service = PNV_SERVICE_SHADOWSOCKS;
    if (!service) {
        g_autofree char *what = g_strconcat("sing-box ", type, NULL);
        return fail(p, PNV_E_IMPORT_UNSUPPORTED, NULL, what, 0, 0), NULL;
    }
    /* One outbound per profile, two for ShadowTLS: any further detour is a chain the profile cannot hold. */
    if (via && !sb_is(via, "shadowtls"))
        return fail(p, PNV_E_IMPORT_CHAIN, NULL, detour, 0, 0), NULL;
    if (via && json_object_has_member(via, "detour")) {
        g_autofree char *next = pnv_json_scalar(via, "detour");
        return fail(p, PNV_E_IMPORT_CHAIN, NULL, next ? next : detour, 0, 0), NULL;
    }
    if (prefer && !g_str_equal(prefer, service))
        return fail(p, PNV_E_IMPORT_OTHER_SERVICE, NULL, service, 0, 0), NULL;
    if (g_str_equal(service, PNV_SERVICE_HYSTERIA2))
        import = sb_hysteria2(o, lists, p);
    else if (g_str_equal(service, PNV_SERVICE_TUIC))
        import = sb_tuic(o, lists, p);
    else if (g_str_equal(service, PNV_SERVICE_ANYTLS))
        import = sb_anytls(o, lists);
    else if (g_str_equal(service, PNV_SERVICE_TROJAN))
        import = sb_trojan(o, lists, p);
    else if (g_str_equal(service, PNV_SERVICE_SHADOWSOCKS))
        import = sb_shadowsocks(o, lists, p);
    else if (g_str_equal(service, PNV_SERVICE_VLESS))
        import = sb_vless(o, lists, p);
    else if (g_str_equal(service, PNV_SERVICE_VMESS))
        import = sb_vmess(o, lists, p);
    else
        import = sb_shadowtls(o, via, lists, p);
    if (!import)
        return NULL;
    for (guint i = 0; i < json_array_get_length(outbounds); i++) {
        JsonObject *other = element(outbounds, i);
        if (other && other != o && sb_proxy(other)) {
            g_autofree char *name = name_of(other, "type");
            warn(import, PNV_W_OUTBOUND_SKIPPED, NULL, name);
        }
    }
    take_dns(import, root);
    {
        JsonObject *route = pnv_json_object(root, "route");
        JsonArray *rules = array(route, "rules");
        routing_skipped(import, rules && json_array_get_length(rules) ? rules : array(route, "rule_set"));
    }
    return import;
}

PnvImport *pnv_import_client_json(const char *text, const char *prefer, const PnvList *lists, PnvProblem *p)
{
    g_autoptr(JsonParser) parser = NULL;
    JsonObject *root, *first;

    while (g_ascii_isspace(*text))
        text++;
    if (!(parser = pnv_json_parse("json", text, strlen(text), PNV_E_JSON_NOT_OBJECT, &root, p)))
        return NULL;
    first = element(array(root, "outbounds"), 0);
    if (!first)
        return fail(p, PNV_E_MISSING, "outbounds", NULL, 0, 0), NULL;
    /* xray names an outbound's protocol "protocol", sing-box "type". */
    if (json_object_has_member(first, "protocol"))
        return pnv_import_xray(root, prefer, lists, p);
    return import_singbox(root, prefer, lists, p);
}
