/* SPDX-License-Identifier: MIT */
/* AmneziaVPN's vpn:// (8.18, 8.19; design.md, "Decided for 0.2.0"), as amnezia-client (dev, 2026-11) writes and
 * reads it in exportController.cpp and importController.cpp: base64url of Qt's qCompress() (a 4-byte length, then
 * zlib) of the server's JSON. Its containers carry the client config in last_config, a JSON string. The AmneziaWG
 * fields become a .conf for the parser of 6.6, so they get its allowlist, address and IPv6 rules; the Xray client
 * JSON (xrayProtocolConfig.cpp) fills the VLESS fields. Links that hand over a server, subscription keys and backups
 * are refused by name, and nothing from them is kept. */
#include <string.h>

#include <gio/gio.h>
#include <json-glib/json-glib.h>

#include "private.h"

#define MAX_DEPTH 16
#define FORMAT_VERSION 1

static const struct {
    const char *name, *key, *service;
} containers[] = {
    {"amnezia-awg", "awg", PNV_SERVICE_AMNEZIAWG},
    {"amnezia-awg2", "awg", PNV_SERVICE_AMNEZIAWG},
    {"amnezia-xray", "xray", PNV_SERVICE_VLESS},
};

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

/* base64url or base64, padded or not; spaces and line breaks of a wrapped paste are skipped. */
static GBytes *unbase64(const char *text, PnvProblem *p)
{
    g_autoptr(GString) s = g_string_new(NULL);
    guint padding = 0;
    gsize size;
    guchar *raw;

    for (const char *c = text; *c; c++) {
        if (g_ascii_isspace(*c))
            continue;
        if (*c == '=')
            padding++;
        else if (padding)
            return fail(p, PNV_E_IMPORT_BAD_LINK, NULL, "base64", 0, 0), NULL;
        else if (g_ascii_isalnum(*c) || *c == '+' || *c == '/')
            g_string_append_c(s, *c);
        else if (*c == '-' || *c == '_')
            g_string_append_c(s, *c == '-' ? '+' : '/');
        else
            return fail(p, PNV_E_IMPORT_BAD_LINK, NULL, "base64", 0, 0), NULL;
    }
    if (!s->len || s->len % 4 == 1 || padding > 2)
        return fail(p, PNV_E_IMPORT_BAD_LINK, NULL, "base64", 0, 0), NULL;
    while (s->len % 4)
        g_string_append_c(s, '=');
    raw = g_base64_decode(s->str, &size);
    return g_bytes_new_take(raw, size);
}

/* qCompress(): a big-endian length, which is untrusted (AmneziaVPN's API keys put 0x000000ff there), then a zlib
 * stream, inflated to at most PNV_IMPORT_MAX_SIZE. Bytes without a zlib header are returned as they are, as
 * AmneziaVPN takes them. NUL-terminated. */
static GByteArray *inflate(GBytes *bytes, PnvProblem *p)
{
    gsize size;
    const guchar *in = g_bytes_get_data(bytes, &size);
    g_autoptr(GConverter) z = NULL;
    g_autoptr(GByteArray) out = g_byte_array_new();
    guchar buf[8192];

    if (size < 6 || in[4] != 0x78 || ((in[4] << 8) | in[5]) % 31) {
        g_byte_array_append(out, in, size);
        g_byte_array_append(out, (const guchar *)"", 1);
        return g_steal_pointer(&out);
    }
    z = G_CONVERTER(g_zlib_decompressor_new(G_ZLIB_COMPRESSOR_FORMAT_ZLIB));
    in += 4;
    size -= 4;
    for (;;) {
        g_autoptr(GError) error = NULL;
        gsize read = 0, written = 0;
        GConverterResult r =
            g_converter_convert(z, in, size, buf, sizeof buf, G_CONVERTER_INPUT_AT_END, &read, &written, &error);

        if (r == G_CONVERTER_ERROR || (!read && !written && r != G_CONVERTER_FINISHED))
            return fail(p, PNV_E_IMPORT_BAD_LINK, NULL, "compression", 0, 0), NULL;
        in += read;
        size -= read;
        g_byte_array_append(out, buf, written);
        if (out->len > PNV_IMPORT_MAX_SIZE)
            return fail(p, PNV_E_IMPORT_TOO_LARGE, NULL, NULL, 0, PNV_IMPORT_MAX_SIZE), NULL;
        if (r == G_CONVERTER_FINISHED)
            break;
    }
    g_byte_array_append(out, (const guchar *)"", 1);
    return g_steal_pointer(&out);
}

/* One level of the link's JSON: UTF-8 with no control characters but JSON's whitespace, nested at most MAX_DEPTH,
 * an object. */
static JsonParser *parse(const char *key, const char *text, gsize size, JsonObject **out, PnvProblem *p)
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
    /* Several servers: AmneziaVPN reads one at a time. */
    if (root && JSON_NODE_HOLDS_ARRAY(root) && g_str_equal(key, PNV_IMPORT_AMNEZIA))
        return fail(p, PNV_E_IMPORT_BACKUP, NULL, NULL, 0, 0), NULL;
    if (!root || !JSON_NODE_HOLDS_OBJECT(root))
        return fail(p, PNV_E_JSON_NOT_OBJECT, key, NULL, 0, 0), NULL;
    *out = json_node_get_object(root);
    return g_steal_pointer(&parser);
}

/* A string member, or a whole number as text (AmneziaVPN writes most values as strings, the port as a number);
 * NULL when absent, empty or of another kind. */
static char *scalar(JsonObject *o, const char *name)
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

/* A line of the .conf built from the JSON: a value that would end the line or start a comment is refused, not
 * cut. */
static gboolean line(GString *conf, const char *key, const char *value, PnvProblem *p)
{
    if (!value)
        return TRUE;
    for (const char *c = value; *c; c++) {
        if ((guchar)*c < 0x20 || *c == 0x7f)
            return fail(p, PNV_E_CONTROL_CHAR, key, NULL, c - value, 0);
        if (*c == '#')
            return fail(p, PNV_E_IMPORT_BAD_LINK, NULL, key, 0, 0);
    }
    g_string_append_printf(conf, "%s = %s\n", key, value);
    return TRUE;
}

static const char *const awg_known[] = {"config", "hostName", "port", "client_ip", "client_priv_key",
                                        "client_pub_key", "clientId", "server_pub_key", "psk_key", "allowed_ips",
                                        "persistent_keep_alive", "mtu", "cascade_endpoint", "cascade_port",
                                        "isThirdPartyConfig", "transport_proto", NULL};

/* The client config's fields (awgProtocolConfig.cpp, AwgClientConfig::toJson), which AmneziaVPN connects with,
 * preferred over its config text; the text keeps $PRIMARY_DNS and $SECONDARY_DNS, so DNS comes from dns1 and
 * dns2. A config with no keys among its fields (none seen) is read from its text. */
static PnvImport *import_awg(JsonObject *top, JsonObject *awg, JsonObject *client, const PnvList *lists,
                             PnvProblem *p)
{
    g_autoptr(GString) conf = g_string_new("[Interface]\n");
    g_autoptr(GPtrArray) dns = g_ptr_array_new_with_free_func(g_free);
    g_autoptr(GPtrArray) dropped = g_ptr_array_new();
    g_autofree char *dns_line = NULL, *host = NULL, *port = NULL, *endpoint = NULL, *allowed = NULL;
    g_autofree char *priv = scalar(client, "client_priv_key"), *pub = scalar(client, "server_pub_key");
    PnvImport *import;
    JsonNode *ips;
    JsonObjectIter it;
    const char *name;
    JsonNode *node;

    for (guint i = 1; i <= 2; i++) {
        g_autofree char *key = g_strdup_printf("dns%u", i);
        char *value = scalar(top, key);
        if (value)
            g_ptr_array_add(dns, value);
    }
    g_ptr_array_add(dns, NULL);
    dns_line = g_strjoinv(", ", (char **)dns->pdata);
    if (!priv && !pub) {
        g_autofree char *text = scalar(client, "config");
        g_auto(GStrv) parts = NULL;
        if (!text)
            return fail(p, PNV_E_MISSING, "client_priv_key", NULL, 0, 0), NULL;
        parts = g_strsplit(text, "$PRIMARY_DNS", -1);
        g_free(text);
        text = g_strjoinv(dns->len > 1 ? (char *)dns->pdata[0] : "", parts);
        g_strfreev(parts);
        parts = g_strsplit(text, "$SECONDARY_DNS", -1);
        g_free(text);
        text = g_strjoinv(dns->len > 2 ? (char *)dns->pdata[1] : "", parts);
        return pnv_import_conf(text, lists, p);
    }

    {
        g_autofree char *address = scalar(client, "client_ip"), *mtu = scalar(client, "mtu");
        if (!line(conf, "Address", address, p) || !line(conf, "DNS", *dns_line ? dns_line : NULL, p) ||
            !line(conf, "PrivateKey", priv, p) || !line(conf, "MTU", mtu, p))
            return NULL;
    }
    /* The AmneziaWG parameters are capitalized, as in the .conf; the parser maps them by the allowlist. */
    json_object_iter_init(&it, client);
    while (json_object_iter_next(&it, &name, &node)) {
        g_autofree char *value = NULL;
        if (g_strv_contains(awg_known, name))
            continue;
        if (!g_ascii_isupper(name[0]) || strspn(name, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789") !=
                                              strlen(name)) {
            g_ptr_array_add(dropped, (gpointer)name);
            continue;
        }
        value = scalar(client, name);
        if (!line(conf, name, value, p))
            return NULL;
    }

    /* AmneziaVPN connects to the cascade's entry when there is one (connectionController.cpp). */
    host = scalar(client, "cascade_endpoint");
    if (!host)
        host = scalar(client, "hostName");
    if (!host)
        host = scalar(top, "hostName");
    port = scalar(client, "cascade_port");
    if (!port)
        port = scalar(client, "port");
    if (!port)
        port = scalar(awg, "port");
    if (host && port)
        endpoint = g_strdup_printf(strchr(host, ':') ? "[%s]:%s" : "%s:%s", host, port);
    ips = json_object_get_member(client, "allowed_ips");
    if (ips && JSON_NODE_HOLDS_ARRAY(ips)) {
        JsonArray *a = json_node_get_array(ips);
        g_autoptr(GString) s = g_string_new(NULL);
        for (guint i = 0; i < json_array_get_length(a); i++) {
            JsonNode *e = json_array_get_element(a, i);
            if (!JSON_NODE_HOLDS_VALUE(e) || json_node_get_value_type(e) != G_TYPE_STRING)
                return fail(p, PNV_E_BAD_CIDR, "allowed_ips", NULL, i, 0), NULL;
            g_string_append_printf(s, "%s%s", s->len ? ", " : "", json_node_get_string(e));
        }
        allowed = s->len ? g_strdup(s->str) : NULL;
    } else {
        allowed = scalar(client, "allowed_ips");
    }
    {
        g_autofree char *psk = scalar(client, "psk_key"), *keepalive = scalar(client, "persistent_keep_alive");
        g_string_append(conf, "[Peer]\n");
        if (!line(conf, "PublicKey", pub, p) || !line(conf, "PresharedKey", psk, p) ||
            !line(conf, "AllowedIPs", allowed, p) || !line(conf, "Endpoint", endpoint, p) ||
            !line(conf, "PersistentKeepalive", keepalive, p))
            return NULL;
    }
    import = pnv_import_conf(conf->str, lists, p);
    for (guint i = 0; import && i < dropped->len; i++) {
        PnvProblem w = {PNV_W_DROPPED, g_strdup(dropped->pdata[i]), NULL, 0, 0, 0};
        g_array_append_val(import->warnings, w);
    }
    return import;
}

/* Takes value. */
static void put(GHashTable *table, const char *key, char *value)
{
    if (value && *value)
        g_hash_table_replace(table, g_strdup(key), value);
    else
        g_free(value);
}

static JsonObject *object(JsonObject *o, const char *name)
{
    JsonNode *n = o ? json_object_get_member(o, name) : NULL;
    return n && JSON_NODE_HOLDS_OBJECT(n) ? json_node_get_object(n) : NULL;
}

static JsonObject *first_object(JsonObject *o, const char *name)
{
    JsonNode *n = o ? json_object_get_member(o, name) : NULL;
    JsonArray *a = n && JSON_NODE_HOLDS_ARRAY(n) ? json_node_get_array(n) : NULL;
    JsonNode *e = a && json_array_get_length(a) ? json_array_get_element(a, 0) : NULL;
    return e && JSON_NODE_HOLDS_OBJECT(e) ? json_node_get_object(e) : NULL;
}

static void set_path(JsonObject *root, const char *path, JsonNode *value)
{
    g_auto(GStrv) parts = g_strsplit(path, ".", -1);
    guint last = g_strv_length(parts) - 1;
    JsonObject *o = root;

    for (guint i = 0; i < last; i++) {
        if (!object(o, parts[i]))
            json_object_set_object_member(o, parts[i], json_object_new());
        o = object(o, parts[i]);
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

    set_path(one, path, value);
    node = json_node_init_object(json_node_alloc(), one);
    text = json_to_string(node, FALSE);
    if (lists && pnv_parse_extra(key, text, lists, prefix, NULL, NULL))
        set_path(extra, path, value);
    else
        warn(import, PNV_W_DROPPED, path, NULL);
}

static void put_json(PnvImport *import, const char *key, JsonObject *o)
{
    g_autoptr(JsonNode) node = NULL;

    if (!json_object_get_size(o))
        return;
    node = json_node_init_object(json_node_alloc(), o);
    put(import->data, key, json_to_string(node, FALSE));
}

/* The Xray client JSON of an amnezia-xray container (xrayProtocolConfig.cpp, toClientOutboundJson): the first VLESS
 * outbound, with vnext/users or the flat settings of newer Xray, XHTTP and Reality only. */
static PnvImport *import_xray(JsonObject *top, JsonObject *client, const PnvList *lists, PnvProblem *p)
{
    static const char *const outbound_known[] = {"protocol", "settings", "streamSettings", "mux", "tag", NULL};
    static const char *const stream_known[] = {"network", "security", "realitySettings", "xhttpSettings", "sockopt",
                                               NULL};
    g_autoptr(PnvImport) import = pnv_import_new(PNV_SERVICE_VLESS);
    g_autoptr(JsonObject) extra = json_object_new(), xhttp_extra = json_object_new();
    g_autofree char *network = NULL, *security = NULL, *fingerprint = NULL;
    JsonObject *out = NULL, *settings, *server, *user, *stream, *reality, *xhttp;
    JsonNode *outbounds = json_object_get_member(client, "outbounds");
    JsonObjectIter it;
    const char *name;
    JsonNode *node;

    for (guint i = 0; outbounds && JSON_NODE_HOLDS_ARRAY(outbounds) && !out &&
                      i < json_array_get_length(json_node_get_array(outbounds));
         i++) {
        JsonNode *e = json_array_get_element(json_node_get_array(outbounds), i);
        g_autofree char *protocol = JSON_NODE_HOLDS_OBJECT(e) ? scalar(json_node_get_object(e), "protocol") : NULL;
        if (g_strcmp0(protocol, "vless") == 0)
            out = json_node_get_object(e);
    }
    if (!out)
        return fail(p, PNV_E_IMPORT_UNSUPPORTED, NULL, "xray without a vless outbound", 0, 0), NULL;
    settings = object(out, "settings");
    server = first_object(settings, "vnext");
    server = server ? server : settings;
    user = server == settings ? settings : first_object(server, "users");
    stream = object(out, "streamSettings");
    network = scalar(stream, "network");
    security = scalar(stream, "security");
    if (g_strcmp0(network, "xhttp") != 0)
        return fail(p, PNV_E_IMPORT_NOT_REALITY, "network", NULL, 0, 0), NULL;
    if (g_strcmp0(security, "reality") != 0)
        return fail(p, PNV_E_IMPORT_NOT_REALITY, "security", NULL, 0, 0), NULL;

    put(import->data, "server", scalar(server, "address"));
    put(import->data, "port", scalar(server, "port"));
    put(import->secrets, "uuid", scalar(user, "id"));
    put(import->data, "encryption", scalar(user, "encryption"));
    /* Vision is for raw TCP; AmneziaVPN sets it only there. */
    if (user && json_object_has_member(user, "flow"))
        warn(import, PNV_W_DROPPED, "flow", NULL);

    reality = object(stream, "realitySettings");
    put(import->data, "tls-sni", scalar(reality, "serverName"));
    put(import->data, "reality-pbk", scalar(reality, "publicKey"));
    put(import->data, "reality-sid", scalar(reality, "shortId"));
    put(import->data, "reality-spx", scalar(reality, "spiderX"));
    fingerprint = scalar(reality, "fingerprint");
    if (fingerprint) {
        g_autofree char *entry = g_strconcat("tls-fingerprint/", fingerprint, NULL);
        if (lists && pnv_list_contains(lists, entry))
            put(import->data, "tls-fingerprint", g_steal_pointer(&fingerprint));
        else
            warn(import, PNV_W_DROPPED, "fingerprint", NULL);
    }
    if (reality) {
        json_object_iter_init(&it, reality);
        while (json_object_iter_next(&it, &name, &node)) {
            g_autofree char *path = g_strconcat("streamSettings.realitySettings.", name, NULL);
            if (!g_strv_contains((const char *const[]){"serverName", "publicKey", "shortId", "spiderX", "fingerprint",
                                                         NULL},
                                 name))
                to_extra(import, extra, "extra", "extra/", path, node, lists);
        }
    }

    xhttp = object(stream, "xhttpSettings");
    put(import->data, "xhttp-host", scalar(xhttp, "host"));
    put(import->data, "xhttp-path", scalar(xhttp, "path"));
    put(import->data, "xhttp-mode", scalar(xhttp, "mode"));
    if (xhttp) {
        json_object_iter_init(&it, xhttp);
        while (json_object_iter_next(&it, &name, &node)) {
            if (g_str_equal(name, "host") || g_str_equal(name, "path") || g_str_equal(name, "mode"))
                continue;
            /* Xray's xhttpSettings.extra holds the same settings. */
            if (g_str_equal(name, "extra") && JSON_NODE_HOLDS_OBJECT(node)) {
                JsonObjectIter inner;
                const char *inner_name;
                JsonNode *inner_node;
                json_object_iter_init(&inner, json_node_get_object(node));
                while (json_object_iter_next(&inner, &inner_name, &inner_node))
                    to_extra(import, xhttp_extra, "xhttp-extra", "xhttp-extra/", inner_name, inner_node, lists);
                continue;
            }
            to_extra(import, xhttp_extra, "xhttp-extra", "xhttp-extra/", name, node, lists);
        }
    }

    for (const char *const *group = (const char *const[]){"mux", "streamSettings.sockopt", NULL}; *group; group++) {
        JsonObject *o = g_str_equal(*group, "mux") ? object(out, "mux") : object(stream, "sockopt");
        if (!o)
            continue;
        json_object_iter_init(&it, o);
        while (json_object_iter_next(&it, &name, &node)) {
            g_autofree char *path = g_strconcat(*group, ".", name, NULL);
            to_extra(import, extra, "extra", "extra/", path, node, lists);
        }
    }
    json_object_iter_init(&it, out);
    while (json_object_iter_next(&it, &name, &node))
        if (!g_strv_contains(outbound_known, name))
            warn(import, PNV_W_DROPPED, name, NULL);
    if (stream) {
        json_object_iter_init(&it, stream);
        while (json_object_iter_next(&it, &name, &node))
            if (!g_strv_contains(stream_known, name))
                warn(import, PNV_W_DROPPED, name, NULL);
    }
    put_json(import, "extra", extra);
    put_json(import, "xhttp-extra", xhttp_extra);
    {
        g_autofree char *dns1 = scalar(top, "dns1"), *dns2 = scalar(top, "dns2");
        put(import->data, "dns", dns1 && dns2 ? g_strconcat(dns1, ", ", dns2, NULL) : g_strdup(dns1 ? dns1 : dns2));
    }
    return g_steal_pointer(&import);
}

/* The client config of a container: last_config, a JSON string; AmneziaVPN's older Xray containers put the Xray JSON
 * in its config member (legacy). */
static JsonParser *client_config(JsonObject *proto, gboolean legacy_xray, JsonObject **client, PnvProblem *p)
{
    JsonNode *node = json_object_get_member(proto, "last_config");
    g_autoptr(JsonParser) parser = NULL;
    const char *text;
    JsonObject *legacy;

    if (!node || !JSON_NODE_HOLDS_VALUE(node) || json_node_get_value_type(node) != G_TYPE_STRING)
        return fail(p, PNV_E_JSON_NOT_OBJECT, "last_config", NULL, 0, 0), NULL;
    text = json_node_get_string(node);
    if (!(parser = parse("last_config", text, strlen(text), client, p)))
        return NULL;
    node = json_object_get_member(*client, "config");
    if (!legacy_xray || json_object_has_member(*client, "outbounds") || !node || !JSON_NODE_HOLDS_VALUE(node) ||
        json_node_get_value_type(node) != G_TYPE_STRING)
        return g_steal_pointer(&parser);
    text = json_node_get_string(node);
    {
        g_autoptr(JsonParser) inner = parse("last_config", text, strlen(text), &legacy, p);
        if (!inner)
            return NULL;
        *client = legacy;
        return g_steal_pointer(&inner);
    }
}

PnvImport *pnv_import_amnezia(const char *text, const char *prefer, const PnvList *lists, PnvProblem *p)
{
    static const char *const api[] = {"config_version", "api_key", "auth_data", "api_config"};
    g_autoptr(GByteArray) json = NULL;
    g_autoptr(JsonParser) parser = NULL, client_parser = NULL;
    g_autoptr(GPtrArray) others = g_ptr_array_new_with_free_func(g_free);
    g_autofree char *default_name = NULL, *other_names = NULL, *user = NULL, *password = NULL;
    JsonObject *top, *chosen = NULL, *proto, *client;
    JsonArray *list;
    JsonNode *node;
    guint kind = 0, length;
    gboolean any_client = FALSE, xray;
    PnvImport *import;

    while (g_ascii_isspace(*text))
        text++;
    if (g_ascii_strncasecmp(text, PNV_IMPORT_AMNEZIA, strlen(PNV_IMPORT_AMNEZIA)) == 0) {
        g_autoptr(GBytes) raw = unbase64(text + strlen(PNV_IMPORT_AMNEZIA), p);
        if (!raw || !(json = inflate(raw, p)))
            return NULL;
    } else {
        json = g_byte_array_new();
        g_byte_array_append(json, (const guchar *)text, strlen(text) + 1);
    }
    if (!(parser = parse(PNV_IMPORT_AMNEZIA, (const char *)json->data, json->len - 1, &top, p)))
        return NULL;

    /* Refused by what they are (importController.cpp, serverConfigUtils.cpp), before anything is read from them. */
    if (json_object_has_member(top, "Servers/serversList"))
        return fail(p, PNV_E_IMPORT_BACKUP, NULL, NULL, 0, 0), NULL;
    for (guint i = 0; i < G_N_ELEMENTS(api); i++)
        if (json_object_has_member(top, api[i]))
            return fail(p, PNV_E_IMPORT_API_KEY, NULL, NULL, 0, 0), NULL;
    user = scalar(top, "userName");
    password = scalar(top, "password");
    if (user || password)
        return fail(p, PNV_E_IMPORT_FULL_ACCESS, NULL, NULL, 0, 0), NULL;

    node = json_object_get_member(top, "format_version");
    if (node && (!JSON_NODE_HOLDS_VALUE(node) || json_node_get_value_type(node) != G_TYPE_INT64))
        return fail(p, PNV_E_BAD_NUMBER, "format_version", NULL, 0, 0), NULL;
    if (node && json_node_get_int(node) > FORMAT_VERSION)
        return fail(p, PNV_E_IMPORT_FORMAT_VERSION, NULL, NULL, 0, FORMAT_VERSION), NULL;
    node = json_object_get_member(top, "containers");
    list = node && JSON_NODE_HOLDS_ARRAY(node) ? json_node_get_array(node) : NULL;
    length = list ? json_array_get_length(list) : 0;
    default_name = scalar(top, "defaultContainer");

    /* The open editor's service first, then defaultContainer, then the first one with a client config. */
    for (guint pass = 0; pass < 3 && !chosen; pass++) {
        for (guint i = 0; i < length && !chosen; i++) {
            JsonNode *e = json_array_get_element(list, i);
            JsonObject *c = JSON_NODE_HOLDS_OBJECT(e) ? json_node_get_object(e) : NULL;
            g_autofree char *name = scalar(c, "container");

            for (guint k = 0; name && k < G_N_ELEMENTS(containers) && !chosen; k++) {
                JsonObject *pc = object(c, containers[k].key);
                if (!g_str_equal(name, containers[k].name) || !pc || !json_object_has_member(pc, "last_config"))
                    continue;
                if ((pass == 0 && g_strcmp0(prefer, containers[k].service) == 0) ||
                    (pass == 1 && g_strcmp0(default_name, name) == 0) || pass == 2) {
                    chosen = c;
                    kind = k;
                }
            }
        }
    }
    for (guint i = 0; i < length; i++) {
        JsonNode *e = json_array_get_element(list, i);
        JsonObject *c = JSON_NODE_HOLDS_OBJECT(e) ? json_node_get_object(e) : NULL;
        char *name = scalar(c, "container");
        JsonObjectIter it;
        const char *member;

        /* Containers with no client config anywhere: a server shared with full access. */
        if (c) {
            json_object_iter_init(&it, c);
            while (json_object_iter_next(&it, &member, &node))
                any_client = any_client || (JSON_NODE_HOLDS_OBJECT(node) &&
                                            json_object_has_member(json_node_get_object(node), "last_config"));
        }
        if (c != chosen || !chosen)
            g_ptr_array_add(others, name ? name : g_strdup("?"));
        else
            g_free(name);
    }
    if (length && !any_client)
        return fail(p, PNV_E_IMPORT_FULL_ACCESS, NULL, NULL, 0, 0), NULL;
    g_ptr_array_add(others, NULL);
    other_names = g_strjoinv(", ", (char **)others->pdata);
    g_ptr_array_set_size(others, others->len - 1);
    if (!chosen)
        return fail(p, PNV_E_IMPORT_NO_CONTAINER, NULL, other_names, 0, 0), NULL;
    if (prefer && !g_str_equal(prefer, containers[kind].service))
        return fail(p, PNV_E_IMPORT_OTHER_SERVICE, NULL, containers[kind].service, 0, 0), NULL;

    xray = g_str_equal(containers[kind].service, PNV_SERVICE_VLESS);
    proto = object(chosen, containers[kind].key);
    if (!(client_parser = client_config(proto, xray, &client, p)))
        return NULL;
    if (!(import = xray ? import_xray(top, client, lists, p) : import_awg(top, proto, client, lists, p)))
        return NULL;
    for (guint i = 0; i < others->len; i++)
        warn(import, PNV_W_CONTAINER_SKIPPED, NULL, others->pdata[i]);
    return import;
}
