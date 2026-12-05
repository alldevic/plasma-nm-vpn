/* SPDX-License-Identifier: MIT */
/* Import (design.md, "plasma-nm user interface"): hysteria2:// and hy2:// per the official URI scheme, vless:// per
 * the XTLS standard (Xray-core #716), tuic:// as the common clients write it (no spec), anytls:// per anytls-go's
 * docs/uri_scheme.md (8.17), AmneziaWG .conf in the awg-quick format, AmneziaVPN's vpn:// (vpnlink.c, 8.18). The
 * text is untrusted: every value
 * ends up checked by pnv_profile_parse(), and problems carry keys and positions, never values. */
#include <arpa/inet.h>
#include <string.h>

#include "private.h"

static gboolean fail(PnvProblem *p, PnvCode code, const char *key, const char *detail, gint64 position, gint64 max)
{
    if (p) {
        pnv_problem_clear(p);
        *p = (PnvProblem){code, g_strdup(key), g_strdup(detail), position, 0, max};
    }
    return FALSE;
}

static void warn(PnvImport *import, PnvCode code, const char *key, gint64 position)
{
    PnvProblem w = {code, g_strdup(key), NULL, position, 0, 0};
    g_array_append_val(import->warnings, w);
}

static void clear_warning(gpointer w)
{
    pnv_problem_clear(w);
}

PnvImport *pnv_import_new(const char *service)
{
    PnvImport *import = g_new0(PnvImport, 1);
    import->service = service;
    import->data = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
    import->secrets = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
    import->warnings = g_array_new(FALSE, TRUE, sizeof(PnvProblem));
    g_array_set_clear_func(import->warnings, clear_warning);
    return import;
}

void pnv_import_free(PnvImport *import)
{
    if (!import)
        return;
    g_hash_table_unref(import->data);
    g_hash_table_unref(import->secrets);
    g_array_unref(import->warnings);
    g_free(import);
}

static void put(GHashTable *table, const char *key, const char *value)
{
    if (value && *value)
        g_hash_table_replace(table, g_strdup(key), g_strdup(value));
}

static gboolean has_prefix_ci(const char *text, const char *prefix)
{
    return g_ascii_strncasecmp(text, prefix, strlen(prefix)) == 0;
}

static const char *skip_space(const char *text)
{
    while (g_ascii_isspace(*text))
        text++;
    return text;
}

static const char *const amnezia_keys[] = {"\"containers\"", "\"api_key\"", "\"auth_data\"", "\"config_version\"",
                                           "\"Servers/serversList\"", "\"userName\""};

const char *pnv_import_service(const char *text)
{
    text = skip_space(text);
    if (has_prefix_ci(text, "hysteria2://") || has_prefix_ci(text, "hy2://") || has_prefix_ci(text, "hysteria2+"))
        return PNV_SERVICE_HYSTERIA2;
    if (has_prefix_ci(text, "vless://"))
        return PNV_SERVICE_VLESS;
    if (has_prefix_ci(text, "tuic://"))
        return PNV_SERVICE_TUIC;
    if (has_prefix_ci(text, "anytls://"))
        return PNV_SERVICE_ANYTLS;
    if (has_prefix_ci(text, "trojan://"))
        return PNV_SERVICE_TROJAN;
    if (has_prefix_ci(text, "ss://"))
        return PNV_SERVICE_SHADOWSOCKS;
    if (has_prefix_ci(text, "vmess://"))
        return PNV_SERVICE_VMESS;
    if (has_prefix_ci(text, PNV_IMPORT_AMNEZIA))
        return PNV_IMPORT_AMNEZIA;
    /* AmneziaVPN's JSON pasted as it is, including what 8.19 refuses by name. */
    if (*text == '{')
        for (guint i = 0; i < G_N_ELEMENTS(amnezia_keys); i++)
            if (strstr(text, amnezia_keys[i]))
                return PNV_IMPORT_AMNEZIA;
    if (*text == '{' && strstr(text, "\"outbounds\""))
        return PNV_IMPORT_JSON;
    for (const char *line = text; line; line = strchr(line, '\n')) {
        line = skip_space(line);
        if (has_prefix_ci(line, "[interface]"))
            return PNV_SERVICE_AMNEZIAWG;
    }
    return NULL;
}

/* ---- Links ---- */

typedef struct {
    char *userinfo;    /* decoded */
    char *host;        /* without brackets */
    char *port;        /* as written: one port or a list of ports and ranges */
    GHashTable *query; /* decoded name → decoded value, in a separate list for order */
    GPtrArray *order;
} Link;

static void link_clear(Link *l)
{
    g_free(l->userinfo);
    g_free(l->host);
    g_free(l->port);
    g_clear_pointer(&l->query, g_hash_table_unref);
    g_clear_pointer(&l->order, g_ptr_array_unref);
}
G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC(Link, link_clear)

/* Percent-decoding that refuses an encoded NUL. */
static char *decode(const char *text, gsize length)
{
    g_autofree char *raw = g_strndup(text, length);
    return g_uri_unescape_segment(raw, NULL, NULL);
}

/* scheme://[userinfo@]host[:port][/][?query][#fragment]; the scheme is already known and skipped. */
static gboolean parse_link(const char *rest, Link *l, PnvProblem *p)
{
    const char *end = rest + strcspn(rest, "#");
    const char *query = memchr(rest, '?', end - rest);
    const char *auth_end = query ? query : end;
    const char *slash = memchr(rest, '/', auth_end - rest);
    const char *at, *host, *host_end, *port = NULL;

    /* Only an empty path or "/" before the query. */
    if (slash) {
        if (slash + 1 != auth_end)
            return fail(p, PNV_E_IMPORT_BAD_LINK, NULL, "path", 0, 0);
        auth_end = slash;
    }
    at = g_strrstr_len(rest, auth_end - rest, "@");
    if (at) {
        l->userinfo = decode(rest, at - rest);
        if (!l->userinfo)
            return fail(p, PNV_E_IMPORT_BAD_LINK, NULL, "encoding", 0, 0);
    }
    host = at ? at + 1 : rest;
    if (*host == '[') {
        host_end = memchr(host, ']', auth_end - host);
        if (!host_end)
            return fail(p, PNV_E_IMPORT_BAD_LINK, NULL, "host", 0, 0);
        l->host = g_strndup(host + 1, host_end - host - 1);
        host_end++;
        if (host_end < auth_end) {
            if (*host_end != ':')
                return fail(p, PNV_E_IMPORT_BAD_LINK, NULL, "host", 0, 0);
            port = host_end + 1;
        }
    } else {
        const char *colon = memchr(host, ':', auth_end - host);
        host_end = colon ? colon : auth_end;
        l->host = g_strndup(host, host_end - host);
        if (colon)
            port = colon + 1;
    }
    if (!*l->host)
        return fail(p, PNV_E_IMPORT_BAD_LINK, NULL, "host", 0, 0);
    if (port) {
        l->port = g_strndup(port, auth_end - port);
        if (!*l->port)
            return fail(p, PNV_E_IMPORT_BAD_LINK, NULL, "port", 0, 0);
    }
    l->query = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
    l->order = g_ptr_array_new();
    for (const char *item = query ? query + 1 : end; item < end;) {
        const char *item_end = item + strcspn(item, "&#");
        const char *eq = memchr(item, '=', item_end - item);
        g_autofree char *name = NULL, *value = NULL;

        if (item_end > end)
            item_end = end;
        if (item == item_end) {
            item++;
            continue;
        }
        name = decode(item, (eq ? eq : item_end) - item);
        value = eq ? decode(eq + 1, item_end - eq - 1) : g_strdup("");
        if (!name || !value)
            return fail(p, PNV_E_IMPORT_BAD_LINK, NULL, "encoding", 0, 0);
        if (g_hash_table_contains(l->query, name))
            return fail(p, PNV_E_IMPORT_DUPLICATE, name, NULL, 0, 0);
        g_ptr_array_add(l->order, name);
        g_hash_table_insert(l->query, g_steal_pointer(&name), g_steal_pointer(&value));
        item = item_end + 1;
    }
    return TRUE;
}

/* A query value as JSON: a whole number as a number (the cores' counts and sizes), anything else as a string. */
static void set_value(JsonObject *object, const char *name, const char *value)
{
    if (*value && strlen(value) <= 9 && strspn(value, "0123456789") == strlen(value))
        json_object_set_int_member(object, name, g_ascii_strtoll(value, NULL, 10));
    else
        json_object_set_string_member(object, name, value);
}

/* A parameter the form has no field for: into extra if the core's allowlist names it, otherwise dropped. */
static void unknown_param(PnvImport *import, const char *name, const char *value, const PnvList *lists,
                          JsonObject *extra)
{
    g_autofree char *entry = g_strconcat("extra/", name, NULL);

    if (lists && pnv_list_contains(lists, entry) && !strchr(name, '.')) {
        set_value(extra, name, value);
        warn(import, PNV_W_TO_EXTRA, name, 0);
        return;
    }
    warn(import, PNV_W_DROPPED, name, 0);
}

static void put_extra(PnvImport *import, JsonObject *extra)
{
    g_autoptr(JsonNode) node = NULL;
    g_autofree char *text = NULL;

    if (!json_object_get_size(extra))
        return;
    node = json_node_init_object(json_node_alloc(), extra);
    text = json_to_string(node, FALSE);
    put(import->data, "extra", text);
}

static gboolean link_bool(const char *value, const char **out)
{
    if (g_str_equal(value, "1") || g_ascii_strcasecmp(value, "true") == 0)
        *out = "yes";
    else if (g_str_equal(value, "0") || g_ascii_strcasecmp(value, "false") == 0)
        *out = "no";
    else
        return FALSE;
    return TRUE;
}

static PnvImport *import_hysteria2(const char *text, const PnvList *lists, PnvProblem *p)
{
    g_autoptr(PnvImport) import = pnv_import_new(PNV_SERVICE_HYSTERIA2);
    g_autoptr(JsonObject) extra = json_object_new();
    g_auto(Link) l = {0};
    const char *rest;

    text = skip_space(text);
    if (has_prefix_ci(text, "hysteria2+"))
        return fail(p, PNV_E_IMPORT_UNSUPPORTED, NULL, "hysteria2+realm", 0, 0), NULL;
    rest = strstr(text, "://") + 3;
    if (!parse_link(rest, &l, p))
        return NULL;
    put(import->data, "server", l.host);
    /* The scheme's default port. */
    put(import->data, "ports", l.port ? l.port : "443");
    if (l.userinfo)
        put(import->secrets, "password", l.userinfo);
    for (guint i = 0; i < l.order->len; i++) {
        const char *name = l.order->pdata[i], *value = g_hash_table_lookup(l.query, name), *b;

        if (g_str_equal(name, "obfs")) {
            if (g_ascii_strcasecmp(value, "gecko") == 0)
                return fail(p, PNV_E_IMPORT_UNSUPPORTED, NULL, "gecko", 0, 0), NULL;
            put(import->data, "obfs", value);
        } else if (g_str_equal(name, "obfs-password")) {
            put(import->secrets, "obfs-password", value);
        } else if (g_str_equal(name, "sni")) {
            put(import->data, "tls-sni", value);
        } else if (g_str_equal(name, "insecure")) {
            if (!link_bool(value, &b))
                return fail(p, PNV_E_BAD_BOOL, "insecure", NULL, 0, 0), NULL;
            put(import->data, "tls-insecure", b);
        } else if (g_str_equal(name, "pinSHA256")) {
            /* sing-box has no equivalent (2.5): a dropped pin would weaken the TLS check. */
            return fail(p, PNV_E_IMPORT_UNSUPPORTED, NULL, "pinSHA256", 0, 0), NULL;
        } else if (g_str_equal(name, "ech")) {
            return fail(p, PNV_E_IMPORT_UNSUPPORTED, NULL, "ech", 0, 0), NULL;
        } else {
            unknown_param(import, name, value, lists, extra);
        }
    }
    put_extra(import, extra);
    return g_steal_pointer(&import);
}

/* vless:// (6.6, 9.10, 10.8): Reality over tcp, xhttp or grpc; TLS over xhttp, ws, grpc or httpupgrade. xray checks
 * every certificate, so a link that turns the check off is refused. */
static PnvImport *import_vless(const char *text, const PnvList *lists, PnvProblem *p)
{
    static const struct {
        const char *param, *key, *transport; /* transport: the only one the parameter is for; NULL: any */
    } fields[] = {{"encryption", "encryption"},       {"pbk", "reality-pbk"},
                  {"sid", "reality-sid"},             {"spx", "reality-spx"},
                  {"fp", "tls-fingerprint"},          {"sni", "tls-sni"},
                  {"alpn", "tls-alpn"},               {"path", "xhttp-path", "xhttp"},
                  {"host", "xhttp-host", "xhttp"},    {"mode", "xhttp-mode", "xhttp"},
                  {"extra", "xhttp-extra", "xhttp"},  {"path", "ws-path", "ws"},
                  {"host", "ws-host", "ws"},          {"serviceName", "grpc-service", "grpc"},
                  {"path", "httpupgrade-path", "httpupgrade"}, {"host", "httpupgrade-host", "httpupgrade"}};
    static const char *const transports[] = {"xhttp", "ws", "grpc", "httpupgrade", NULL};
    g_autoptr(PnvImport) import = pnv_import_new(PNV_SERVICE_VLESS);
    g_autoptr(JsonObject) extra = json_object_new();
    g_auto(Link) l = {0};
    const char *type, *security, *header, *transport, *b;
    gboolean reality;

    if (!parse_link(strstr(skip_space(text), "://") + 3, &l, p))
        return NULL;
    type = g_hash_table_lookup(l.query, "type");
    security = g_hash_table_lookup(l.query, "security");
    header = g_hash_table_lookup(l.query, "headerType");
    /* The standard's defaults are tcp and none; xray calls TCP "raw" (9.10). */
    transport = !type || g_str_equal(type, "tcp") || g_str_equal(type, "raw") ? "raw" : type;
    if (!g_str_equal(transport, "raw") && !g_strv_contains(transports, transport))
        return fail(p, PNV_E_IMPORT_NOT_REALITY, "type", NULL, 0, 0), NULL;
    reality = g_strcmp0(security, "reality") == 0;
    /* Reality as xray has it; TLS but over TCP, which 10.4 did not take; never neither. */
    if ((!reality && g_strcmp0(security, "tls") != 0) || (reality && (g_str_equal(transport, "ws") ||
                                                                     g_str_equal(transport, "httpupgrade"))) ||
        (!reality && g_str_equal(transport, "raw")))
        return fail(p, PNV_E_IMPORT_NOT_REALITY, "security", NULL, 0, 0), NULL;
    if (g_str_equal(transport, "raw") && header && *header && !g_str_equal(header, "none"))
        return fail(p, PNV_E_IMPORT_UNSUPPORTED, NULL, "headerType", 0, 0), NULL;
    if (!l.port)
        return fail(p, PNV_E_IMPORT_BAD_LINK, NULL, "port", 0, 0), NULL;
    put(import->data, "server", l.host);
    put(import->data, "port", l.port);
    if (!g_str_equal(transport, "xhttp"))
        put(import->data, "transport", transport);
    if (!reality)
        put(import->data, "security", "tls");
    if (l.userinfo)
        put(import->secrets, "uuid", l.userinfo);
    for (guint i = 0; i < l.order->len; i++) {
        const char *name = l.order->pdata[i], *value = g_hash_table_lookup(l.query, name);
        gboolean known = g_str_equal(name, "type") || g_str_equal(name, "security") || g_str_equal(name, "headerType"),
                 other = FALSE;

        if (g_str_equal(name, "flow")) {
            /* An empty flow is how panels write none; Vision is for TCP only. */
            if (g_str_equal(transport, "raw") && *value)
                put(import->data, "flow", value);
            else if (*value)
                warn(import, PNV_W_DROPPED, name, 0);
            continue;
        }
        if (g_str_equal(name, "allowInsecure") || g_str_equal(name, "insecure")) {
            if (!link_bool(value, &b))
                return fail(p, PNV_E_BAD_BOOL, name, NULL, 0, 0), NULL;
            /* Reality has no certificate to check; for TLS xray 26 has no way to skip the check (10.4). */
            if (reality)
                warn(import, PNV_W_DROPPED, name, 0);
            else if (g_str_equal(b, "yes"))
                return fail(p, PNV_E_IMPORT_INSECURE, name, NULL, 0, 0), NULL;
            continue;
        }
        if (g_str_equal(name, "alpn") && reality) {
            /* Reality negotiates as its cover site does. */
            if (*value)
                warn(import, PNV_W_DROPPED, name, 0);
            continue;
        }
        if (g_str_equal(name, "pcs") && !reality) {
            /* The pinned certificate (10.9); several pins are more than the profile carries, and dropping one would
             * refuse a server the link accepts. */
            if (strchr(value, ','))
                return fail(p, PNV_E_IMPORT_UNSUPPORTED, NULL, "pcs", 0, 0), NULL;
            put(import->data, "tls-pin-sha256", value);
            continue;
        }
        for (guint f = 0; !known && f < G_N_ELEMENTS(fields); f++) {
            if (!g_str_equal(name, fields[f].param))
                continue;
            if (fields[f].transport && !g_str_equal(fields[f].transport, transport)) {
                other = TRUE;
                continue;
            }
            put(import->data, fields[f].key, value);
            known = TRUE;
        }
        if (known)
            continue;
        if (other || g_str_equal(name, "pcs") || g_str_equal(name, "vcn") || g_str_equal(name, "authority") ||
            (g_str_equal(transport, "grpc") && g_str_equal(name, "mode"))) {
            /* Another transport's parameter; Reality needs no pin; gRPC's authority and mode keep xray's default. */
            if (*value)
                warn(import, PNV_W_DROPPED, name, 0);
        } else {
            unknown_param(import, name, value, lists, extra);
        }
    }
    put_extra(import, extra);
    return g_steal_pointer(&import);
}

static gboolean is_uuid(const char *s)
{
    static const char shape[] = "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx";

    if (strlen(s) != sizeof shape - 1)
        return FALSE;
    for (gsize i = 0; shape[i]; i++)
        if (shape[i] == '-' ? s[i] != '-' : !g_ascii_isxdigit(s[i]))
            return FALSE;
    return TRUE;
}

/* "10s" or "10" → "10"; NULL for anything else. */
static char *seconds(const char *value)
{
    gsize digits = strspn(value, "0123456789");

    if (!digits || digits > 9 || (value[digits] && !g_str_equal(value + digits, "s")))
        return NULL;
    return g_strndup(value, digits);
}

/* tuic://UUID:PASSWORD@host:port (8.17): TUIC v5 only; v4 links carry a token instead of a UUID. */
static PnvImport *import_tuic(const char *text, const PnvList *lists, PnvProblem *p)
{
    g_autoptr(PnvImport) import = pnv_import_new(PNV_SERVICE_TUIC);
    g_autoptr(JsonObject) extra = json_object_new();
    g_auto(Link) l = {0};
    g_autofree char *uuid = NULL;
    const char *password = NULL, *relay = NULL, *b;
    gboolean stream = FALSE;

    if (!parse_link(strstr(skip_space(text), "://") + 3, &l, p))
        return NULL;
    if (l.userinfo) {
        const char *colon = strchr(l.userinfo, ':');
        uuid = colon ? g_strndup(l.userinfo, colon - l.userinfo) : g_strdup(l.userinfo);
        password = colon ? colon + 1 : NULL;
    }
    /* No userinfo: an export without its secrets. */
    if (uuid && !is_uuid(uuid))
        return fail(p, PNV_E_IMPORT_UNSUPPORTED, NULL, "tuic v4 (token)", 0, 0), NULL;
    if (!l.port)
        return fail(p, PNV_E_IMPORT_BAD_LINK, NULL, "port", 0, 0), NULL;
    put(import->data, "server", l.host);
    put(import->data, "port", l.port);
    put(import->secrets, "uuid", uuid);
    put(import->secrets, "password", password);
    for (guint i = 0; i < l.order->len; i++) {
        const char *name = l.order->pdata[i], *value = g_hash_table_lookup(l.query, name);

        if (g_str_equal(name, "sni")) {
            put(import->data, "tls-sni", value);
        } else if (g_str_equal(name, "alpn")) {
            put(import->data, "tls-alpn", value);
        } else if (g_str_equal(name, "congestion_control")) {
            put(import->data, "congestion-control", value);
        } else if (g_str_equal(name, "udp_relay_mode")) {
            relay = value;
        } else if (g_str_equal(name, "udp_over_stream")) {
            if (!link_bool(value, &b))
                return fail(p, PNV_E_BAD_BOOL, "udp_over_stream", NULL, 0, 0), NULL;
            stream = g_str_equal(b, "yes");
        } else if (g_str_equal(name, "allow_insecure") || g_str_equal(name, "insecure")) {
            if (!link_bool(value, &b))
                return fail(p, PNV_E_BAD_BOOL, name, NULL, 0, 0), NULL;
            put(import->data, "tls-insecure", b);
        } else if (g_str_equal(name, "zero_rtt_handshake")) {
            if (!link_bool(value, &b))
                return fail(p, PNV_E_BAD_BOOL, name, NULL, 0, 0), NULL;
            put(import->data, "zero-rtt", b);
        } else if (g_str_equal(name, "heartbeat")) {
            g_autofree char *s = seconds(value);
            if (s)
                put(import->data, "heartbeat", s);
            else
                warn(import, PNV_W_DROPPED, name, 0);
        } else if (g_str_equal(name, "version")) {
            if (!g_str_equal(value, "5"))
                return fail(p, PNV_E_IMPORT_UNSUPPORTED, NULL, "tuic v4 (token)", 0, 0), NULL;
        } else if (g_str_equal(name, "ech")) {
            return fail(p, PNV_E_IMPORT_UNSUPPORTED, NULL, "ech", 0, 0), NULL;
        } else {
            unknown_param(import, name, value, lists, extra);
        }
    }
    /* sing-box refuses udp_over_stream together with udp_relay_mode. */
    if (stream && relay)
        return fail(p, PNV_E_IMPORT_BAD_LINK, NULL, "udp_over_stream with udp_relay_mode", 0, 0), NULL;
    put(import->data, "udp-relay-mode", stream ? "stream" : relay);
    put_extra(import, extra);
    return g_steal_pointer(&import);
}

/* Base64, standard or URL-safe, padded or not, as text; NULL if it is neither or not UTF-8 without NUL. */
static char *base64_text(const char *text, gsize length)
{
    g_autoptr(GString) b64 = g_string_new_len(text, length);
    g_autofree guchar *raw = NULL;
    gsize size;

    for (gsize i = 0; i < b64->len; i++) {
        char c = b64->str[i];
        if (!g_ascii_isalnum(c) && !strchr("+/=-_", c))
            return NULL;
        b64->str[i] = c == '-' ? '+' : c == '_' ? '/' : c;
    }
    while (b64->len % 4)
        g_string_append_c(b64, '=');
    raw = g_base64_decode(b64->str, &size);
    if (!raw || !size || memchr(raw, '\0', size) || !g_utf8_validate((const char *)raw, size, NULL))
        return NULL;
    return g_strndup((const char *)raw, size);
}

static void put_scalar(GHashTable *table, const char *key, JsonObject *o, const char *name)
{
    g_autofree char *value = pnv_json_scalar(o, name);
    put(table, key, value);
}

/* A JSON member as a flag: true, 1, "1" or "true". */
static gboolean json_true(JsonObject *o, const char *name)
{
    JsonNode *n = o ? json_object_get_member(o, name) : NULL;
    g_autofree char *s = NULL;

    if (!n || !JSON_NODE_HOLDS_VALUE(n))
        return FALSE;
    if (json_node_get_value_type(n) == G_TYPE_BOOLEAN)
        return json_node_get_boolean(n);
    s = pnv_json_scalar(o, name);
    return s && (g_str_equal(s, "1") || g_ascii_strcasecmp(s, "true") == 0);
}

/* vmess:// (10.10): base64 of v2rayN's JSON. AEAD only (aid 0); TCP without the http header, WebSocket, gRPC (its
 * service name in path, as v2rayN writes it) or HTTPUpgrade; tls or none. */
static PnvImport *import_vmess(const char *text, const PnvList *lists, PnvProblem *p)
{
    static const char *const known[] = {"v",   "ps",  "add", "port", "id",  "aid", "scy", "net",           "type",
                                        "host", "path", "tls", "sni", "alpn", "fp", "allowInsecure", "insecure", NULL};
    static const char *const nets[] = {"tcp", "ws", "grpc", "httpupgrade", NULL};
    g_autoptr(PnvImport) import = pnv_import_new(PNV_SERVICE_VMESS);
    g_autoptr(JsonParser) parser = NULL;
    g_autofree char *json = NULL, *net = NULL, *type = NULL, *aid = NULL, *tls = NULL, *host = NULL, *path = NULL;
    const char *body = skip_space(text) + strlen("vmess://");
    gboolean ws, hu;
    JsonObjectIter it;
    const char *name;
    JsonNode *node;
    JsonObject *o;

    if (!(json = base64_text(body, strcspn(body, "# \t\r\n"))))
        return fail(p, PNV_E_IMPORT_BAD_LINK, NULL, "encoding", 0, 0), NULL;
    if (!(parser = pnv_json_parse("vmess", json, strlen(json), PNV_E_JSON_NOT_OBJECT, &o, p)))
        return NULL;
    net = pnv_json_scalar(o, "net");
    if (!net)
        net = g_strdup("tcp");
    if (!g_strv_contains(nets, net)) {
        g_autofree char *what = g_strconcat("vmess over ", net, NULL);
        return fail(p, PNV_E_IMPORT_UNSUPPORTED, NULL, what, 0, 0), NULL;
    }
    type = pnv_json_scalar(o, "type");
    if (g_str_equal(net, "tcp") && type && !g_str_equal(type, "none"))
        return fail(p, PNV_E_IMPORT_UNSUPPORTED, NULL, "headerType", 0, 0), NULL;
    aid = pnv_json_scalar(o, "aid");
    if (aid && !g_str_equal(aid, "0"))
        return fail(p, PNV_E_IMPORT_UNSUPPORTED, NULL, "alterId", 0, 0), NULL;
    tls = pnv_json_scalar(o, "tls");
    if (tls && !g_str_equal(tls, "tls") && !g_str_equal(tls, "none")) {
        g_autofree char *what = g_strconcat("vmess with tls=", tls, NULL);
        return fail(p, PNV_E_IMPORT_UNSUPPORTED, NULL, what, 0, 0), NULL;
    }
    put_scalar(import->data, "server", o, "add");
    put_scalar(import->data, "port", o, "port");
    put_scalar(import->secrets, "uuid", o, "id");
    put_scalar(import->data, "cipher", o, "scy");
    if (!g_str_equal(net, "tcp"))
        put(import->data, "transport", net);
    ws = g_str_equal(net, "ws");
    hu = g_str_equal(net, "httpupgrade");
    host = pnv_json_scalar(o, "host");
    path = pnv_json_scalar(o, "path");
    if (ws || hu) {
        put(import->data, ws ? "ws-path" : "httpupgrade-path", path);
        put(import->data, ws ? "ws-host" : "httpupgrade-host", host);
    } else if (g_str_equal(net, "grpc")) {
        put(import->data, "grpc-service", path);
        /* The gRPC authority, and the mode: xray's default, gun. */
        if (host)
            warn(import, PNV_W_DROPPED, "host", 0);
        if (type && !g_str_equal(type, "gun"))
            warn(import, PNV_W_DROPPED, "type", 0);
    } else {
        if (host)
            warn(import, PNV_W_DROPPED, "host", 0);
        if (path)
            warn(import, PNV_W_DROPPED, "path", 0);
    }
    if (g_strcmp0(tls, "tls") == 0) {
        g_autofree char *sni = pnv_json_scalar(o, "sni"), *alpn = pnv_json_scalar(o, "alpn"),
                        *fp = pnv_json_scalar(o, "fp");
        g_autofree char *entry = fp ? g_strconcat("tls-fingerprint/", fp, NULL) : NULL;
        put(import->data, "security", "tls");
        /* An address there means no SNI. */
        if (sni && g_hostname_is_ip_address(sni))
            warn(import, PNV_W_DROPPED, "sni", 0);
        else
            put(import->data, "tls-sni", sni);
        put(import->data, "tls-alpn", alpn);
        if (fp && lists && pnv_list_contains(lists, entry))
            put(import->data, "tls-fingerprint", fp);
        else if (fp)
            warn(import, PNV_W_DROPPED, "fp", 0);
        if (json_true(o, "allowInsecure") || json_true(o, "insecure"))
            put(import->data, "tls-insecure", "yes");
    } else {
        for (const char *const *k = (const char *const[]){"sni", "alpn", "fp", NULL}; *k; k++) {
            g_autofree char *v = pnv_json_scalar(o, *k);
            if (v)
                warn(import, PNV_W_DROPPED, *k, 0);
        }
    }
    json_object_iter_init_ordered(&it, o);
    while (json_object_iter_next_ordered(&it, &name, &node))
        if (!g_strv_contains(known, name))
            warn(import, PNV_W_DROPPED, name, 0);
    return g_steal_pointer(&import);
}

/* ss:// per SIP002 (9.16b): the userinfo base64url(method:password), or method:password percent-encoded as the 2022
 * methods require; and the older form with everything before the name in base64. A plugin runs a program on the
 * client, so a link with one is refused by name. */
static PnvImport *import_shadowsocks(const char *text, const PnvList *lists, PnvProblem *p)
{
    g_autoptr(PnvImport) import = pnv_import_new(PNV_SERVICE_SHADOWSOCKS);
    g_autoptr(JsonObject) extra = json_object_new();
    g_auto(Link) l = {0};
    const char *rest = strstr(skip_space(text), "://") + 3, *hash = strchr(rest, '#');
    const char *end = hash ? hash : rest + strlen(rest), *colon, *b;
    g_autofree char *legacy = NULL, *credentials = NULL;

    if (!memchr(rest, '@', end - rest)) {
        g_autofree char *decoded = base64_text(rest, end - rest);
        if (!decoded)
            return fail(p, PNV_E_IMPORT_BAD_LINK, NULL, "encoding", 0, 0), NULL;
        rest = legacy = g_strconcat(decoded, hash ? hash : "", NULL);
    }
    if (!parse_link(rest, &l, p))
        return NULL;
    if (!l.userinfo || !l.port)
        return fail(p, PNV_E_IMPORT_BAD_LINK, NULL, l.userinfo ? "port" : "userinfo", 0, 0), NULL;
    credentials = strchr(l.userinfo, ':') ? g_strdup(l.userinfo) : base64_text(l.userinfo, strlen(l.userinfo));
    if (!credentials || !(colon = strchr(credentials, ':')))
        return fail(p, PNV_E_IMPORT_BAD_LINK, NULL, "userinfo", 0, 0), NULL;
    put(import->data, "server", l.host);
    put(import->data, "port", l.port);
    *(char *)colon = '\0';
    put(import->data, "ss-method", credentials);
    put(import->secrets, "password", colon + 1);
    for (guint i = 0; i < l.order->len; i++) {
        const char *name = l.order->pdata[i], *value = g_hash_table_lookup(l.query, name);

        if (g_str_equal(name, "plugin") && *value) {
            g_autofree char *what = g_strdup_printf("shadowsocks with the plugin %.*s", (int)strcspn(value, ";"), value);
            return fail(p, PNV_E_IMPORT_UNSUPPORTED, NULL, what, 0, 0), NULL;
        } else if (g_str_equal(name, "uot") || g_str_equal(name, "udp-over-tcp")) {
            if (!link_bool(value, &b))
                return fail(p, PNV_E_BAD_BOOL, name, NULL, 0, 0), NULL;
            put(import->data, "udp-over-tcp", b);
        } else if (!*value || g_str_equal(name, "type") || g_str_equal(name, "plugin")) {
            /* type=tcp from 3x-ui: plain Shadowsocks carries both. */
        } else {
            unknown_param(import, name, value, lists, extra);
        }
    }
    put_extra(import, extra);
    return g_steal_pointer(&import);
}

/* trojan://password@host:port?type=&security=&sni=&... as Xray and the panels write it (9.16a): TCP, WebSocket or gRPC;
 * TLS or Reality. */
static PnvImport *import_trojan(const char *text, const PnvList *lists, PnvProblem *p)
{
    g_autoptr(PnvImport) import = pnv_import_new(PNV_SERVICE_TROJAN);
    g_autoptr(JsonObject) extra = json_object_new();
    g_auto(Link) l = {0};
    const char *type, *security, *header, *b;
    gboolean ws, grpc;

    if (!parse_link(strstr(skip_space(text), "://") + 3, &l, p))
        return NULL;
    type = g_hash_table_lookup(l.query, "type");
    security = g_hash_table_lookup(l.query, "security");
    header = g_hash_table_lookup(l.query, "headerType");
    ws = type && g_str_equal(type, "ws");
    grpc = type && g_str_equal(type, "grpc");
    if (type && *type && !ws && !grpc && !g_str_equal(type, "tcp") && !g_str_equal(type, "raw")) {
        g_autofree char *what = g_strconcat("trojan over ", type, NULL);
        return fail(p, PNV_E_IMPORT_UNSUPPORTED, NULL, what, 0, 0), NULL;
    }
    /* TLS is the scheme's default; plain Trojan would send the password in the clear. */
    if (security && *security && !g_str_equal(security, "tls") && !g_str_equal(security, "reality")) {
        g_autofree char *what = g_strconcat("trojan with security=", security, NULL);
        return fail(p, PNV_E_IMPORT_UNSUPPORTED, NULL, what, 0, 0), NULL;
    }
    if (header && *header && !g_str_equal(header, "none"))
        return fail(p, PNV_E_IMPORT_UNSUPPORTED, NULL, "headerType", 0, 0), NULL;
    put(import->data, "server", l.host);
    put(import->data, "port", l.port);
    put(import->secrets, "password", l.userinfo);
    if (ws || grpc)
        put(import->data, "transport", type);
    for (guint i = 0; i < l.order->len; i++) {
        const char *name = l.order->pdata[i], *value = g_hash_table_lookup(l.query, name);

        if (g_str_equal(name, "type") || g_str_equal(name, "security") || g_str_equal(name, "headerType")) {
            continue;
        } else if (g_str_equal(name, "sni") || g_str_equal(name, "peer")) {
            /* An IP address there means no SNI. */
            if (g_hostname_is_ip_address(value)) {
                g_autoptr(JsonObject) tls = json_object_new();
                json_object_set_boolean_member(tls, "disable_sni", TRUE);
                json_object_set_object_member(extra, "tls", g_steal_pointer(&tls));
            } else {
                put(import->data, "tls-sni", value);
            }
        } else if (g_str_equal(name, "allowInsecure") || g_str_equal(name, "insecure")) {
            if (!link_bool(value, &b))
                return fail(p, PNV_E_BAD_BOOL, name, NULL, 0, 0), NULL;
            put(import->data, "tls-insecure", b);
        } else if (g_str_equal(name, "alpn")) {
            put(import->data, "tls-alpn", value);
        } else if (g_str_equal(name, "fp")) {
            g_autofree char *entry = g_strconcat("tls-fingerprint/", value, NULL);
            if (!*value)
                continue;
            if (lists && pnv_list_contains(lists, entry))
                put(import->data, "tls-fingerprint", value);
            else
                warn(import, PNV_W_DROPPED, name, 0);
        } else if (g_str_equal(name, "pbk")) {
            put(import->data, "reality-pbk", value);
        } else if (g_str_equal(name, "sid")) {
            put(import->data, "reality-sid", value);
        } else if (ws && g_str_equal(name, "path")) {
            put(import->data, "ws-path", value);
        } else if (ws && g_str_equal(name, "host")) {
            put(import->data, "ws-host", value);
        } else if (grpc && g_str_equal(name, "serviceName")) {
            put(import->data, "grpc-service", value);
        } else if (!*value || g_str_equal(name, "spx") || g_str_equal(name, "mode") || g_str_equal(name, "authority") ||
                   g_str_equal(name, "path") || g_str_equal(name, "host") || g_str_equal(name, "serviceName")) {
            /* Empty, Reality's spider path, gRPC's default mode, or a key of another transport. */
            if (*value)
                warn(import, PNV_W_DROPPED, name, 0);
        } else {
            unknown_param(import, name, value, lists, extra);
        }
    }
    put_extra(import, extra);
    return g_steal_pointer(&import);
}

/* anytls://[password@]host[:port]/?sni=&insecure= (anytls-go docs/uri_scheme.md, 8.17), with what v2rayN and Throne
 * add. Reality is refused: not in 0.2.0. */
static PnvImport *import_anytls(const char *text, const PnvList *lists, PnvProblem *p)
{
    static const char *const idle[] = {"idle_session_check_interval", "idle_session_timeout", "min_idle_session", NULL};
    g_autoptr(PnvImport) import = pnv_import_new(PNV_SERVICE_ANYTLS);
    g_autoptr(JsonObject) extra = json_object_new();
    g_auto(Link) l = {0};
    const char *b;

    if (!parse_link(strstr(skip_space(text), "://") + 3, &l, p))
        return NULL;
    put(import->data, "server", l.host);
    /* The scheme's default port, as the daemon's. */
    put(import->data, "port", l.port);
    put(import->secrets, "password", l.userinfo);
    for (guint i = 0; i < l.order->len; i++) {
        const char *name = l.order->pdata[i], *value = g_hash_table_lookup(l.query, name);

        if (g_str_equal(name, "sni")) {
            /* An IP address there means no SNI (the scheme). */
            if (g_hostname_is_ip_address(value)) {
                g_autoptr(JsonObject) tls = json_object_new();
                json_object_set_boolean_member(tls, "disable_sni", TRUE);
                json_object_set_object_member(extra, "tls", g_steal_pointer(&tls));
            } else {
                put(import->data, "tls-sni", value);
            }
        } else if (g_str_equal(name, "insecure") || g_str_equal(name, "allowInsecure")) {
            if (!link_bool(value, &b))
                return fail(p, PNV_E_BAD_BOOL, name, NULL, 0, 0), NULL;
            put(import->data, "tls-insecure", b);
        } else if (g_str_equal(name, "alpn")) {
            put(import->data, "tls-alpn", value);
        } else if (g_str_equal(name, "fp")) {
            g_autofree char *entry = g_strconcat("tls-fingerprint/", value, NULL);
            if (lists && pnv_list_contains(lists, entry))
                put(import->data, "tls-fingerprint", value);
            else
                warn(import, PNV_W_DROPPED, name, 0);
        } else if (g_str_equal(name, "pbk") || g_str_equal(name, "sid") || g_str_equal(name, "spx") ||
                   (g_str_equal(name, "security") && g_ascii_strcasecmp(value, "reality") == 0)) {
            return fail(p, PNV_E_IMPORT_UNSUPPORTED, NULL, "anytls+reality", 0, 0), NULL;
        } else if (g_str_equal(name, "security") || g_str_equal(name, "type")) {
            /* tls and tcp, the only ones AnyTLS has. */
        } else if (g_strv_contains(idle, name)) {
            set_value(extra, name, value);
        } else {
            unknown_param(import, name, value, lists, extra);
        }
    }
    put_extra(import, extra);
    return g_steal_pointer(&import);
}

/* ---- AmneziaWG .conf ---- */

typedef struct {
    GString *address, *dns, *allowed_ips; /* entries of repeated keys, joined */
} Lists;

static void lists_clear(Lists *l)
{
    if (l->address)
        g_string_free(l->address, TRUE);
    if (l->dns)
        g_string_free(l->dns, TRUE);
    if (l->allowed_ips)
        g_string_free(l->allowed_ips, TRUE);
}
G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC(Lists, lists_clear)

static void append(GString **list, const char *value)
{
    if (!*list)
        *list = g_string_new(value);
    else
        g_string_append_printf(*list, ",%s", value);
}

static gboolean is_ip(int family, const char *text)
{
    guint8 buf[16];
    g_autofree char *bare = g_strdup(text);
    char *slash = strchr(bare, '/');

    if (slash)
        *slash = '\0';
    return inet_pton(family, bare, buf) == 1;
}

/* Address: the first entry of each family (the Ip4Config and the Ip6Config hold one each), the others dropped with
 * a warning; an entry without a prefix is a host. */
static void take_address(PnvImport *import, const char *value)
{
    g_auto(GStrv) items = g_strsplit(value, ",", -1);
    g_autofree char *v4 = NULL, *v6 = NULL;

    for (guint i = 0; items[i]; i++) {
        const char *item = g_strstrip(items[i]);
        gboolean six = is_ip(AF_INET6, item);
        char **taken = six ? &v6 : &v4;

        if (*taken)
            warn(import, PNV_W_EXTRA_ADDRESS, "Address", i);
        else
            *taken = strchr(item, '/') ? g_strdup(item) : g_strconcat(item, six ? "/128" : "/32", NULL);
    }
    if (v4 && v6) {
        g_autofree char *both = g_strconcat(v4, ", ", v6, NULL);
        put(import->data, "address", both);
    } else if (v4 || v6) {
        put(import->data, "address", v4 ? v4 : v6);
    }
}

/* DNS: IP addresses of both families; search domains (wg-quick takes them there too) dropped with a warning each. */
static void take_dns(PnvImport *import, const char *value)
{
    g_auto(GStrv) items = g_strsplit(value, ",", -1);
    g_autoptr(GPtrArray) kept = g_ptr_array_new_null_terminated(0, NULL, TRUE);
    g_autofree char *joined = NULL;

    for (guint i = 0; items[i]; i++) {
        char *item = g_strstrip(items[i]);
        if (!*item)
            continue;
        if ((is_ip(AF_INET, item) || is_ip(AF_INET6, item)) && !strchr(item, '/'))
            g_ptr_array_add(kept, item);
        else
            warn(import, PNV_W_DNS_NAME, "DNS", i);
    }
    joined = g_strjoinv(", ", (char **)kept->pdata);
    put(import->data, "dns", joined);
}

/* AllowedIPs: both families, normalized by the 2.2 library (so 0.0.0.0/1 + 128.0.0.0/1 becomes 0.0.0.0/0 and
 * ::/1 + 8000::/1 becomes ::/0, as in the editor and the daemon). */
static gboolean take_allowed_ips(PnvImport *import, const char *value, PnvProblem *p)
{
    g_autoptr(GString) out = g_string_new(NULL);
    GArray *list = NULL, *list6 = NULL;

    if (!pnv_parse_cidr_list("allowed-ips", value, 64, &list, &list6, p))
        return FALSE;
    for (guint i = 0; i < list->len; i++) {
        PnvCidr4 c = g_array_index(list, PnvCidr4, i);
        g_string_append_printf(out, "%s%u.%u.%u.%u/%u", out->len ? ", " : "", c.address >> 24,
                               (c.address >> 16) & 0xff, (c.address >> 8) & 0xff, c.address & 0xff, c.prefix);
    }
    for (guint i = 0; list6 && i < list6->len; i++) {
        const PnvCidr6 *c = &g_array_index(list6, PnvCidr6, i);
        char text[INET6_ADDRSTRLEN];
        g_string_append_printf(out, "%s%s/%u", out->len ? ", " : "", inet_ntop(AF_INET6, c->address, text, sizeof text),
                               c->prefix);
    }
    g_array_unref(list);
    if (list6)
        g_array_unref(list6);
    if (out->len)
        put(import->data, "allowed-ips", out->str);
    return TRUE;
}

static gboolean take_endpoint(PnvImport *import, const char *value, PnvProblem *p)
{
    const char *colon = strrchr(value, ':');
    g_autofree char *host = NULL;

    if (!colon || colon == value || !colon[1])
        return fail(p, PNV_E_IMPORT_BAD_LINK, "Endpoint", "port", 0, 0);
    host = value[0] == '[' && colon[-1] == ']' ? g_strndup(value + 1, colon - value - 2) : g_strndup(value, colon - value);
    put(import->data, "server", host);
    put(import->data, "port", colon + 1);
    return TRUE;
}

/* The awg-<parameter> whose awg config key is name, from the allowlist; NULL if there is none. */
static char *awg_key(const PnvList *lists, const char *name)
{
    for (guint i = 0; lists && i < lists->entries->len; i++) {
        const char *entry = lists->entries->pdata[i];
        const char *const *fields;

        if (!g_str_has_prefix(entry, "awg/"))
            continue;
        fields = pnv_list_fields(lists, entry);
        if (fields && fields[0] && g_ascii_strcasecmp(fields[0], name) == 0)
            return g_strdup(entry + 4);
    }
    return NULL;
}

PnvImport *pnv_import_conf(const char *text, const PnvList *lists, PnvProblem *p)
{
    static const char *const wg_quick[] = {"PreUp", "PostUp", "PreDown", "PostDown", "SaveConfig", "Table"};
    g_autoptr(PnvImport) import = pnv_import_new(PNV_SERVICE_AMNEZIAWG);
    g_auto(GStrv) lines = g_strsplit(text, "\n", -1);
    g_autoptr(GHashTable) seen = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
    g_auto(Lists) repeated = {0};
    enum { NONE, INTERFACE, PEER } section = NONE;
    guint peers = 0;

    for (guint n = 0; lines[n]; n++) {
        char *line = lines[n], *eq;
        g_autofree char *key = NULL, *seen_key = NULL;
        const char *value;

        /* wg-quick comments run to the end of the line. */
        line[strcspn(line, "#")] = '\0';
        g_strstrip(line);
        if (!*line)
            continue;
        if (line[0] == '[') {
            if (g_ascii_strcasecmp(line, "[Interface]") == 0) {
                section = INTERFACE;
            } else if (g_ascii_strcasecmp(line, "[Peer]") == 0) {
                section = PEER;
                if (++peers > 1)
                    return fail(p, PNV_E_IMPORT_PEERS, NULL, NULL, 0, 0), NULL;
            } else {
                return fail(p, PNV_E_IMPORT_BAD_LINE, NULL, NULL, n + 1, 0), NULL;
            }
            continue;
        }
        eq = strchr(line, '=');
        if (!eq || section == NONE)
            return fail(p, PNV_E_IMPORT_BAD_LINE, NULL, NULL, n + 1, 0), NULL;
        *eq = '\0';
        key = g_strdup(g_strstrip(line));
        value = g_strstrip(eq + 1);
        if (!*key || strspn(key, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_") != strlen(key))
            return fail(p, PNV_E_IMPORT_BAD_LINE, NULL, NULL, n + 1, 0), NULL;
        /* Address, DNS and AllowedIPs may repeat and add up, as in wg-quick; other keys may not. */
        if (g_ascii_strcasecmp(key, "Address") == 0 && section == INTERFACE) {
            append(&repeated.address, value);
            continue;
        }
        if (g_ascii_strcasecmp(key, "DNS") == 0 && section == INTERFACE) {
            append(&repeated.dns, value);
            continue;
        }
        if (g_ascii_strcasecmp(key, "AllowedIPs") == 0 && section == PEER) {
            append(&repeated.allowed_ips, value);
            continue;
        }
        seen_key = g_strdup_printf("%d/%s", section, key);
        for (char *c = seen_key; *c; c++)
            *c = g_ascii_tolower(*c);
        if (!g_hash_table_add(seen, g_steal_pointer(&seen_key)))
            return fail(p, PNV_E_IMPORT_DUPLICATE, key, NULL, 0, 0), NULL;
        gboolean hook = FALSE;
        for (guint i = 0; i < G_N_ELEMENTS(wg_quick); i++)
            hook = hook || g_ascii_strcasecmp(key, wg_quick[i]) == 0;
        if (hook) {
            warn(import, PNV_W_WG_QUICK, key, 0);
            continue;
        }
        if (section == INTERFACE) {
            g_autofree char *param = NULL;
            if (g_ascii_strcasecmp(key, "PrivateKey") == 0)
                put(import->secrets, "private-key", value);
            else if (g_ascii_strcasecmp(key, "HeaderProtectionKey") == 0)
                put(import->secrets, "awg-headerprotectionkey", value);
            else if (g_ascii_strcasecmp(key, "MTU") == 0)
                put(import->data, "mtu", value);
            else if ((param = awg_key(lists, key)))
                put(import->data, param, value);
            else
                warn(import, PNV_W_DROPPED, key, 0);
        } else {
            if (g_ascii_strcasecmp(key, "PublicKey") == 0)
                put(import->data, "peer-public-key", value);
            else if (g_ascii_strcasecmp(key, "PresharedKey") == 0)
                put(import->secrets, "preshared-key", value);
            else if (g_ascii_strcasecmp(key, "Endpoint") == 0) {
                if (!take_endpoint(import, value, p))
                    return NULL;
            } else if (g_ascii_strcasecmp(key, "PersistentKeepalive") == 0) {
                if (g_ascii_strcasecmp(value, "off") != 0)
                    put(import->data, "keepalive", value);
            } else {
                warn(import, PNV_W_DROPPED, key, 0);
            }
        }
    }
    if (repeated.address)
        take_address(import, repeated.address->str);
    if (repeated.dns)
        take_dns(import, repeated.dns->str);
    if (repeated.allowed_ips && !take_allowed_ips(import, repeated.allowed_ips->str, p))
        return NULL;
    return g_steal_pointer(&import);
}

PnvImport *pnv_import(const char *text, const char *prefer, const PnvList *lists, PnvProblem *p)
{
    const char *service;
    g_autoptr(PnvImport) import = NULL;
    g_autoptr(GHashTable) secrets = NULL;
    g_autofree char *link = NULL;

    if (strlen(text) > PNV_IMPORT_MAX_SIZE)
        return fail(p, PNV_E_IMPORT_TOO_LARGE, NULL, NULL, 0, PNV_IMPORT_MAX_SIZE), NULL;
    if (!g_utf8_validate(text, -1, NULL))
        return fail(p, PNV_E_NOT_UTF8, NULL, NULL, 0, 0), NULL;
    service = pnv_import_service(text);
    if (!service)
        return fail(p, PNV_E_IMPORT_FORMAT, NULL, NULL, 0, 0), NULL;
    /* A pasted link often brings a line break or spaces around it. */
    link = g_strstrip(g_strdup(text));
    if (g_str_equal(service, PNV_SERVICE_HYSTERIA2))
        import = import_hysteria2(link, lists, p);
    else if (g_str_equal(service, PNV_SERVICE_VLESS))
        import = import_vless(link, lists, p);
    else if (g_str_equal(service, PNV_SERVICE_TUIC))
        import = import_tuic(link, lists, p);
    else if (g_str_equal(service, PNV_SERVICE_ANYTLS))
        import = import_anytls(link, lists, p);
    else if (g_str_equal(service, PNV_SERVICE_TROJAN))
        import = import_trojan(link, lists, p);
    else if (g_str_equal(service, PNV_SERVICE_SHADOWSOCKS))
        import = import_shadowsocks(link, lists, p);
    else if (g_str_equal(service, PNV_SERVICE_VMESS))
        import = import_vmess(link, lists, p);
    else if (g_str_equal(service, PNV_IMPORT_AMNEZIA))
        import = pnv_import_amnezia(link, prefer, lists, p);
    else if (g_str_equal(service, PNV_IMPORT_JSON))
        import = pnv_import_client_json(link, prefer, lists, p);
    else
        import = pnv_import_conf(text, lists, p);
    if (!import)
        return NULL;
    /* Everything through the same validators as the editors and the daemon; the secrets may be missing (an export
     * without them). */
    secrets = g_hash_table_ref(import->secrets);
    /* Checked against the schema the editor will save it with: IPv6 entries need schema 2. */
    service = import->service;
    if (pnv_profile_schema_needed(service, import->data) > 1) {
        g_autofree char *schema = g_strdup_printf("%u", pnv_profile_schema_needed(service, import->data));
        put(import->data, "schema", schema);
    }
    if (!pnv_profile_check(service, import->data, secrets, lists, p))
        return NULL;
    return g_steal_pointer(&import);
}
