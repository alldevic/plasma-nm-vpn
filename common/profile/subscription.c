/* SPDX-License-Identifier: MIT */
/* Subscriptions (9.16): a provider's response, share links (plain or base64) or a sing-box or xray configuration,
 * read into profiles one server at a time through pnv_import(), so the rules of the import of links and configs
 * apply to each. The provider's text is plain text, cleaned and cut; its links are http(s) only. */
#include <string.h>

#include "private.h"

#define REMARK_MAX 100
#define TEXT_MAX 500
#define URL_MAX 512
#define JSON_MAX_DEPTH 32
/* Candidates looked at, servers or not: a response of thousands of lines is cut, not parsed whole. */
#define CANDIDATES_MAX (PNV_SUB_MAX_SERVERS * 4)

typedef struct {
    PnvSubscription *sub;
    PnvSubLists lists;
    gpointer data;
    guint candidates;
} Reader;

static gboolean fail(PnvProblem *p, PnvCode code, gint64 max)
{
    if (p) {
        pnv_problem_clear(p);
        *p = (PnvProblem){code, NULL, NULL, 0, 0, max};
    }
    return FALSE;
}

static gboolean has_prefix_ci(const char *text, const char *prefix)
{
    return g_ascii_strncasecmp(text, prefix, strlen(prefix)) == 0;
}

/* No C0 or C1 controls, bidi controls, or line and paragraph separators; at most max characters; NULL when empty. */
static char *clean(const char *text, guint max)
{
    GString *out;
    guint n = 0;

    if (!text || !g_utf8_validate(text, -1, NULL))
        return NULL;
    out = g_string_new(NULL);
    for (const char *s = text; *s && n < max; s = g_utf8_next_char(s)) {
        gunichar c = g_utf8_get_char(s);
        if (c < 0x20 || (c >= 0x7f && c <= 0x9f) || c == 0x061c || c == 0x200e || c == 0x200f ||
            (c >= 0x202a && c <= 0x202e) || (c >= 0x2066 && c <= 0x2069) || c == 0x2028 || c == 0x2029)
            continue;
        g_string_append_unichar(out, c);
        n++;
    }
    g_strstrip(out->str);
    if (!*out->str) {
        g_string_free(out, TRUE);
        return NULL;
    }
    return g_string_free(out, FALSE);
}

/* "base64:<text>" as Happ and others send titles and announcements. */
static char *text_value(const char *value, guint max)
{
    if (has_prefix_ci(value, "base64:")) {
        gsize length;
        g_autofree guchar *raw = g_base64_decode(value + 7, &length);
        g_autofree char *text = raw ? g_strndup((const char *)raw, length) : NULL;
        return clean(text, max);
    }
    return clean(value, max);
}

static char *url_value(const char *value)
{
    g_autofree char *text = clean(value, URL_MAX);

    if (!text || strlen(text) >= URL_MAX || strpbrk(text, " \"<>\\") ||
        !(has_prefix_ci(text, "https://") || has_prefix_ci(text, "http://")) || !g_uri_is_valid(text, G_URI_FLAGS_NONE, NULL))
        return NULL;
    return g_steal_pointer(&text);
}

static void replace(char **field, char *value)
{
    if (value) {
        g_free(*field);
        *field = value;
    }
}

/* upload=…; download=…; total=…; expire=… */
static void usage(PnvSubscription *sub, const char *value)
{
    g_auto(GStrv) parts = g_strsplit(value, ";", 8);

    for (GStrv part = parts; *part; part++) {
        g_auto(GStrv) kv = g_strsplit(g_strstrip(*part), "=", 2);
        guint64 n;
        if (!kv[0] || !kv[1] || !g_ascii_string_to_unsigned(g_strstrip(kv[1]), 10, 0, G_MAXINT64, &n, NULL))
            continue;
        if (g_ascii_strcasecmp(kv[0], "upload") == 0)
            sub->upload = n;
        else if (g_ascii_strcasecmp(kv[0], "download") == 0)
            sub->download = n;
        else if (g_ascii_strcasecmp(kv[0], "total") == 0)
            sub->total = n;
        else if (g_ascii_strcasecmp(kv[0], "expire") == 0)
            sub->expire = n;
        else
            continue;
        sub->has_usage = TRUE;
    }
}

/* The headers this reads; everything else is ignored. */
static void header(PnvSubscription *sub, const char *name, const char *value)
{
    guint64 hours;

    if (!g_utf8_validate(value, -1, NULL))
        return;
    if (g_ascii_strcasecmp(name, "subscription-userinfo") == 0)
        usage(sub, value);
    else if (g_ascii_strcasecmp(name, "profile-update-interval") == 0 &&
             g_ascii_string_to_unsigned(value, 10, 0, G_MAXUINT32, &hours, NULL))
        sub->update_hours = CLAMP(hours, 1, 168);
    else if (g_ascii_strcasecmp(name, "profile-title") == 0)
        replace(&sub->title, text_value(value, REMARK_MAX));
    else if (g_ascii_strcasecmp(name, "announce") == 0)
        replace(&sub->announce, text_value(value, TEXT_MAX));
    else if (g_ascii_strcasecmp(name, "profile-web-page-url") == 0)
        replace(&sub->web_page, url_value(value));
    else if (g_ascii_strcasecmp(name, "support-url") == 0)
        replace(&sub->support, url_value(value));
}

static void skip(Reader *r, PnvSkipReason reason, const char *what, const char *remark)
{
    PnvSubSkipped s = {reason, clean(what, 40), clean(remark, REMARK_MAX)};
    g_array_append_val(r->sub->skipped, s);
}

static gboolean has_entry(const char *list, const char *entry)
{
    g_auto(GStrv) items = g_strsplit(list ? list : "", ",", -1);
    for (GStrv i = items; *i; i++)
        if (g_str_equal(g_strstrip(*i), entry))
            return TRUE;
    return FALSE;
}

static char *identity(PnvImport *import)
{
    const char *data[] = {"server", "port", "ports"}, *secrets[] = {"uuid", "password", "private-key"};
    GString *key = g_string_new(import->service);
    const char *credential = NULL;
    char *out;

    for (guint i = 0; i < G_N_ELEMENTS(data); i++) {
        const char *v = g_hash_table_lookup(import->data, data[i]);
        g_string_append_printf(key, "\n%s", v ? v : "");
    }
    for (guint i = 0; i < G_N_ELEMENTS(secrets) && !credential; i++)
        credential = g_hash_table_lookup(import->secrets, secrets[i]);
    g_string_append_printf(key, "\n%s", credential ? credential : "");
    out = g_compute_checksum_for_string(G_CHECKSUM_SHA256, key->str, key->len);
    g_string_free(key, TRUE);
    return out;
}

static void server_free(gpointer p)
{
    PnvSubServer *s = p;
    g_free(s->remark);
    g_free(s->identity);
    pnv_import_free(s->import);
    g_free(s);
}

/* One candidate through pnv_import() with its service's lists; a vpn:// key's service shows only after it. */
static void take(Reader *r, const char *text, const char *service, const char *remark)
{
    const PnvList *lists;
    g_auto(PnvProblem) problem = {0};
    PnvImport *import;
    PnvSubServer *server;

    if (r->sub->servers->len >= PNV_SUB_MAX_SERVERS) {
        skip(r, PNV_SKIP_LIMIT, NULL, remark);
        return;
    }
    if (!(lists = r->lists(service, r->data))) {
        skip(r, PNV_SKIP_NOT_INSTALLED, service, remark);
        return;
    }
    import = pnv_import(text, NULL, lists, &problem);
    if (import && !r->lists(import->service, r->data)) {
        skip(r, PNV_SKIP_NOT_INSTALLED, import->service, remark);
        pnv_import_free(import);
        return;
    }
    if (!import) {
        /* The refusal's detail, or its code with the key it names (a link's type is its transport). */
        g_autofree char *what = problem.detail ? g_strdup(problem.detail)
                                : problem.key  ? g_strdup_printf("%s (%s)", pnv_code_name(problem.code), problem.key)
                                               : g_strdup(pnv_code_name(problem.code));
        skip(r, PNV_SKIP_UNSUPPORTED, what, remark);
        return;
    }
    /* The user's DNS or the defaults, never the provider's; an AmneziaWG server carries all traffic or none. */
    g_hash_table_remove(import->data, "dns");
    if (g_str_equal(import->service, PNV_SERVICE_AMNEZIAWG) &&
        !has_entry(g_hash_table_lookup(import->data, "allowed-ips"), "0.0.0.0/0")) {
        pnv_import_free(import);
        skip(r, PNV_SKIP_NOT_DEFAULT, NULL, remark);
        return;
    }
    for (guint i = 0; i < import->warnings->len; i++)
        if (g_array_index(import->warnings, PnvProblem, i).code == PNV_W_ROUTING_NOT_IMPORTED)
            r->sub->routing_ignored = TRUE;
    server = g_new0(PnvSubServer, 1);
    server->remark = clean(remark, REMARK_MAX);
    server->identity = identity(import);
    server->import = import;
    g_ptr_array_add(r->sub->servers, server);
}

static gboolean counted(Reader *r)
{
    return ++r->candidates <= CANDIDATES_MAX;
}

/* A share link: the fragment is its name. */
static void share_link(Reader *r, const char *line)
{
    const char *hash = strrchr(line, '#'), *service;
    g_autofree char *remark = hash ? g_uri_unescape_string(hash + 1, NULL) : NULL;

    if (!counted(r))
        return;
    if (has_prefix_ci(line, "happ://")) {
        skip(r, PNV_SKIP_HAPP, NULL, NULL);
        return;
    }
    service = pnv_import_service(line);
    if (!service || g_str_equal(service, PNV_IMPORT_JSON) || g_str_equal(service, PNV_SERVICE_AMNEZIAWG)) {
        g_autofree char *scheme = g_strndup(line, strcspn(line, ":"));
        skip(r, PNV_SKIP_PROTOCOL, scheme, remark);
        return;
    }
    take(r, line, service, remark);
}

static const char *const not_servers[] = {"direct", "block", "dns", "selector", "urltest", "shadowtls", "freedom",
                                          "blackhole", "loopback", NULL};

static const char *sb_service(JsonObject *o, JsonObject *via)
{
    g_autofree char *type = pnv_json_scalar(o, "type");
    g_autofree char *via_type = via ? pnv_json_scalar(via, "type") : NULL;

    if (g_strcmp0(type, "hysteria2") == 0)
        return PNV_SERVICE_HYSTERIA2;
    if (g_strcmp0(type, "tuic") == 0)
        return PNV_SERVICE_TUIC;
    if (g_strcmp0(type, "anytls") == 0)
        return PNV_SERVICE_ANYTLS;
    if (g_strcmp0(type, "vless") == 0)
        return PNV_SERVICE_VLESS;
    if (g_strcmp0(type, "trojan") == 0)
        return PNV_SERVICE_TROJAN;
    if (g_strcmp0(type, "shadowsocks") == 0)
        return g_strcmp0(via_type, "shadowtls") == 0 ? PNV_SERVICE_SHADOWTLS : PNV_SERVICE_SHADOWSOCKS;
    if (g_strcmp0(type, "vmess") == 0)
        return PNV_SERVICE_VMESS;
    return NULL;
}

static JsonObject *tagged(JsonArray *outbounds, const char *tag)
{
    for (guint i = 0; tag && i < json_array_get_length(outbounds); i++) {
        JsonNode *n = json_array_get_element(outbounds, i);
        g_autofree char *t = JSON_NODE_HOLDS_OBJECT(n) ? pnv_json_scalar(json_node_get_object(n), "tag") : NULL;
        if (g_strcmp0(t, tag) == 0)
            return json_node_get_object(n);
    }
    return NULL;
}

static char *config_of(JsonObject *o, JsonObject *via)
{
    g_autoptr(JsonBuilder) b = json_builder_new();
    g_autoptr(JsonGenerator) gen = json_generator_new();
    g_autoptr(JsonNode) root = NULL;

    json_builder_begin_object(b);
    json_builder_set_member_name(b, "outbounds");
    json_builder_begin_array(b);
    json_builder_add_value(b, json_node_init_object(json_node_alloc(), o));
    if (via)
        json_builder_add_value(b, json_node_init_object(json_node_alloc(), via));
    json_builder_end_array(b);
    json_builder_end_object(b);
    root = json_builder_get_root(b);
    json_generator_set_root(gen, root);
    return json_generator_to_data(gen, NULL);
}

static gboolean has_rules(JsonObject *root)
{
    const char *const paths[][2] = {{"route", "rules"}, {"route", "rule_set"}, {"routing", "rules"}};

    for (guint i = 0; i < G_N_ELEMENTS(paths); i++) {
        JsonObject *o = pnv_json_object(root, paths[i][0]);
        JsonNode *n = o ? json_object_get_member(o, paths[i][1]) : NULL;
        if (n && JSON_NODE_HOLDS_ARRAY(n) && json_array_get_length(json_node_get_array(n)))
            return TRUE;
    }
    return FALSE;
}

/* Every proxy outbound of a sing-box or xray configuration is a server; the rest of the configuration is not read. */
static void config(Reader *r, JsonObject *root, const char *remarks)
{
    JsonNode *node = json_object_get_member(root, "outbounds");
    JsonArray *outbounds = node && JSON_NODE_HOLDS_ARRAY(node) ? json_node_get_array(node) : NULL;

    if (has_rules(root))
        r->sub->routing_ignored = TRUE;
    for (guint i = 0; outbounds && i < json_array_get_length(outbounds); i++) {
        JsonNode *n = json_array_get_element(outbounds, i);
        JsonObject *o = JSON_NODE_HOLDS_OBJECT(n) ? json_node_get_object(n) : NULL, *via;
        g_autofree char *type = NULL, *tag = NULL, *detour = NULL, *text = NULL;
        const char *service;
        gboolean xray;

        if (!o)
            continue;
        xray = json_object_has_member(o, "protocol");
        type = pnv_json_scalar(o, xray ? "protocol" : "type");
        if (!type || g_strv_contains(not_servers, type))
            continue;
        tag = pnv_json_scalar(o, "tag");
        detour = xray ? NULL : pnv_json_scalar(o, "detour");
        via = tagged(outbounds, detour);
        if (!counted(r))
            return;
        service = !xray                         ? sb_service(o, via)
                  : g_str_equal(type, "vless")  ? PNV_SERVICE_VLESS
                  : g_str_equal(type, "trojan") ? PNV_SERVICE_TROJAN
                  : g_str_equal(type, "shadowsocks") ? PNV_SERVICE_SHADOWSOCKS
                  : g_str_equal(type, "vmess")  ? PNV_SERVICE_VMESS
                                                : NULL;
        if (!service) {
            skip(r, PNV_SKIP_PROTOCOL, type, remarks ? remarks : tag);
            continue;
        }
        text = config_of(o, via);
        take(r, text, service, remarks ? remarks : tag);
    }
}

static gboolean json(Reader *r, const char *text, gsize length)
{
    g_autoptr(JsonParser) parser = json_parser_new();
    JsonNode *root;

    if (pnv_json_nesting(text) > JSON_MAX_DEPTH || !json_parser_load_from_data(parser, text, length, NULL) ||
        !(root = json_parser_get_root(parser)))
        return FALSE;
    if (JSON_NODE_HOLDS_OBJECT(root)) {
        config(r, json_node_get_object(root), NULL);
        return TRUE;
    }
    if (!JSON_NODE_HOLDS_ARRAY(root))
        return FALSE;
    /* xray's JSON subscription: an array of whole configurations, each named by "remarks". */
    for (guint i = 0; i < json_array_get_length(json_node_get_array(root)); i++) {
        JsonNode *n = json_array_get_element(json_node_get_array(root), i);
        g_autofree char *remarks = NULL;
        if (!JSON_NODE_HOLDS_OBJECT(n))
            continue;
        remarks = pnv_json_scalar(json_node_get_object(n), "remarks");
        config(r, json_node_get_object(n), remarks);
    }
    return TRUE;
}

/* Clash and Mihomo (9.17): the proxies, each by the same import rules. */
static gboolean clash(Reader *r, const char *text)
{
    gboolean rules = FALSE;
    g_autoptr(GPtrArray) proxies = pnv_clash_proxies(text, strlen(text), &rules);

    if (!proxies)
        return FALSE;
    if (rules)
        r->sub->routing_ignored = TRUE;
    for (guint i = 0; i < proxies->len; i++) {
        const PnvClashProxy *proxy = proxies->pdata[i];
        if (!counted(r))
            break;
        if (proxy->unsupported)
            skip(r, proxy->service ? PNV_SKIP_UNSUPPORTED : PNV_SKIP_PROTOCOL, proxy->unsupported, proxy->remark);
        else
            take(r, proxy->config, proxy->service, proxy->remark);
    }
    return TRUE;
}

/* A body without "://" that is base64 (standard or URL-safe, padded or not, wrapped or not): its text. */
static char *unbase64(const char *body)
{
    GString *b64 = g_string_new(NULL);
    g_autofree guchar *raw = NULL;
    gsize length;
    char *text;

    for (const char *s = body; *s; s++) {
        if (g_ascii_isspace(*s))
            continue;
        if (!g_ascii_isalnum(*s) && !strchr("+/=-_", *s)) {
            g_string_free(b64, TRUE);
            return NULL;
        }
        g_string_append_c(b64, *s == '-' ? '+' : *s == '_' ? '/' : *s);
    }
    while (b64->len % 4)
        g_string_append_c(b64, '=');
    raw = g_base64_decode(b64->str, &length);
    g_string_free(b64, TRUE);
    text = raw && length ? g_strndup((const char *)raw, length) : NULL;
    if (text && (!g_utf8_validate(text, -1, NULL) || strlen(text) != length)) {
        g_free(text);
        return NULL;
    }
    return text;
}

static void lines(Reader *r, const char *text)
{
    g_auto(GStrv) all = g_strsplit(text, "\n", -1);

    for (GStrv l = all; *l; l++) {
        char *line = g_strstrip(*l);
        if (!*line)
            continue;
        /* #name: value carries a header in the body. */
        if (*line == '#') {
            char *colon = strchr(line, ':');
            if (colon) {
                g_autofree char *name = g_strstrip(g_strndup(line + 1, colon - line - 1));
                header(r->sub, name, g_strstrip(colon + 1));
            }
            continue;
        }
        if (strstr(line, "://"))
            share_link(r, line);
    }
}

PnvSubscription *pnv_subscription_parse(const char *body, gsize length, const char *const *headers, PnvSubLists lists,
                                        gpointer data, PnvProblem *p)
{
    g_autoptr(PnvSubscription) sub = g_new0(PnvSubscription, 1);
    Reader r = {sub, lists, data, 0};
    g_autofree char *decoded = NULL, *copy = NULL;
    const char *text;
    guint happ = 0;

    sub->servers = g_ptr_array_new_with_free_func(server_free);
    sub->skipped = g_array_new(FALSE, TRUE, sizeof(PnvSubSkipped));
    if (length > PNV_SUB_MAX_SIZE)
        return fail(p, PNV_E_IMPORT_TOO_LARGE, PNV_SUB_MAX_SIZE), NULL;
    if (!g_utf8_validate_len(body, length, NULL) || memchr(body, '\0', length))
        return fail(p, PNV_E_NOT_UTF8, 0), NULL;
    copy = g_strndup(body, length);
    text = copy;
    if (g_str_has_prefix(text, "\xef\xbb\xbf"))
        text += 3;
    while (g_ascii_isspace(*text))
        text++;
    if (g_str_has_prefix(text, "age-encryption.org/") || g_str_has_prefix(text, "-----BEGIN AGE ENCRYPTED FILE-----"))
        return fail(p, PNV_E_SUB_ENCRYPTED, 0), NULL;
    if (*text == '{' || *text == '[') {
        if (!json(&r, text, strlen(text)))
            return fail(p, PNV_E_IMPORT_FORMAT, 0), NULL;
    } else if (pnv_clash_detect(text)) {
        if (!clash(&r, text))
            return fail(p, PNV_E_IMPORT_FORMAT, 0), NULL;
    } else {
        if (!strstr(text, "://") && (decoded = unbase64(text)))
            text = decoded;
        if (!strstr(text, "://"))
            return fail(p, PNV_E_IMPORT_FORMAT, 0), NULL;
        lines(&r, text);
    }
    for (guint i = 0; headers && headers[i] && headers[i + 1]; i += 2)
        header(sub, headers[i], headers[i + 1]);
    for (guint i = 0; i < sub->skipped->len; i++)
        happ += g_array_index(sub->skipped, PnvSubSkipped, i).reason == PNV_SKIP_HAPP;
    if (!sub->servers->len && happ && happ == sub->skipped->len)
        return fail(p, PNV_E_SUB_HAPP, 0), NULL;
    return g_steal_pointer(&sub);
}

void pnv_subscription_free(PnvSubscription *sub)
{
    if (!sub)
        return;
    g_ptr_array_unref(sub->servers);
    for (guint i = 0; i < sub->skipped->len; i++) {
        PnvSubSkipped *s = &g_array_index(sub->skipped, PnvSubSkipped, i);
        g_free(s->what);
        g_free(s->remark);
    }
    g_array_unref(sub->skipped);
    g_free(sub->title);
    g_free(sub->web_page);
    g_free(sub->support);
    g_free(sub->announce);
    g_free(sub);
}
