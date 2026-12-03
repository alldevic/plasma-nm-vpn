/* SPDX-License-Identifier: MIT */
/* plasma-nm-vpn-fetch (9.8, 9.18): one subscription fetch per connection of its socket, for any local user. The
 * request is one JSON line: {"url": "https://…", "headers": [["User-Agent", "…"], …]}. The fetch goes through a
 * session of ours when one is up (its fetch inbound or TUN, whose credentials never leave root), directly only when
 * none is, and never falls back from one to the other. The answer is one JSON line, {"status", "path", "headers",
 * "length"} or {"error", "reason"}, then the body. The URL is a secret: it is never logged. */
#define _GNU_SOURCE /* struct ucred */
#include <errno.h>
#include <glib/gstdio.h>
#include <json-glib/json-glib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "pnv-fetch.h"

#define MAX_REQUEST (16 * 1024)
#define MAX_BODY (5 * 1024 * 1024)

/* What a client may send: a User-Agent of its choice and the HWID headers panels read (9.18). */
static const char *const allowed[] = {"user-agent", "x-hwid", "x-device-os", "x-ver-os", "x-device-model", NULL};
/* What comes back: the de facto subscription headers, the HWID answers, and those that name another URL, which the
 * updater shows and never follows. */
static const char *const keep[] = {"subscription-userinfo", "profile-update-interval", "profile-title",
                                   "profile-web-page-url", "support-url", "announce", "content-disposition",
                                   "x-hwid-*", "profile-*", "routing", NULL};

static void answer(JsonBuilder *b)
{
    g_autoptr(JsonGenerator) gen = json_generator_new();
    g_autoptr(JsonNode) root = json_builder_get_root(b);
    g_autofree char *line = NULL;

    json_generator_set_root(gen, root);
    line = json_generator_to_data(gen, NULL);
    if (write(STDOUT_FILENO, line, strlen(line)) < 0 || write(STDOUT_FILENO, "\n", 1) < 0)
        _exit(1);
}

static int refuse(const char *reason, const char *message)
{
    g_autoptr(JsonBuilder) b = json_builder_new();

    json_builder_begin_object(b);
    json_builder_set_member_name(b, "reason");
    json_builder_add_string_value(b, reason);
    json_builder_set_member_name(b, "error");
    json_builder_add_string_value(b, message);
    json_builder_end_object(b);
    answer(b);
    return 0;
}

static gboolean printable(const char *value, gsize max)
{
    gsize n = 0;

    for (const char *c = value; *c; c++, n++)
        if ((guchar)*c < 0x20 || (guchar)*c > 0x7e || n >= max)
            return FALSE;
    return TRUE;
}

/* Kill switch blocks listed: no tunnel and no direct way out, which the updater offers to clear. */
static gboolean blocked(void)
{
    g_autofree char *status = NULL;
    return g_file_get_contents("/run/plasma-nm-vpn/guard-status", &status, NULL, NULL) && strchr(status, '[');
}

static char *read_request(void)
{
    GString *line = g_string_new(NULL);
    char c;

    while (line->len < MAX_REQUEST && read(STDIN_FILENO, &c, 1) == 1 && c != '\n')
        g_string_append_c(line, c);
    return g_string_free(line, FALSE);
}

int main(void)
{
    g_autofree char *request = read_request(), *proxy = NULL, *interface = NULL, *body = NULL;
    g_autofree char *dir = g_dir_make_tmp("pnv-fetch-XXXXXX", NULL), *out = NULL;
    g_autoptr(JsonParser) parser = json_parser_new();
    g_autoptr(GPtrArray) headers = g_ptr_array_new();
    g_autoptr(JsonBuilder) b = json_builder_new();
    g_autoptr(GError) error = NULL;
    PnvFetchResult result = {0};
    struct ucred peer = {0};
    socklen_t peer_len = sizeof peer;
    JsonObject *req;
    JsonArray *list;
    const char *url;
    gsize length = 0;
    GHashTableIter it;
    gpointer name, value;

    getsockopt(STDIN_FILENO, SOL_SOCKET, SO_PEERCRED, &peer, &peer_len);
    if (!dir)
        return refuse("internal", "no temporary directory");
    if (!json_parser_load_from_data(parser, request, -1, NULL) || !JSON_NODE_HOLDS_OBJECT(json_parser_get_root(parser)))
        return refuse("request", "the request is not a JSON object");
    req = json_node_get_object(json_parser_get_root(parser));
    url = json_object_get_string_member_with_default(req, "url", NULL);
    if (!url || !printable(url, 4096) || !g_str_has_prefix(url, "https://"))
        return refuse("refused", "only an https:// URL is fetched");
    list = json_object_has_member(req, "headers") ? json_object_get_array_member(req, "headers") : NULL;
    for (guint i = 0; list && i < json_array_get_length(list) && i < 8; i++) {
        JsonArray *pair = json_array_get_array_element(list, i);
        const char *n = pair && json_array_get_length(pair) == 2 ? json_array_get_string_element(pair, 0) : NULL;
        const char *v = n ? json_array_get_string_element(pair, 1) : NULL;
        g_autofree char *lower = n ? g_ascii_strdown(n, -1) : NULL;
        if (!v || !g_strv_contains(allowed, lower) || !printable(v, 256))
            return refuse("request", "a header that is not allowed");
        g_ptr_array_add(headers, (gpointer)n);
        g_ptr_array_add(headers, (gpointer)v);
    }
    g_ptr_array_add(headers, NULL);

    /* Through a tunnel whenever one is up; directly only when none is, and not under a block. */
    if (!pnv_fetch_route(&proxy, &interface) && blocked())
        return refuse("blocked", "a kill switch block is in place and no VPN is up");
    out = g_build_filename(dir, "body", NULL);
    if (!pnv_fetch_with(url, (const char *const *)headers->pdata, keep,
                        &(PnvFetchPath){.proxy = proxy, .interface = interface, .ca_file = NULL}, MAX_BODY, out,
                        &result, &error)) {
        g_message("uid %u: fetch %s failed", peer.uid, proxy || interface ? "through the tunnel" : "directly");
        g_rmdir(dir);
        return refuse(strstr(error->message, "refused") ? "refused" : strstr(error->message, "larger") ? "too-large"
                                                                                                       : "transport",
                      error->message);
    }
    g_file_get_contents(out, &body, &length, NULL);
    g_unlink(out);
    g_rmdir(dir);
    g_message("uid %u: fetched %s: status %ld, %zu bytes", peer.uid,
              proxy || interface ? "through the tunnel" : "directly", result.status, length);

    json_builder_begin_object(b);
    json_builder_set_member_name(b, "status");
    json_builder_add_int_value(b, result.status);
    json_builder_set_member_name(b, "path");
    json_builder_add_string_value(b, proxy || interface ? "tunnel" : "direct");
    json_builder_set_member_name(b, "headers");
    json_builder_begin_object(b);
    g_hash_table_iter_init(&it, result.headers);
    while (g_hash_table_iter_next(&it, &name, &value)) {
        json_builder_set_member_name(b, name);
        json_builder_add_string_value(b, value);
    }
    json_builder_end_object(b);
    json_builder_set_member_name(b, "length");
    json_builder_add_int_value(b, length);
    json_builder_end_object(b);
    answer(b);
    g_hash_table_unref(result.headers);
    if (length && write(STDOUT_FILENO, body, length) < 0)
        return 1;
    return 0;
}
