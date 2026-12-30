/* SPDX-License-Identifier: MIT */
/* plasma-nm-vpn-fetch (9.8, 9.18): one subscription fetch per connection of its socket, for any local user. The
 * request is one JSON line: {"url": "https://…", "headers": [["User-Agent", "…"], …]}. The fetch goes through a
 * session of ours when one is up (its fetch inbound or TUN, whose credentials never leave root), directly only when
 * none is, and never falls back from one to the other. The answer is one JSON line, {"status", "path", "headers",
 * "length"} or {"error", "reason"}, then the body. The URL is a secret: it is never logged.
 *
 * From 0.5.0 (11.15) a request {"probe": {"service", "data", "secrets"}} measures a server through a session of the
 * peer's own: a succeeded proxy-core session whose owner-uid is the peer's, under no block. The protocol's daemon runs
 * its --probe mode in a unit of root's that reaches only 127.0.0.1 (netlink for the core's interface monitor, no unix
 * socket), with the session's fetch inbound as its hop; the
 * hop's credentials go on its stdin, never to the peer. The answer is the probe's own line, {"ms"} or {"error"}. */
#define _GNU_SOURCE /* struct ucred */
#include <errno.h>
#include <glib/gstdio.h>
#include <json-glib/json-glib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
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

#define PROBE_MAX (64 * 1024)

/* The fetch inbound of a succeeded session the uid owns, and its password; FALSE: none. udp: only an inbound that
 * relays UDP per association (sing-box's; 11.18). */
static gboolean own_session(uid_t uid, gboolean udp, guint *port, char **password)
{
    g_autoptr(GDir) dir = g_dir_open("/run/plasma-nm-vpn", 0, NULL);
    const char *name;

    while (dir && (name = g_dir_read_name(dir))) {
        g_autofree char *path = g_build_filename("/run/plasma-nm-vpn", name, "state", NULL);
        g_autoptr(GKeyFile) state = g_key_file_new();
        g_autofree char *owner = NULL, *p = NULL, *secret = NULL;

        if (strlen(name) != 36 || !g_key_file_load_from_file(state, path, G_KEY_FILE_NONE, NULL) ||
            !g_key_file_get_boolean(state, "session", "succeeded", NULL) ||
            (udp && !g_key_file_get_boolean(state, "session", "fetch-udp", NULL)))
            continue;
        owner = g_key_file_get_string(state, "session", "owner-uid", NULL);
        p = g_key_file_get_string(state, "session", "fetch-port", NULL);
        secret = g_key_file_get_string(state, "session", "fetch-password", NULL);
        if (owner && p && secret && g_ascii_strtoull(owner, NULL, 10) == uid && strspn(p, "0123456789") == strlen(p) &&
            strspn(secret, "0123456789abcdef") == strlen(secret)) {
            *port = (guint)g_ascii_strtoull(p, NULL, 10);
            *password = g_steal_pointer(&secret);
            return *port > 0 && *port < 65536;
        }
    }
    return FALSE;
}

/* The request to the core's probe socket, the answer back until it closes (11.18): systemd starts the probe there,
 * in its sandbox; this service has no way to start one itself. NULL with the reason. */
static char *probe_run(const char *path, const char *text, const char **why)
{
    struct sockaddr_un a = {.sun_family = AF_UNIX};
    struct timeval tv = {35, 0};
    GString *out = g_string_new(NULL);
    gsize done = 0, length = strlen(text);
    char buf[4096];
    ssize_t n;
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);

    g_strlcpy(a.sun_path, path, sizeof a.sun_path);
    if (fd < 0 || connect(fd, (struct sockaddr *)&a, sizeof a) != 0) {
        *why = "the core's probe service is not there";
        goto fail;
    }
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    while (done < length && (n = write(fd, text + done, length - done)) > 0)
        done += (gsize)n;
    if (done < length || shutdown(fd, SHUT_WR) != 0) {
        *why = "the probe took no request";
        goto fail;
    }
    while (out->len <= PROBE_MAX && (n = read(fd, buf, sizeof buf)) > 0)
        g_string_append_len(out, buf, n);
    close(fd);
    return g_string_free(out, FALSE);
fail:
    if (fd >= 0)
        close(fd);
    g_string_free(out, TRUE);
    return NULL;
}

static int probe(uid_t uid, JsonObject *request)
{
    g_autoptr(JsonGenerator) gen = json_generator_new();
    g_autoptr(JsonNode) input = NULL;
    g_autofree char *password = NULL, *text = NULL, *out = NULL;
    const char *service = json_object_get_string_member_with_default(request, "service", "");
    const gboolean quic = g_str_equal(service, "org.freedesktop.NetworkManager.pnv.hysteria2") ||
                          g_str_equal(service, "org.freedesktop.NetworkManager.pnv.tuic");
    const char *why = NULL;
    JsonObject *via = json_object_new();
    guint port = 0;

    if (blocked())
        return refuse("blocked", "a kill switch block is in place");
    if (!own_session(uid, quic, &port, &password))
        return refuse("no-session", quic ? "a QUIC server is measured only through a sing-box connection of yours"
                                         : "no VPN connection of yours with a fetch inbound is up");
    if (!g_str_has_prefix(service, "org.freedesktop.NetworkManager.pnv.") ||
        g_str_equal(service, "org.freedesktop.NetworkManager.pnv.amneziawg"))
        return refuse("request", "not measured for this service");
    json_object_set_int_member(via, "port", port);
    json_object_set_string_member(via, "user", PNV_FETCH_USER);
    json_object_set_string_member(via, "password", password);
    json_object_set_object_member(request, "via", via);
    input = json_node_init_object(json_node_alloc(), request);
    json_generator_set_root(gen, input);
    text = json_generator_to_data(gen, NULL);
    out = probe_run(g_str_equal(service, "org.freedesktop.NetworkManager.pnv.vless") ? "/run/plasma-nm-vpn-probe-xray.sock"
                                                                                    : "/run/plasma-nm-vpn-probe-sb.sock",
                    text, &why);
    explicit_bzero(text, strlen(text));
    if (!out)
        return refuse("internal", why);
    g_message("uid %u: measured through its session", uid);
    if (!*out || strlen(out) > PROBE_MAX)
        return refuse("internal", "the probe gave no answer");
    g_strchomp(out);
    if (write(STDOUT_FILENO, out, strlen(out)) < 0 || write(STDOUT_FILENO, "\n", 1) < 0)
        return 1;
    return 0;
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

    if (getsockopt(STDIN_FILENO, SOL_SOCKET, SO_PEERCRED, &peer, &peer_len) != 0 || peer_len != sizeof peer)
        return refuse("internal", "no peer credentials");
    if (!dir)
        return refuse("internal", "no temporary directory");
    if (!json_parser_load_from_data(parser, request, -1, NULL) || !json_parser_get_root(parser) ||
        !JSON_NODE_HOLDS_OBJECT(json_parser_get_root(parser)))
        return refuse("request", "the request is not a JSON object");
    req = json_node_get_object(json_parser_get_root(parser));
    if (json_object_has_member(req, "probe")) {
        JsonObject *p = json_object_get_object_member(req, "probe");
        return p ? probe(peer.uid, json_object_ref(p)) : refuse("request", "the probe is not an object");
    }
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
