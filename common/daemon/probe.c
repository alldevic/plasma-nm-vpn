/* SPDX-License-Identifier: MIT */
/* Latency on demand (10.22, design.md, "Decided for 0.4.0", "Probes"): <daemon> --probe, run by the user's updater
 * as the user, reads one server's profile as JSON on stdin ({"service", "data", "secrets"}), starts the protocol's
 * core with the server as its only outbound and a SOCKS inbound on 127.0.0.1 with credentials of this probe alone,
 * times a DNS query through it to the profile's DNS server (or Cloudflare's), stops the core and prints
 * {"ms": N} or {"error": "..."}. The server's name is resolved here once; an address in a range never routed to the
 * internet is refused, and the address that passed is the one the core dials. Like any of the user's traffic the
 * probe follows the routing table: through a tunnel of ours when one is up, directly when none is, which the module
 * says before the user asks. Nothing of root, no D-Bus, no NM. */
#include <arpa/inet.h>
#include <glib/gstdio.h>
#include <json-glib/json-glib.h>
#include <signal.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "pnv-daemon.h"
#include "pnv-resrules.h"

#define START_MS 3000
#define QUERY_S 5

static void put(JsonObject *o, const char *name, JsonNode *node, gpointer table)
{
    if (JSON_NODE_HOLDS_VALUE(node) && json_node_get_value_type(node) == G_TYPE_STRING)
        g_hash_table_insert(table, g_strdup(name), g_strdup(json_node_get_string(node)));
    (void)o;
}

static int reply(const char *key, JsonNode *value)
{
    g_autoptr(JsonBuilder) b = json_builder_new();
    g_autoptr(JsonGenerator) g = json_generator_new();
    g_autoptr(JsonNode) root = NULL;
    g_autofree char *text = NULL;

    json_builder_begin_object(b);
    json_builder_set_member_name(b, key);
    json_builder_add_value(b, value);
    json_builder_end_object(b);
    root = json_builder_get_root(b);
    json_generator_set_root(g, root);
    text = json_generator_to_data(g, NULL);
    g_print("%s\n", text);
    return 0;
}

static int failed(const char *fmt, ...) G_GNUC_PRINTF(1, 2);

static int failed(const char *fmt, ...)
{
    va_list args;
    g_autofree char *message = NULL;

    va_start(args, fmt);
    message = g_strdup_vprintf(fmt, args);
    va_end(args);
    return reply("error", json_node_init_string(json_node_alloc(), message));
}

/* The server's address: a literal as it is, a name resolved once; never one the routing rules never add. */
static char *server_address(const PnvProfile *profile, GError **error)
{
    g_autoptr(PnvResRules) rules = pnv_res_rules_new();
    g_autoptr(GResolver) resolver = g_resolver_get_default();
    g_autolist(GInetAddress) found = NULL;
    PnvResRecord record = {.version = PNV_RESLINK_VERSION, .count = 1, .name_length = 1, .name = "x"};
    g_autofree char *ip = NULL;

    if (g_hostname_is_ip_address(profile->server)) {
        ip = g_strdup(profile->server);
    } else {
        if (!(found = g_resolver_lookup_by_name(resolver, profile->server, NULL, error)))
            return NULL;
        ip = g_inet_address_to_string(found->data);
    }
    record.addresses[0].family = strchr(ip, ':') ? AF_INET6 : AF_INET;
    record.addresses[0].ttl = PNV_RESLINK_TTL_MIN;
    inet_pton(record.addresses[0].family, ip, record.addresses[0].address);
    if (pnv_res_decide(rules, &record, 0, 0) == PNV_RES_NEVER) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED, "%s is not an address on the internet", ip);
        return NULL;
    }
    return g_steal_pointer(&ip);
}

char *pnv_probe_strip(const char *config, GError **error)
{
    g_autoptr(JsonParser) parser = json_parser_new();
    g_autoptr(JsonGenerator) g = json_generator_new();
    JsonObject *root;
    JsonArray *inbounds, *kept;

    if (!json_parser_load_from_data(parser, config, -1, error))
        return NULL;
    root = json_node_get_object(json_parser_get_root(parser));
    inbounds = json_object_get_array_member(root, "inbounds");
    kept = json_array_new();
    for (guint i = 0; inbounds && i < json_array_get_length(inbounds); i++) {
        JsonObject *in = json_array_get_object_element(inbounds, i);
        if (g_strcmp0(json_object_get_string_member_with_default(in, "type", ""), "tun") != 0 &&
            g_strcmp0(json_object_get_string_member_with_default(in, "protocol", ""), "tun") != 0)
            json_array_add_element(kept, json_node_copy(json_array_get_element(inbounds, i)));
    }
    json_object_set_array_member(root, "inbounds", kept);
    json_generator_set_root(g, json_parser_get_root(parser));
    return json_generator_to_data(g, NULL);
}

/* Through a session (11.15): the outbounds that dial a server dial it through the session's fetch inbound, a SOCKS5
 * hop on 127.0.0.1 with its credentials, sing-box by detour and xray by dialerProxy; the server's name goes through
 * the hop unresolved. */
static char *through(const char *config, const char *core, guint port, const char *user, const char *password,
                     GError **error)
{
    g_autoptr(JsonParser) parser = json_parser_new();
    g_autoptr(JsonGenerator) g = json_generator_new();
    gboolean xray = g_str_equal(core, "xray");
    JsonObject *root, *via = json_object_new();
    JsonArray *outbounds;

    if (!json_parser_load_from_data(parser, config, -1, error)) {
        json_object_unref(via);
        return NULL;
    }
    root = json_node_get_object(json_parser_get_root(parser));
    outbounds = json_object_get_array_member(root, "outbounds");
    for (guint i = 0; outbounds && i < json_array_get_length(outbounds); i++) {
        JsonObject *o = json_array_get_object_element(outbounds, i);
        if (xray && json_object_has_member(o, "streamSettings")) {
            JsonObject *stream = json_object_get_object_member(o, "streamSettings"), *sockopt;
            if (!json_object_has_member(stream, "sockopt"))
                json_object_set_object_member(stream, "sockopt", json_object_new());
            sockopt = json_object_get_object_member(stream, "sockopt");
            json_object_remove_member(sockopt, "interface");
            json_object_set_string_member(sockopt, "dialerProxy", "via");
        } else if (!xray && json_object_has_member(o, "server") && !json_object_has_member(o, "detour")) {
            json_object_remove_member(o, "bind_interface");
            json_object_set_string_member(o, "detour", "via");
        }
    }
    json_object_set_string_member(via, "tag", "via");
    if (xray) {
        JsonObject *settings = json_object_new(), *server = json_object_new(), *account = json_object_new();
        JsonArray *servers = json_array_new(), *users = json_array_new();
        json_object_set_string_member(account, "user", user);
        json_object_set_string_member(account, "pass", password);
        json_array_add_object_element(users, account);
        json_object_set_string_member(server, "address", "127.0.0.1");
        json_object_set_int_member(server, "port", port);
        json_object_set_array_member(server, "users", users);
        json_array_add_object_element(servers, server);
        json_object_set_array_member(settings, "servers", servers);
        json_object_set_string_member(via, "protocol", "socks");
        json_object_set_object_member(via, "settings", settings);
    } else {
        json_object_set_string_member(via, "type", "socks");
        json_object_set_string_member(via, "server", "127.0.0.1");
        json_object_set_int_member(via, "server_port", port);
        json_object_set_string_member(via, "version", "5");
        json_object_set_string_member(via, "username", user);
        json_object_set_string_member(via, "password", password);
    }
    json_array_add_object_element(outbounds, via);
    json_generator_set_root(g, json_parser_get_root(parser));
    return json_generator_to_data(g, NULL);
}

static guint free_port(void)
{
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t size = sizeof a;
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    guint port = 0;

    if (fd >= 0 && bind(fd, (struct sockaddr *)&a, sizeof a) == 0 && getsockname(fd, (struct sockaddr *)&a, &size) == 0)
        port = ntohs(a.sin_port);
    if (fd >= 0)
        close(fd);
    return port;
}

static gboolean listening(guint port)
{
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    gboolean ok = fd >= 0 && connect(fd, (struct sockaddr *)&a, sizeof a) == 0;

    if (fd >= 0)
        close(fd);
    return ok;
}

static char *random_hex(guint bytes)
{
    GString *out = g_string_new(NULL);
    for (guint i = 0; i < bytes; i++)
        g_string_append_printf(out, "%02x", g_random_int_range(0, 256));
    return g_string_free(out, FALSE);
}

int pnv_daemon_probe(const PnvProtocol *const *table)
{
    g_autoptr(GError) error = NULL;
    g_autoptr(GIOChannel) in = g_io_channel_unix_new(STDIN_FILENO);
    g_autofree char *text = NULL, *ip = NULL, *user = random_hex(8), *password = random_hex(16), *config = NULL;
    g_autofree char *dir = NULL, *path = NULL, *core = NULL, *proxy = NULL;
    g_autoptr(JsonParser) parser = json_parser_new();
    g_autoptr(GHashTable) data = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
    g_autoptr(GHashTable) secrets = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
    g_autoptr(PnvList) allowed = pnv_list_new();
    g_autoptr(PnvProfile) profile = NULL;
    g_autoptr(GSubprocess) process = NULL;
    g_auto(PnvProblem) problem = {0};
    const PnvProtocol *protocol = NULL;
    const char *service, *target;
    JsonObject *root, *o, *via;
    gsize length;
    guint port;
    gint64 start;

    if (g_io_channel_read_to_end(in, &text, &length, &error) != G_IO_STATUS_NORMAL || length > 64 * 1024 ||
        !json_parser_load_from_data(parser, text, length, NULL) || !JSON_NODE_HOLDS_OBJECT(json_parser_get_root(parser)))
        return failed("no profile on stdin");
    root = json_node_get_object(json_parser_get_root(parser));
    service = json_object_get_string_member_with_default(root, "service", "");
    for (const PnvProtocol *const *p = table; *p; p++)
        if (g_str_equal((*p)->service, service))
            protocol = *p;
    if (!protocol || !protocol->probe_config)
        return failed("not measured for %s", service);
    if ((o = json_object_get_object_member(root, "data")))
        json_object_foreach_member(o, put, data);
    if ((o = json_object_get_object_member(root, "secrets")))
        json_object_foreach_member(o, put, secrets);
    for (const PnvListFile *f = protocol->lists; f && f->path; f++)
        if (!pnv_list_merge_file(allowed, f->path, f->prefix, &problem))
            pnv_problem_clear(&problem);
    if (!(profile = pnv_profile_parse(service, data, secrets, allowed, &problem)))
        return failed("invalid profile: %s", pnv_code_name(problem.code));
    via = json_object_get_object_member(root, "via");
    /* Through a session the name is resolved past its hop; an address still has to be one on the internet. */
    if (via && !g_hostname_is_ip_address(profile->server))
        ip = g_strdup(profile->server);
    else if (!(ip = server_address(profile, &error)))
        return failed("%s", error->message);
    if (!(port = free_port()))
        return failed("no free port");
    if (!(config = protocol->probe_config(profile, ip, port, user, password, &error)))
        return failed("%s", error->message);
    if (via) {
        g_autofree char *plain = g_steal_pointer(&config);
        const char *via_user = json_object_get_string_member_with_default(via, "user", "");
        const char *via_password = json_object_get_string_member_with_default(via, "password", "");
        gint64 via_port = json_object_get_int_member_with_default(via, "port", 0);
        if (via_port < 1 || via_port > 65535 || !*via_user || !*via_password)
            return failed("a bad hop");
        config = through(plain, protocol->probe_core, (guint)via_port, via_user, via_password, &error);
        explicit_bzero(plain, strlen(plain));
        if (!config)
            return failed("%s", error->message);
    }
    /* The config holds the server's credentials: a 0700 directory of the user's own, in the runtime directory or,
     * without a session, the temporary one. */
    dir = g_build_filename(g_get_user_runtime_dir(), "plasma-nm-vpn-probe-XXXXXX", NULL);
    if (!g_mkdtemp_full(dir, 0700)) {
        g_free(dir);
        if (!(dir = g_dir_make_tmp("plasma-nm-vpn-probe-XXXXXX", NULL)))
            return failed("no directory for the config");
    }
    path = g_build_filename(dir, "config.json", NULL);
    if (!g_file_set_contents_full(path, config, -1, G_FILE_SET_CONTENTS_NONE, 0600, &error)) {
        g_rmdir(dir);
        return failed("%s", error->message);
    }
    explicit_bzero(config, strlen(config));
    core = g_build_filename(PNV_CORE_DIR, protocol->probe_core, NULL);
    process = g_subprocess_new(G_SUBPROCESS_FLAGS_STDOUT_SILENCE | G_SUBPROCESS_FLAGS_STDERR_SILENCE, &error, core,
                               "run", "-c", path, NULL);
    for (guint t = 0; process && !listening(port) && t < START_MS; t += 50)
        g_usleep(50 * 1000);
    /* The core has read its config by the time it listens. */
    g_unlink(path);
    g_rmdir(dir);
    if (!process)
        return failed("%s", error->message);
    target = profile->dns && profile->dns->len ? profile->dns->pdata[0] : "1.1.1.1";
    proxy = g_strdup_printf("socks5://%s:%s@127.0.0.1:%u", user, password, port);
    start = g_get_monotonic_time();
    if (!listening(port) || !pnv_dns_query_via(proxy, target, QUERY_S, &error)) {
        g_subprocess_send_signal(process, SIGKILL);
        return failed("%s", error ? error->message : "the core did not start");
    }
    g_subprocess_send_signal(process, SIGKILL);
    g_subprocess_wait(process, NULL, NULL);
    return reply("ms", json_node_init_int(json_node_alloc(), (g_get_monotonic_time() - start) / 1000));
}
