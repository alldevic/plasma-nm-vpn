/* SPDX-License-Identifier: MIT */
/* AmneziaWG's session resolver (10.14, design.md, "DNS-filled sets"): a socket unit on an address of the session's
 * TUN and its service, the resolver as a dynamic user without capabilities, its upstream the profile's DNS servers
 * through the TUN. Its address is the first host of a /30 reserved from the TUN pool as the proxy cores' subnets
 * are, so no other session takes it. Root's end of the link is a SOCK_SEQPACKET socket in the run directory,
 * bind-mounted into the resolver's namespace, which takes a peer only from the resolver unit's cgroup (the dynamic
 * uid changes with each start) and at most RATE records a second. Each record is parsed as fixed binary, decided by
 * pnv-resrules.h from its name and addresses alone, and its elements go into the session's DNS-filled sets in one
 * libnftables batch before the ack (10.15). A set at its cap, or a resolver systemd gave up restarting, takes the
 * session to the full tunnel with the profile's DNS until it reconnects. */
#define _GNU_SOURCE
#include <errno.h>
#include <arpa/inet.h>
#include <glib-unix.h>
#include <nftables/libnftables.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include "pnv-banners.h"
#include "pnv-reslink.h"
#include "pnv-resrules.h"
#include "session.h"

#define IP "/usr/sbin/ip"
#define LINK "resolver.sock"
#define MEMORY_MAX (64u << 20)
#define RESTART_USEC 200000
#define START_LIMIT_USEC (60ull * G_USEC_PER_SEC)
#define START_LIMIT_BURST 5
#define RATE 200 /* records a second; the rest wait */
#define QUIET_S 120

static char *unit(const char *uuid, const char *suffix)
{
    return g_strdup_printf("plasma-nm-vpn-resolver-%s.%s", uuid, suffix);
}

static GVariant *strv(const char *a, const char *b)
{
    const char *v[] = {a, b, NULL};
    return g_variant_new_strv(v, -1);
}

static gboolean run_ip(const char *const *argv, GError **error)
{
    g_autoptr(GSubprocess) ip = g_subprocess_newv(argv, G_SUBPROCESS_FLAGS_STDOUT_SILENCE | G_SUBPROCESS_FLAGS_STDERR_PIPE,
                                                  error);
    g_autofree char *err = NULL;

    if (!ip || !g_subprocess_communicate_utf8(ip, NULL, NULL, NULL, &err, error))
        return FALSE;
    if (!g_subprocess_get_successful(ip)) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_FAILED, "ip: %s", err ? g_strstrip(err) : "failed");
        return FALSE;
    }
    return TRUE;
}

static void address_text(guint32 a, char out[16])
{
    g_snprintf(out, 16, "%u.%u.%u.%u", a >> 24, a >> 16 & 0xff, a >> 8 & 0xff, a & 0xff);
}

/* An IPAddressAllow= entry: one host. */
static void allow(GVariantBuilder *b, const char *text)
{
    guint8 bytes[16];
    int family = strchr(text, ':') ? AF_INET6 : AF_INET;

    if (inet_pton(family, text, bytes) != 1)
        return;
    g_variant_builder_add(b, "(i@ayu)", family,
                          g_variant_new_fixed_array(G_VARIANT_TYPE_BYTE, bytes, family == AF_INET ? 4 : 16, 1),
                          family == AF_INET ? 32 : 128);
}

static void deny_all(GVariantBuilder *b)
{
    static const guint8 zero[16];
    g_variant_builder_add(b, "(i@ayu)", AF_INET, g_variant_new_fixed_array(G_VARIANT_TYPE_BYTE, zero, 4, 1), 0);
    g_variant_builder_add(b, "(i@ayu)", AF_INET6, g_variant_new_fixed_array(G_VARIANT_TYPE_BYTE, zero, 16, 1), 0);
}

static GVariant *allow_list(gboolean allow_, const char *a, const char *b, const char *c)
{
    const char *v[] = {a, b, c, NULL};
    return g_variant_new("(b^as)", allow_, v);
}

static struct nft_ctx *nft(void)
{
    static struct nft_ctx *ctx;

    if (!ctx) {
        ctx = nft_ctx_new(NFT_CTX_DEFAULT);
        nft_ctx_buffer_output(ctx);
        nft_ctx_buffer_error(ctx);
    }
    return ctx;
}

static char *set_name(const char *kind, guint family, const char *uuid)
{
    return g_strdelimit(g_strdup_printf("%s%u_%s", kind, family, uuid), "-", '_');
}

/* The domain rules off for this core start: the full tunnel, NM's DNS the profile's servers again, the banner. */
static void domain_rules_off(PnvSession *s, const char *why, const char *banner)
{
    if (s->resolver_down)
        return;
    pnv_warning(s, "resolver: %s: the full tunnel until the next connect", why);
    s->resolver_down = TRUE;
    s->domain_banner = banner;
    g_clear_handle_id(&s->quiet_timer, g_source_remove);
    pnv_session_direct_remove(s);
    if (s->config_sent)
        pnv_session_send_config(s);
}

static gboolean room(GHashTable *elements, gint64 now, guint cap)
{
    GHashTableIter it;
    gpointer expiry;

    if (g_hash_table_size(elements) < cap)
        return TRUE;
    g_hash_table_iter_init(&it, elements);
    while (g_hash_table_iter_next(&it, NULL, &expiry))
        if (*(gint64 *)expiry <= now)
            g_hash_table_iter_remove(&it);
    return g_hash_table_size(elements) < cap;
}

/* The record's elements, one netlink batch; an element is replaced to take the new timeout, and a proxied one leaves
 * the direct set: the safe side wins. */
static void apply(PnvSession *s, const PnvResRecord *r)
{
    g_autoptr(GString) script = g_string_new(NULL);
    gint64 now = g_get_monotonic_time();
    guint direct = 0, proxied = 0, never = 0, held = 0, cap = PNV_DNS_SET_CAP;

#ifdef PNV_TEST_HOOKS
    /* resolver-cap: a set holds two elements, so a case reaches the cap. */
    if (pnv_test_hook(s, "resolver-cap"))
        cap = 2;
#endif
    for (guint i = 0; i < r->count && !s->resolver_down; i++) {
        const PnvResAddress *a = &r->addresses[i];
        guint family = a->family == AF_INET ? 4 : 6;
        g_autofree char *dd = set_name("dd", family, s->uuid), *dp = set_name("dp", family, s->uuid);
        char text[INET6_ADDRSTRLEN];
        PnvResVerdict v = pnv_res_decide(s->res_rules, r, i, now);
        g_autoptr(GBytes) key = NULL;
        gint64 *expiry;
        guint8 k[17] = {a->family};

        inet_ntop(a->family, a->address, text, sizeof text);
        if (v == PNV_RES_NEVER)
            never++;
        else if (v == PNV_RES_HELD)
            held++;
        if (v != PNV_RES_DIRECT && v != PNV_RES_PROXIED)
            continue;
        memcpy(k + 1, a->address, 16);
        key = g_bytes_new(k, sizeof k);
        if (v == PNV_RES_DIRECT) {
            if (!room(s->res_direct, now, cap)) {
                domain_rules_off(s, "the direct set is full", PNV_BANNER_SET_FULL);
                return;
            }
            expiry = g_new(gint64, 1);
            *expiry = now + (gint64)(a->ttl + 60) * G_USEC_PER_SEC;
            g_hash_table_replace(s->res_direct, g_bytes_ref(key), expiry);
            g_string_append_printf(script, "destroy element inet plasma_nm_vpn %1$s { %2$s }\n"
                                           "add element inet plasma_nm_vpn %1$s { %2$s timeout %3$us }\n",
                                   dd, text, a->ttl + 60);
            direct++;
        } else {
            /* Decided proxied, it is remembered in the rules already. */
            if (!room(s->res_rules->live, now, cap)) {
                domain_rules_off(s, "the proxied set is full", PNV_BANNER_SET_FULL);
                return;
            }
            g_hash_table_remove(s->res_direct, key);
            g_string_append_printf(script, "destroy element inet plasma_nm_vpn %1$s { %3$s }\n"
                                           "destroy element inet plasma_nm_vpn %2$s { %3$s }\n"
                                           "add element inet plasma_nm_vpn %2$s { %3$s timeout %4$us }\n",
                                   dd, dp, text, a->ttl + 60);
            proxied++;
        }
    }
    if (script->len && nft_run_cmd_from_buffer(nft(), script->str) != 0)
        pnv_warning(s, "resolver: the elements were not added: %s", g_strstrip((char *)nft_ctx_get_error_buffer(nft())));
    g_debug("[%s] resolver: %u direct, %u proxied, %u never added, %u held by the tunnel", s->uuid, direct, proxied,
            never, held);
}

static void drop_peer(PnvSession *s, int fd)
{
    g_hash_table_remove(s->link_peers, GINT_TO_POINTER(fd));
}

static gboolean peer_ready(int fd, GIOCondition condition, gpointer data);

static gboolean resume(gpointer data)
{
    PnvSession *s = data;
    GHashTableIter it;
    gpointer fd, source;

    s->rate_timer = 0;
    g_hash_table_iter_init(&it, s->link_peers);
    while (g_hash_table_iter_next(&it, &fd, &source))
        if (!GPOINTER_TO_UINT(source))
            g_hash_table_iter_replace(&it, GUINT_TO_POINTER(g_unix_fd_add(GPOINTER_TO_INT(fd),
                                                                          G_IO_IN | G_IO_HUP | G_IO_ERR, peer_ready, s)));
    return G_SOURCE_REMOVE;
}

/* At most RATE records a second: past it the peers are not read until the second is over, and the resolver waits. */
static gboolean over_rate(PnvSession *s)
{
    gint64 now = g_get_monotonic_time();
    GHashTableIter it;
    gpointer source;

    if (now - s->rate_window >= G_USEC_PER_SEC) {
        s->rate_window = now;
        s->rate_count = 0;
    }
    if (++s->rate_count <= RATE)
        return FALSE;
    g_hash_table_iter_init(&it, s->link_peers);
    while (g_hash_table_iter_next(&it, NULL, &source))
        if (GPOINTER_TO_UINT(source)) {
            g_source_remove(GPOINTER_TO_UINT(source));
            g_hash_table_iter_replace(&it, GUINT_TO_POINTER(0));
        }
    s->rate_timer = g_timeout_add(MAX(1, (G_USEC_PER_SEC - (now - s->rate_window)) / 1000), resume, s);
    return TRUE;
}

static gboolean peer_ready(int fd, GIOCondition condition, gpointer data)
{
    PnvSession *s = data;
    guint8 buffer[sizeof(PnvResRecord) + 1];
    PnvResRecord record;
    const guint8 ack = PNV_RESLINK_ACK;
    ssize_t n;

    if (condition & (G_IO_HUP | G_IO_ERR)) {
        drop_peer(s, fd);
        return G_SOURCE_REMOVE;
    }
    if (over_rate(s))
        return G_SOURCE_REMOVE;
    n = recv(fd, buffer, sizeof buffer, MSG_DONTWAIT);
    if (n < 0 && (errno == EAGAIN || errno == EINTR))
        return G_SOURCE_CONTINUE;
    if (n <= 0 || !pnv_reslink_parse(buffer, n, &record)) {
        if (n > 0)
            pnv_warning(s, "resolver: a malformed record, the link is closed");
        drop_peer(s, fd);
        return G_SOURCE_REMOVE;
    }
    apply(s, &record);
    if (!s->res_records++ && g_strcmp0(s->domain_banner, PNV_BANNER_NO_QUERIES) == 0) {
        s->domain_banner = NULL;
        pnv_message(s, "resolver: it sees queries now");
        pnv_session_send_config(s);
    }
    if (send(fd, &ack, 1, MSG_NOSIGNAL) != 1) {
        drop_peer(s, fd);
        return G_SOURCE_REMOVE;
    }
    return G_SOURCE_CONTINUE;
}

/* The unit's cgroup as systemd reports it, "" while it has none. */
static char *unit_cgroup(const char *name)
{
    g_autofree char *path = pnv_unit_path(name);
    g_autoptr(GVariant) r = NULL, v = NULL;

    if (path)
        r = g_dbus_connection_call_sync(pnv_bus(), "org.freedesktop.systemd1", path, "org.freedesktop.DBus.Properties",
                                        "Get", g_variant_new("(ss)", "org.freedesktop.systemd1.Service", "ControlGroup"),
                                        G_VARIANT_TYPE("(v)"), G_DBUS_CALL_FLAGS_NONE, -1, NULL, NULL);
    if (!r)
        return g_strdup("");
    g_variant_get(r, "(v)", &v);
    return g_variant_dup_string(v, NULL);
}

/* Only the resolver unit's own process: its dynamic uid changes with each start, its cgroup does not. */
static gboolean peer_allowed(PnvSession *s, int peer)
{
    g_autofree char *service = unit(s->uuid, "service"), *expected = unit_cgroup(service), *path = NULL;
    g_autofree char *text = NULL;
    struct ucred cred;
    socklen_t size = sizeof cred;

    if (getsockopt(peer, SOL_SOCKET, SO_PEERCRED, &cred, &size) != 0 || !*expected)
        return FALSE;
    path = g_strdup_printf("/proc/%d/cgroup", cred.pid);
    if (!g_file_get_contents(path, &text, NULL, NULL))
        return FALSE;
    /* The unified hierarchy: one line, "0::<path>". */
    return g_str_has_prefix(text, "0::") && g_str_equal(g_strchomp(text + 3), expected);
}

static gboolean link_ready(int fd, GIOCondition condition G_GNUC_UNUSED, gpointer data)
{
    PnvSession *s = data;
    int peer = accept4(fd, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK);

    if (peer < 0)
        return G_SOURCE_CONTINUE;
    if (!peer_allowed(s, peer)) {
        pnv_warning(s, "resolver: a peer from outside the resolver's unit was refused");
        close(peer);
        return G_SOURCE_CONTINUE;
    }
    g_hash_table_insert(s->link_peers, GINT_TO_POINTER(peer),
                        GUINT_TO_POINTER(g_unix_fd_add(peer, G_IO_IN | G_IO_HUP | G_IO_ERR, peer_ready, s)));
    return G_SOURCE_CONTINUE;
}

static void peer_free(gpointer key, gpointer value, gpointer data G_GNUC_UNUSED)
{
    if (GPOINTER_TO_UINT(value))
        g_source_remove(GPOINTER_TO_UINT(value));
    close(GPOINTER_TO_INT(key));
}

static void link_close(PnvSession *s)
{
    if (s->link_peers) {
        g_hash_table_foreach(s->link_peers, peer_free, NULL);
        g_hash_table_remove_all(s->link_peers);
    }
    g_clear_handle_id(&s->link_source, g_source_remove);
    g_clear_handle_id(&s->rate_timer, g_source_remove);
    if (s->link_fd > 0)
        close(s->link_fd);
    s->link_fd = 0;
}

static gboolean link_open(PnvSession *s, GError **error)
{
    g_autofree char *path = g_build_filename(s->run_dir, LINK, NULL);
    struct sockaddr_un a = {.sun_family = AF_UNIX};
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);

    if (!s->link_peers)
        s->link_peers = g_hash_table_new(NULL, NULL);
    g_strlcpy(a.sun_path, path, sizeof a.sun_path);
    unlink(path);
    /* The dynamic user connects through the bind mount: the run directory stays 0700. */
    if (fd < 0 || bind(fd, (struct sockaddr *)&a, sizeof a) != 0 || chmod(path, 0666) != 0 || listen(fd, 4) != 0) {
        g_set_error(error, G_IO_ERROR, g_io_error_from_errno(errno), "resolver: cannot listen on %s: %s", path,
                    g_strerror(errno));
        if (fd >= 0)
            close(fd);
        return FALSE;
    }
    s->link_fd = fd;
    s->link_source = g_unix_fd_add(fd, G_IO_IN, link_ready, s);
    return TRUE;
}

static void resolver_changed(GDBusConnection *bus G_GNUC_UNUSED, const char *sender G_GNUC_UNUSED,
                             const char *path G_GNUC_UNUSED, const char *interface G_GNUC_UNUSED,
                             const char *signal G_GNUC_UNUSED, GVariant *parameters, gpointer data)
{
    PnvSession *s = data;
    g_autoptr(GVariant) changed = NULL;
    const char *state = NULL;

    g_variant_get(parameters, "(s@a{sv}@as)", NULL, &changed, NULL);
    if (!g_variant_lookup(changed, "ActiveState", "&s", &state) || !g_str_equal(state, "failed"))
        return;
    g_dbus_connection_signal_unsubscribe(pnv_bus(), s->resolver_watch);
    s->resolver_watch = 0;
    domain_rules_off(s, "systemd gave up restarting it", PNV_BANNER_RESOLVER_DOWN);
}

static gboolean gone(const char *name)
{
    g_autofree char *state = pnv_unit_state(name);
    return g_str_equal(state, "gone");
}

void pnv_resolver_remove(const char *uuid, const char *run_dir)
{
    g_autofree char *socket_unit = unit(uuid, "socket"), *service = unit(uuid, "service");
    g_autofree char *link = g_build_filename(run_dir, LINK, NULL);

    g_return_if_fail(pnv_uuid_valid(uuid));
    pnv_unit_stop(socket_unit);
    pnv_unit_stop(service);
    pnv_unit_wait_down(service, 5000);
    pnv_unit_reset_failed(socket_unit);
    pnv_unit_reset_failed(service);
    /* Gone, not just stopped, before a unit of the same name is started again. */
    for (guint t = 0; t < 5000 && !(gone(socket_unit) && gone(service)); t += 50)
        g_usleep(50 * 1000);
    unlink(link);
}

/* What goes through the tunnel by the IP lists: a direct name's address there stays in the tunnel. */
static void held(PnvSession *s)
{
    PnvResRules *r = s->res_rules;
    g_autoptr(GArray) doh4 = NULL, doh6 = NULL;

    g_array_set_size(r->proxied4, 0);
    g_array_set_size(r->proxied6, 0);
    if (s->profile->proxied4)
        g_array_append_vals(r->proxied4, s->profile->proxied4->data, s->profile->proxied4->len);
    if (s->profile->proxied6)
        g_array_append_vals(r->proxied6, s->profile->proxied6->data, s->profile->proxied6->len);
    if (s->held4)
        g_array_append_vals(r->proxied4, s->held4->data, s->held4->len);
    if (s->held6)
        g_array_append_vals(r->proxied6, s->held6->data, s->held6->len);
    pnv_doh_prefixes(&doh4, &doh6);
    if (doh4)
        g_array_append_vals(r->proxied4, doh4->data, doh4->len);
    if (doh6)
        g_array_append_vals(r->proxied6, doh6->data, doh6->len);
}

void pnv_session_resolver_held(PnvSession *s, const GArray *list4, const GArray *list6)
{
    g_clear_pointer(&s->held4, g_array_unref);
    g_clear_pointer(&s->held6, g_array_unref);
    if (list4) {
        s->held4 = g_array_sized_new(FALSE, FALSE, sizeof(PnvCidr4), list4->len);
        g_array_append_vals(s->held4, list4->data, list4->len);
    }
    if (list6) {
        s->held6 = g_array_sized_new(FALSE, FALSE, sizeof(PnvCidr6), list6->len);
        g_array_append_vals(s->held6, list6->data, list6->len);
    }
    if (s->res_rules)
        held(s);
}

gboolean pnv_session_resolver_up(PnvSession *s)
{
    return s->resolver_address && s->res_rules && !s->resolver_down;
}

/* Two minutes into the core start without one record: the system asks another resolver first (another session's,
 * another connection's), and applications' names follow the IP lists only. */
static gboolean quiet(gpointer data)
{
    PnvSession *s = data;

    s->quiet_timer = 0;
    if (s->res_records || !pnv_session_resolver_up(s))
        return G_SOURCE_REMOVE;
    pnv_warning(s, "resolver: no queries yet, so the system asks another resolver");
    s->domain_banner = PNV_BANNER_NO_QUERIES;
    if (s->config_sent)
        pnv_session_send_config(s);
    return G_SOURCE_REMOVE;
}

static void resolver_cleanup(PnvSession *s)
{
    if (s->resolver_watch) {
        g_dbus_connection_signal_unsubscribe(pnv_bus(), s->resolver_watch);
        s->resolver_watch = 0;
    }
    pnv_resolver_remove(s->uuid, s->run_dir);
    link_close(s);
    g_clear_pointer(&s->res_rules, pnv_res_rules_free);
    g_clear_pointer(&s->res_direct, g_hash_table_unref);
    g_clear_handle_id(&s->quiet_timer, g_source_remove);
    s->resolver_down = FALSE;
    s->domain_banner = NULL;
    s->res_records = 0;
}

void pnv_session_resolver_refresh(PnvSession *s)
{
    g_autoptr(GError) error = NULL;
    g_auto(GStrv) servers = NULL;
    g_autofree char *names = NULL;
    gint64 published = 0;

    if (!pnv_session_resolver_up(s) || !s->resolver_servers)
        return;
    names = pnv_session_names(s, &published);
    if (!names || published == s->names_published)
        return;
    pnv_message(s, "resolver: newer compiled names, starting it again");
    servers = g_strdupv(s->resolver_servers);
    if (!pnv_session_resolver_start(s, (const char *const *)servers, &error))
        domain_rules_off(s, error->message, PNV_BANNER_RESOLVER_DOWN);
    else if (s->config_sent)
        pnv_session_send_config(s);
}

gboolean pnv_session_resolver_start(PnvSession *s, const char *const *servers, GError **error)
{
    g_autofree char *socket_unit = unit(s->uuid, "socket"), *service = unit(s->uuid, "service");
    g_autofree char *link = g_build_filename(s->run_dir, LINK, NULL), *path = NULL;
    g_autofree char *description = g_strdup_printf("plasma-nm-vpn resolver for %s", s->uuid);
    g_autofree char *listen_at = NULL, *cidr = NULL;
    g_autoptr(GPtrArray) argv = g_ptr_array_new();
    g_autofree char *names = NULL;
    GVariantBuilder p, sp, listen, allowed, denied, binds, read_only;
    char address[16];

    resolver_cleanup(s);
    pnv_session_add_cleanup(s, "resolver", resolver_cleanup);
    if (s->resolver_servers != (GStrv)servers) {
        g_strfreev(s->resolver_servers);
        s->resolver_servers = g_strdupv((char **)servers);
    }
    s->res_rules = pnv_res_rules_new();
    s->res_direct = g_hash_table_new_full(g_bytes_hash, g_bytes_equal, (GDestroyNotify)g_bytes_unref, g_free);
    for (guint i = 0; s->profile->direct_domains && i < s->profile->direct_domains->len; i++)
        g_ptr_array_add(s->res_rules->direct_names, g_strdup(s->profile->direct_domains->pdata[i]));
    for (guint i = 0; s->profile->proxied_domains && i < s->profile->proxied_domains->len; i++)
        g_ptr_array_add(s->res_rules->proxied_names, g_strdup(s->profile->proxied_domains->pdata[i]));
    pnv_res_rules_never(s->res_rules, s->server_ip);
    for (const char *const *server = servers; *server; server++)
        pnv_res_rules_never(s->res_rules, *server);
    held(s);
    if (!s->resolver_address) {
        guint32 network;
        if (!pnv_pool_reserve(s->uuid, s->run_dir, &network, error))
            return FALSE;
        s->resolver_address = network + 1;
    }
    address_text(s->resolver_address, address);
    cidr = g_strdup_printf("%s/32", address);
    /* The TUN is new with each core start, and the address with it. Host scope: never the source of the tunnel's
     * own traffic, which the server takes from the profile's address only. */
    if (!run_ip((const char *const[]){IP, "-4", "address", "replace", cidr, "dev", s->tun, "scope", "host", NULL},
                error) ||
        !link_open(s, error))
        return FALSE;

    g_ptr_array_add(argv, (gpointer)PNV_RESOLVER);
    s->names_published = 0;
    names = pnv_session_names(s, &s->names_published);
    s->names_missing = !names;
    if (names)
        g_ptr_array_add(argv, "--names");
    g_ptr_array_add(argv, s->tun);
    g_variant_builder_init(&allowed, G_VARIANT_TYPE("a(iayu)"));
    allow(&allowed, address);
    for (const char *const *server = servers; *server; server++) {
        g_ptr_array_add(argv, (gpointer)*server);
        allow(&allowed, *server);
    }
    g_ptr_array_add(argv, NULL);
    g_variant_builder_init(&denied, G_VARIANT_TYPE("a(iayu)"));
    deny_all(&denied);
    g_variant_builder_init(&binds, G_VARIANT_TYPE("a(ssbt)"));
    g_variant_builder_add(&binds, "(ssbt)", link, PNV_RESLINK_PATH, FALSE, (guint64)0);
    g_variant_builder_init(&read_only, G_VARIANT_TYPE("a(ssbt)"));
    if (names)
        g_variant_builder_add(&read_only, "(ssbt)", names, PNV_RESLINK_NAMES, FALSE, (guint64)0);

    g_variant_builder_init(&sp, G_VARIANT_TYPE("a(sv)"));
    pnv_prop(&sp, "Description", g_variant_new_string(description));
    pnv_prop(&sp, "ExecStart", pnv_command((const char *const *)argv->pdata));
    pnv_prop(&sp, "DynamicUser", g_variant_new_boolean(TRUE));
    pnv_prop(&sp, "CapabilityBoundingSet", g_variant_new_uint64(0));
    pnv_prop(&sp, "AmbientCapabilities", g_variant_new_uint64(0));
    pnv_prop(&sp, "NoNewPrivileges", g_variant_new_boolean(TRUE));
    pnv_prop(&sp, "ProtectSystem", g_variant_new_string("strict"));
    pnv_prop(&sp, "ProtectHome", g_variant_new_string("yes"));
    pnv_prop(&sp, "PrivateTmp", g_variant_new_boolean(TRUE));
    pnv_prop(&sp, "PrivateDevices", g_variant_new_boolean(TRUE));
    pnv_prop(&sp, "ProtectKernelTunables", g_variant_new_boolean(TRUE));
    pnv_prop(&sp, "ProtectKernelModules", g_variant_new_boolean(TRUE));
    pnv_prop(&sp, "ProtectKernelLogs", g_variant_new_boolean(TRUE));
    pnv_prop(&sp, "ProtectControlGroups", g_variant_new_boolean(TRUE));
    pnv_prop(&sp, "ProtectClock", g_variant_new_boolean(TRUE));
    pnv_prop(&sp, "ProtectHostname", g_variant_new_boolean(TRUE));
    pnv_prop(&sp, "LockPersonality", g_variant_new_boolean(TRUE));
    pnv_prop(&sp, "MemoryDenyWriteExecute", g_variant_new_boolean(TRUE));
    pnv_prop(&sp, "RestrictRealtime", g_variant_new_boolean(TRUE));
    pnv_prop(&sp, "RestrictSUIDSGID", g_variant_new_boolean(TRUE));
    pnv_prop(&sp, "SystemCallArchitectures", strv("native", NULL));
    pnv_prop(&sp, "SystemCallFilter", allow_list(TRUE, "@system-service", NULL, NULL));
    pnv_prop(&sp, "RestrictAddressFamilies", allow_list(TRUE, "AF_INET", "AF_INET6", "AF_UNIX"));
    pnv_prop(&sp, "IPAddressDeny", g_variant_builder_end(&denied));
    pnv_prop(&sp, "IPAddressAllow", g_variant_builder_end(&allowed));
    pnv_prop(&sp, "BindPaths", g_variant_builder_end(&binds));
    /* Only when there are names: systemd keeps both kinds in one list, and an empty one resets it, the link's
     * mount with it (found in 10.17). */
    if (names)
        pnv_prop(&sp, "BindReadOnlyPaths", g_variant_builder_end(&read_only));
    else
        g_variant_builder_clear(&read_only);
    pnv_prop(&sp, "MemoryMax", g_variant_new_uint64(MEMORY_MAX));
    pnv_prop(&sp, "TasksMax", g_variant_new_uint64(64));
    pnv_prop(&sp, "Restart", g_variant_new_string("on-failure"));
    pnv_prop(&sp, "RestartUSec", g_variant_new_uint64(RESTART_USEC));
    pnv_prop(&sp, "StartLimitIntervalUSec", g_variant_new_uint64(START_LIMIT_USEC));
    pnv_prop(&sp, "StartLimitBurst", g_variant_new_uint32(START_LIMIT_BURST));
    pnv_prop(&sp, "BindsTo", strv(s->scope, NULL));
    pnv_prop(&sp, "After", strv(s->scope, s->guard));
    pnv_prop(&sp, "CollectMode", g_variant_new_string("inactive-or-failed"));

    listen_at = g_strdup_printf("%s:53", address);
    g_variant_builder_init(&listen, G_VARIANT_TYPE("a(ss)"));
    g_variant_builder_add(&listen, "(ss)", "Datagram", listen_at);
    g_variant_builder_add(&listen, "(ss)", "Stream", listen_at);
    g_variant_builder_init(&p, G_VARIANT_TYPE("a(sv)"));
    pnv_prop(&p, "Description", g_variant_new_string(description));
    pnv_prop(&p, "Listen", g_variant_builder_end(&listen));
    pnv_prop(&p, "FreeBind", g_variant_new_boolean(TRUE));
    pnv_prop(&p, "BindsTo", strv(s->scope, NULL));
    pnv_prop(&p, "After", strv(s->scope, s->guard));
    pnv_prop(&p, "CollectMode", g_variant_new_string("inactive-or-failed"));
    if (!pnv_unit_start_with(socket_unit, &p, service, &sp, error))
        return FALSE;

    /* Started on the first query; its unit is known from now on, so its failure can be watched. */
    path = pnv_unit_path(service);
    if (path)
        s->resolver_watch = g_dbus_connection_signal_subscribe(pnv_bus(), "org.freedesktop.systemd1",
                                                               "org.freedesktop.DBus.Properties", "PropertiesChanged",
                                                               path, "org.freedesktop.systemd1.Unit",
                                                               G_DBUS_SIGNAL_FLAGS_NONE, resolver_changed, s, NULL);
    guint wait = QUIET_S;
#ifdef PNV_TEST_HOOKS
    /* resolver-quiet: the queries are missed after 5 s. */
    if (pnv_test_hook(s, "resolver-quiet"))
        wait = 5;
#endif
    s->quiet_timer = g_timeout_add_seconds(wait, quiet, s);
    pnv_message(s, "resolver: %s on %s, forwarding to %u servers, %s", address, s->tun, argv->len - (names ? 4 : 3),
                names ? "with the blocked names" : "without the blocked names yet");
    return TRUE;
}
