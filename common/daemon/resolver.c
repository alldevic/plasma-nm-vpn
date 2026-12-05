/* SPDX-License-Identifier: MIT */
/* AmneziaWG's session resolver (10.14, design.md, "DNS-filled sets"): a socket unit on an address of the session's
 * TUN and its service, the resolver as a dynamic user without capabilities, its upstream the profile's DNS servers
 * through the TUN. Its address is the first host of a /30 reserved from the TUN pool as the proxy cores' subnets
 * are, so no other session takes it. Root's end of the link is a SOCK_SEQPACKET socket in the run directory,
 * bind-mounted into the resolver's namespace: each record is checked for its form and acked (10.15 adds the sets
 * the records fill, the peer's cgroup check and the rate limit). systemd restarts the resolver; when it gives up,
 * the session goes to the full tunnel. */
#define _GNU_SOURCE
#include <errno.h>
#include <glib-unix.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include "pnv-reslink.h"
#include "session.h"

#define IP "/usr/sbin/ip"
#define LINK "resolver.sock"
#define MEMORY_MAX (64u << 20)
#define RESTART_USEC 200000
#define START_LIMIT_USEC (60ull * G_USEC_PER_SEC)
#define START_LIMIT_BURST 5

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

/* A record's form only: the sets it fills come with 10.15. */
static gboolean record_valid(const PnvResRecord *r)
{
    if (r->version != PNV_RESLINK_VERSION || !r->count || r->count > PNV_RESLINK_MAX_ADDRESSES ||
        !r->name_length || r->name_length > 253)
        return FALSE;
    for (guint i = 0; i < r->name_length; i++)
        if (!(g_ascii_islower(r->name[i]) || g_ascii_isdigit(r->name[i]) || strchr("-_.", r->name[i])))
            return FALSE;
    for (guint i = 0; i < r->count; i++)
        if (r->addresses[i].family != AF_INET && r->addresses[i].family != AF_INET6)
            return FALSE;
    return TRUE;
}

static void drop_peer(PnvSession *s, int fd)
{
    g_hash_table_remove(s->link_peers, GINT_TO_POINTER(fd));
}

static gboolean peer_ready(int fd, GIOCondition condition, gpointer data)
{
    PnvSession *s = data;
    PnvResRecord record;
    const guint8 ack = PNV_RESLINK_ACK;
    ssize_t n;

    if (condition & (G_IO_HUP | G_IO_ERR)) {
        drop_peer(s, fd);
        return G_SOURCE_REMOVE;
    }
    n = recv(fd, &record, sizeof record, MSG_TRUNC | MSG_DONTWAIT);
    if (n < 0 && (errno == EAGAIN || errno == EINTR))
        return G_SOURCE_CONTINUE;
    if (n != sizeof record || !record_valid(&record) || send(fd, &ack, 1, MSG_NOSIGNAL) != 1) {
        if (n > 0)
            pnv_warning(s, "resolver: a malformed record, the link is closed");
        drop_peer(s, fd);
        return G_SOURCE_REMOVE;
    }
    return G_SOURCE_CONTINUE;
}

static gboolean link_ready(int fd, GIOCondition condition G_GNUC_UNUSED, gpointer data)
{
    PnvSession *s = data;
    int peer = accept4(fd, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK);

    if (peer >= 0)
        g_hash_table_insert(s->link_peers, GINT_TO_POINTER(peer),
                            GUINT_TO_POINTER(g_unix_fd_add(peer, G_IO_IN | G_IO_HUP | G_IO_ERR, peer_ready, s)));
    return G_SOURCE_CONTINUE;
}

static void peer_free(gpointer key, gpointer value, gpointer data G_GNUC_UNUSED)
{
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
    pnv_warning(s, "resolver: systemd gave up restarting it: the full tunnel until the next connect");
    g_dbus_connection_signal_unsubscribe(pnv_bus(), s->resolver_watch);
    s->resolver_watch = 0;
    pnv_session_direct_remove(s);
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
    unlink(link);
}

static void resolver_cleanup(PnvSession *s)
{
    if (s->resolver_watch) {
        g_dbus_connection_signal_unsubscribe(pnv_bus(), s->resolver_watch);
        s->resolver_watch = 0;
    }
    pnv_resolver_remove(s->uuid, s->run_dir);
    link_close(s);
}

gboolean pnv_session_resolver_start(PnvSession *s, const char *const *servers, GError **error)
{
    g_autofree char *socket_unit = unit(s->uuid, "socket"), *service = unit(s->uuid, "service");
    g_autofree char *link = g_build_filename(s->run_dir, LINK, NULL), *path = NULL;
    g_autofree char *description = g_strdup_printf("plasma-nm-vpn resolver for %s", s->uuid);
    g_autofree char *listen_at = NULL, *cidr = NULL;
    g_autoptr(GPtrArray) argv = g_ptr_array_new();
    GVariantBuilder p, sp, listen, allowed, denied, binds;
    char address[16];

    resolver_cleanup(s);
    pnv_session_add_cleanup(s, "resolver", resolver_cleanup);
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
    pnv_message(s, "resolver: %s on %s, forwarding to %u servers", address, s->tun, argv->len - 3);
    return TRUE;
}
