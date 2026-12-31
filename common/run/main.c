/* SPDX-License-Identifier: MIT */
/* nmvpn --status, nmvpn --check SITE: check.c. nmvpn [--direct] COMMAND...: a program of the user's through the VPN, or past it (0.9.0, design.md, "Decided for
 * 0.9.0"). It moves itself into a scope of the user's app.slice whose name the daemon's watcher takes as an
 * application's (apps.c), then becomes the program. Through the VPN it starts nothing unless a session says that it
 * takes the program there, whatever its mode: the daemon's word in /run/plasma-nm-vpn/session-<uuid>, never the
 * profile, which may have changed since Connect. */
#include <errno.h>
#include <unistd.h>

#include "pnv-apps.h"
#include "pnv-daemon.h"
#include "run.h"

#define SCOPE_TRIES 500
/* The watcher sees the scope through inotify; until then the first packets follow the mode. */
#define DIRECT_SETTLE_US 150000

typedef struct {
    char *up;     /* a VPN connection of ours that is up, by its name */
    gboolean vpn; /* one takes the program through the VPN */
    gboolean direct;
} Sessions;

static gboolean sessions(Sessions *found, GError **error)
{
    g_autoptr(NMClient) client = nm_client_new(NULL, error);
    const GPtrArray *active;

    if (!client)
        return FALSE;
    active = nm_client_get_active_connections(client);
    for (guint i = 0; i < active->len; i++) {
        NMActiveConnection *ac = active->pdata[i];
        PnvSessionStatus status;

        if (nm_active_connection_get_state(ac) != NM_ACTIVE_CONNECTION_STATE_ACTIVATED ||
            !pnv_session_status_read(nm_active_connection_get_uuid(ac), &status))
            continue;
        if (!found->up)
            found->up = g_strdup(nm_active_connection_get_id(ac));
        found->vpn |= status.all || (status.apps && status.owned && status.owner == getuid());
        found->direct |= status.direct && status.owned && status.owner == getuid();
    }
    return TRUE;
}

static gboolean in_scope(const char *unit)
{
    g_autofree char *cgroup = NULL, *line = g_strdup_printf("/%s\n", unit);

    return g_file_get_contents("/proc/self/cgroup", &cgroup, NULL, NULL) && g_str_has_suffix(cgroup, line);
}

static gboolean enter_scope(const char *id, const char *program, GError **error)
{
    g_autofree char *escaped = pnv_app_escape(id), *unit = g_strdup_printf("app-%s-%d.scope", escaped, getpid());
    g_autofree char *name = g_path_get_basename(program);
    g_autofree char *description = g_strdup_printf("%s, started by nmvpn", name);
    g_autoptr(GDBusConnection) bus = g_bus_get_sync(G_BUS_TYPE_SESSION, NULL, error);
    g_autoptr(GVariant) job = NULL;
    guint32 pid = getpid();
    GVariantBuilder p;

    if (!bus)
        return FALSE;
    g_variant_builder_init(&p, G_VARIANT_TYPE("a(sv)"));
    g_variant_builder_add(&p, "(sv)", "Description", g_variant_new_string(description));
    g_variant_builder_add(&p, "(sv)", "Slice", g_variant_new_string("app.slice"));
    g_variant_builder_add(&p, "(sv)", "CollectMode", g_variant_new_string("inactive-or-failed"));
    g_variant_builder_add(&p, "(sv)", "PIDs",
                          g_variant_new_fixed_array(G_VARIANT_TYPE_UINT32, &pid, 1, sizeof pid));
    job = g_dbus_connection_call_sync(bus, "org.freedesktop.systemd1", "/org/freedesktop/systemd1",
                                      "org.freedesktop.systemd1.Manager", "StartTransientUnit",
                                      g_variant_new("(ssa(sv)a(sa(sv)))", unit, "fail", &p, NULL), NULL,
                                      G_DBUS_CALL_FLAGS_NONE, 10000, NULL, error);
    if (!job)
        return FALSE;
    for (int i = 0; i < SCOPE_TRIES; i++) {
        if (in_scope(unit))
            return TRUE;
        g_usleep(10000);
    }
    g_set_error(error, G_IO_ERROR, G_IO_ERROR_TIMED_OUT, "systemd did not move the program into %s", unit);
    return FALSE;
}

int refuse(const char *format, const char *name)
{
    g_autofree char *text = g_strdup_printf(format, name);

    g_printerr("nmvpn: %s\n", text);
    return FAILED;
}

int main(int argc, char **argv)
{
    gboolean direct = FALSE, show_status = FALSE, json = FALSE;
    g_autofree char *site = NULL;
    GOptionEntry options[] = {
        {"direct", 'd', 0, G_OPTION_ARG_NONE, &direct, "Past the VPN instead of through it", NULL},
        {"status", 's', 0, G_OPTION_ARG_NONE, &show_status, "Which VPN is up; exit status 0: one is, 1: none, 2: none, and a "
                                                            "kill switch blocks the traffic", NULL},
        {"check", 'c', 0, G_OPTION_ARG_STRING, &site, "Which way a site, a link or an address goes; exit status 0: through "
                                                      "the VPN, 1: past it, 2: nowhere", "SITE"},
        {"json", 0, G_OPTION_FLAG_HIDDEN, G_OPTION_ARG_NONE, &json, NULL, NULL}, /* the settings' page */
        {NULL},
    };
    g_autoptr(GOptionContext) context = g_option_context_new("COMMAND [ARGUMENT…]");
    g_autoptr(GError) error = NULL;
    Sessions found = {0};
    char **command;
    int failure;

    g_option_context_set_summary(context, "Run a program through the VPN, or past it, whatever the connection's mode.");
    g_option_context_set_description(
        context, "The connection needs “Let nmvpn send programs through the VPN or past it” in its settings, except to go through a\n"
                 "VPN that carries all traffic. Programs run as another user (sudo) follow the connection's mode.");
    g_option_context_set_strict_posix(context, TRUE);
    g_option_context_add_main_entries(context, options, NULL);
    if (!g_option_context_parse(context, &argc, &argv, &error))
        return refuse("%s", error->message);
    command = argv + 1;
    if (*command && g_str_equal(*command, "--"))
        command++;
    if ((show_status || site) && (*command || direct || (show_status && site)))
        return refuse("%s", "--status and --check take no command and no other option");
    if (json && !site)
        return refuse("%s", "--json goes with --check");
    if (show_status)
        return status();
    if (site)
        return check(site, json);
    if (!*command)
        return refuse("%s", "no command given; see nmvpn --help");
    if (geteuid() == 0)
        return refuse("%s", "run it as yourself, not as root: the way is chosen for the programs of the connection's owner");
    if (!sessions(&found, &error))
        return refuse("cannot ask NetworkManager: %s", error->message);
    if (!direct && !found.up)
        return refuse("%s", "no VPN connection of plasma-nm-vpn is up, so nothing was started");
    if (!direct && !found.vpn)
        return refuse("“%s” does not send this program through the VPN, so nothing was started: check “Let nmvpn send "
                      "programs through the VPN or past it” in its settings and reconnect", found.up);
    if (direct && found.up && !found.direct)
        return refuse("“%s” sends no program past the VPN, so nothing was started: check “Let nmvpn send programs "
                      "through the VPN or past it” in its settings and reconnect", found.up);
    if (!enter_scope(direct ? PNV_RUN_DIRECT : PNV_RUN_VPN, *command, &error))
        return refuse("cannot start a unit of your session: %s", error->message);
    if (direct && found.up)
        g_usleep(DIRECT_SETTLE_US);
    execvp(*command, command);
    failure = errno;
    g_printerr("nmvpn: %s: %s\n", *command, g_strerror(failure));
    return failure == ENOENT ? 127 : 126;
}
