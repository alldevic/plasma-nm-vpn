/* SPDX-License-Identifier: MIT */
/* /run/plasma-nm-vpn/guard-status (design.md, "Leak protection"): the blocks left in place, for the editor's
 * banner. World-readable, so it names profiles by UUID only. A GLib key file with one group per UUID:
 *   [<uuid>] version=1, state=blocked, reason=gave-up|network-change|daemon-gone|inherited, since=<unix time>, and
 *   forced=true when the applications it sent through the VPN are blocked with it (11.20; a reader that knows no such key skips it)
 * Several writers (daemons, --daemon-gone, --clear) update it under a lock and replace it atomically; groups
 * of a newer version are kept as they are. */
#include <errno.h>
#include <fcntl.h>
#include <glib/gstdio.h>
#include <sys/file.h>
#include <unistd.h>

#include "session.h"

#define STATUS PNV_RUN_DIR "/guard-status"
#define STATUS_VERSION 1

typedef gboolean (*Update)(GKeyFile *status, const char *uuid, const char *reason);

static gboolean update(const char *uuid, const char *reason, Update change)
{
    g_autoptr(GKeyFile) status = g_key_file_new();
    g_autofree char *text = NULL;
    int lock;
    gboolean ok = FALSE;

    g_mkdir_with_parents(PNV_RUN_DIR, 0755);
    lock = open(PNV_RUN_DIR "/guard-status.lock", O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (lock < 0 || flock(lock, LOCK_EX) != 0) {
        g_warning("[%s] cannot lock guard-status: %s", uuid, g_strerror(errno));
        if (lock >= 0)
            close(lock);
        return FALSE;
    }
    g_key_file_load_from_file(status, STATUS, G_KEY_FILE_KEEP_COMMENTS, NULL);
    if (change(status, uuid, reason)) {
        text = g_key_file_to_data(status, NULL, NULL);
        /* g_file_set_contents writes a temporary file and renames it. */
        ok = g_file_set_contents_full(STATUS, text, -1, G_FILE_SET_CONTENTS_CONSISTENT, 0644, NULL);
    }
    close(lock);
    return ok;
}

static gboolean add_entry(GKeyFile *status, const char *uuid, const char *reason)
{
    if (g_key_file_get_integer(status, uuid, "version", NULL) > STATUS_VERSION)
        return FALSE;
    g_key_file_set_integer(status, uuid, "version", STATUS_VERSION);
    g_key_file_set_string(status, uuid, "state", "blocked");
    g_key_file_set_string(status, uuid, "reason", reason);
    if (pnv_forced_block_present(uuid))
        g_key_file_set_boolean(status, uuid, "forced", TRUE);
    else
        g_key_file_remove_key(status, uuid, "forced", NULL);
    if (!g_key_file_has_key(status, uuid, "since", NULL))
        g_key_file_set_int64(status, uuid, "since", g_get_real_time() / G_USEC_PER_SEC);
    return TRUE;
}

static gboolean remove_entry(GKeyFile *status, const char *uuid, const char *reason G_GNUC_UNUSED)
{
    return g_key_file_remove_group(status, uuid, NULL);
}

/* Only a block that is really there is listed: after a --clear of a live session its give-up writes nothing. */
void pnv_status_block(const char *uuid, const char *reason)
{
    if (!pnv_killswitch_present(uuid))
        return;
    if (update(uuid, reason, add_entry))
        g_message("[%s] kill switch block left in place (%s), listed in %s", uuid, reason, STATUS);
}

void pnv_status_clear(const char *uuid)
{
    update(uuid, NULL, remove_entry);
}

/* The UUIDs listed in the file, for a bare --clear. */
GStrv pnv_status_list(void)
{
    g_autoptr(GKeyFile) status = g_key_file_new();

    if (!g_key_file_load_from_file(status, STATUS, G_KEY_FILE_NONE, NULL))
        return g_new0(char *, 1);
    return g_key_file_get_groups(status, NULL);
}

char *pnv_status_reason(const char *uuid)
{
    g_autoptr(GKeyFile) status = g_key_file_new();

    g_key_file_load_from_file(status, STATUS, G_KEY_FILE_NONE, NULL);
    return g_key_file_get_string(status, uuid, "reason", NULL);
}

static char *session_status_path(const char *uuid)
{
    return g_strdup_printf(PNV_RUN_DIR "/session-%s", uuid);
}

void pnv_session_status_write(PnvSession *s, gboolean direct)
{
    g_autofree char *path = session_status_path(s->uuid), *text = NULL;
    g_autoptr(GKeyFile) file = g_key_file_new();
    g_autoptr(GError) error = NULL;
    gboolean all = pnv_session_default_route(s) && !s->profile->routing;
    uid_t owner;

    g_key_file_set_integer(file, "session", "version", STATUS_VERSION);
    if (pnv_session_owner(s, &owner))
        g_key_file_set_uint64(file, "session", "owner", owner);
    g_key_file_set_boolean(file, "session", "all", all);
    g_key_file_set_boolean(file, "session", "apps", s->profile->run_apps && s->forced);
    g_key_file_set_boolean(file, "session", "direct",
                           direct && s->profile->run_apps && s->apps && pnv_session_default_route(s));
    text = g_key_file_to_data(file, NULL, NULL);
    if (!g_file_set_contents_full(path, text, -1, G_FILE_SET_CONTENTS_CONSISTENT, 0644, &error))
        pnv_warning(s, "nmvpn will start nothing: %s", error->message);
}

gboolean pnv_session_status_read(const char *uuid, PnvSessionStatus *status)
{
    g_autofree char *path = NULL;
    g_autoptr(GKeyFile) file = g_key_file_new();

    *status = (PnvSessionStatus){0};
    if (!pnv_uuid_valid(uuid))
        return FALSE;
    path = session_status_path(uuid);
    if (!g_key_file_load_from_file(file, path, G_KEY_FILE_NONE, NULL))
        return FALSE;
    status->owned = g_key_file_has_key(file, "session", "owner", NULL);
    status->owner = (uid_t)g_key_file_get_uint64(file, "session", "owner", NULL);
    status->all = g_key_file_get_boolean(file, "session", "all", NULL);
    status->apps = g_key_file_get_boolean(file, "session", "apps", NULL);
    status->direct = g_key_file_get_boolean(file, "session", "direct", NULL);
    return TRUE;
}

void pnv_session_status_remove(const char *uuid)
{
    g_autofree char *path = session_status_path(uuid);

    g_unlink(path);
}
