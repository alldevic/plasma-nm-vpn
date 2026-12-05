/* SPDX-License-Identifier: MIT */
/* The stored lists a session's mode uses (9.11, 9.12): each file checked against the store's manifest and the list's
 * age against lists.conf at every core start; a missing, mismatched or stale list means the full tunnel, with the
 * banner, an update started and the store watched, so that the list applies once it is there. */
#include <string.h>

#include "pnv-lists.h"
#include "session.h"

#define CAPS PNV_SHARE_DIR "/lists.conf"

static const char *list_of(const PnvProfile *profile)
{
    return !profile->routing ? NULL : g_str_equal(profile->routing, "except-ru") ? "ru" : "blocked";
}

static int by_chunk(gconstpointer a, gconstpointer b)
{
    /* <name>.<k>.<ext>: by k, as numbers; xray's <name>-ip.dat and <name>-site.dat by name. */
    const char *x = *(const char *const *)a, *y = *(const char *const *)b;
    guint64 kx = g_ascii_strtoull(strchr(x, '.') + 1, NULL, 10), ky = g_ascii_strtoull(strchr(y, '.') + 1, NULL, 10);
    return kx != ky ? (kx < ky ? -1 : 1) : strcmp(x, y);
}

/* The paths of the list's files of the extension (sing-box's <list>.<k>.srs, xray's <list>-site.dat and
 * <list>-ip.dat), verified; NULL with the reason when they are not usable. */
static GStrv usable(const char *list, const char *ext, char **reason, gint64 *published)
{
    g_autofree char *text = NULL;
    g_autoptr(PnvManifest) manifest = NULL;
    g_autoptr(GPtrArray) names = g_ptr_array_new();
    g_autoptr(GStrvBuilder) paths = g_strv_builder_new();
    g_autoptr(GError) error = NULL;
    PnvListCaps caps = {0};
    PnvManifestList *entry;
    gsize length;
    gint64 now = g_get_real_time() / G_USEC_PER_SEC;
    GHashTableIter it;
    gpointer name;

    if (!g_file_get_contents(PNV_LISTS_STORE "/manifest.json", &text, &length, NULL) ||
        !(manifest = pnv_manifest_parse(text, length, &error)) || !(entry = pnv_manifest_find(manifest, list))) {
        *reason = g_strdup_printf("the list %s is not there yet", list);
        return NULL;
    }
    if (!pnv_lists_load_caps(CAPS, list, &caps, &error)) {
        *reason = g_strdup(error->message);
        return NULL;
    }
    if (now - entry->published > (gint64)caps.age_max_days * 86400) {
        *reason = g_strdup_printf("the list %s is older than %u days", list, caps.age_max_days);
        return NULL;
    }
    *published = entry->published;
    g_hash_table_iter_init(&it, entry->files);
    while (g_hash_table_iter_next(&it, &name, NULL)) {
        char next = g_str_has_prefix(name, list) ? ((char *)name)[strlen(list)] : '\0';
        if ((next == '.' || next == '-') && g_str_has_suffix(name, ext))
            g_ptr_array_add(names, name);
    }
    if (!names->len) {
        *reason = g_strdup_printf("the list %s has no %s files", list, ext);
        return NULL;
    }
    g_ptr_array_sort(names, by_chunk);
    for (guint i = 0; i < names->len; i++) {
        if (!pnv_manifest_verify_file(manifest, PNV_LISTS_STORE, list, names->pdata[i], &error)) {
            *reason = g_strdup(error->message);
            return NULL;
        }
        g_strv_builder_take(paths, g_build_filename(PNV_LISTS_STORE, names->pdata[i], NULL));
    }
    return g_strv_builder_end(paths);
}

void pnv_session_lists_update(PnvSession *s)
{
    const char *argv[] = {"systemctl", "start", "--no-block", "plasma-nm-vpn-lists.service", NULL};
    g_autoptr(GError) error = NULL;

    if (!g_spawn_async(NULL, (char **)argv, NULL, G_SPAWN_SEARCH_PATH | G_SPAWN_STDOUT_TO_DEV_NULL, NULL, NULL, NULL,
                       &error))
        pnv_warning(s, "cannot start the lists update: %s", error->message);
}

static void manifest_changed(GFileMonitor *monitor G_GNUC_UNUSED, GFile *file G_GNUC_UNUSED, GFile *other G_GNUC_UNUSED,
                             GFileMonitorEvent event, gpointer data)
{
    PnvSession *s = data;
    g_autofree char *reason = NULL;
    g_auto(GStrv) paths = NULL;
    gint64 published;

    if (event != G_FILE_MONITOR_EVENT_CHANGES_DONE_HINT && event != G_FILE_MONITOR_EVENT_CREATED &&
        event != G_FILE_MONITOR_EVENT_RENAMED && event != G_FILE_MONITOR_EVENT_MOVED_IN)
        return;
    if (s->protocol->names)
        pnv_session_resolver_refresh(s);
    if (!(paths = usable(list_of(s->profile), s->routing_ext, &reason, &published)))
        return;
    if (!s->routing_fallback) {
        /* The manifest changes for any list and in several steps: only a newer publication of this one counts. */
        if (s->protocol->lists_changed && published > s->lists_published) {
            s->lists_published = published;
            s->protocol->lists_changed(s, (const char *const *)paths);
        }
        return;
    }
    pnv_message(s, "the list %s is there now: reconnecting to apply it", list_of(s->profile));
    pnv_session_reconnect(s, "the routing list arrived");
}

static void unwatch(PnvSession *s)
{
    g_clear_object(&s->lists_monitor);
}

char *pnv_session_names(PnvSession *s G_GNUC_UNUSED, gint64 *published)
{
    g_autofree char *reason = NULL;
    g_auto(GStrv) paths = usable("blocked", ".names", &reason, published);

    return paths ? g_strdup(paths[0]) : NULL;
}

/* The store watched for the list: to apply it once it arrives, or, where the core takes it in place, each newer one. */
static void watch(PnvSession *s)
{
    g_autoptr(GFile) file = NULL;

    if (s->lists_monitor)
        return;
    file = g_file_new_for_path(PNV_LISTS_STORE "/manifest.json");
    s->lists_monitor = g_file_monitor_file(file, G_FILE_MONITOR_WATCH_MOVES, NULL, NULL);
    if (s->lists_monitor)
        g_signal_connect(s->lists_monitor, "changed", G_CALLBACK(manifest_changed), s);
    pnv_session_add_cleanup(s, "lists watch", unwatch);
}

const char *const *pnv_session_rule_sets(PnvSession *s, const char *ext)
{
    const char *list = list_of(s->profile);
    g_autofree char *reason = NULL;

    g_clear_pointer(&s->rule_sets, g_strfreev);
    s->routing_fallback = FALSE;
    if (!list)
        return NULL;
    if (!pnv_session_default_route(s)) {
        pnv_message(s, "never-default: routing=%s is ignored (only for default-route tunnels)", s->profile->routing);
        return NULL;
    }
    s->routing_ext = ext;
    pnv_state_set_string(s->run_dir, "lists", s->protocol->names && !g_str_equal(list, "blocked") ? "ru;blocked" : list);
    s->rule_sets = usable(list, ext, &reason, &s->lists_published);
    if (s->rule_sets) {
        pnv_message(s, "routing: %s, list %s (%u rule-sets)", s->profile->routing, list, g_strv_length(s->rule_sets));
        if (s->protocol->lists_changed)
            watch(s);
        return (const char *const *)s->rule_sets;
    }
    s->routing_fallback = TRUE;
    pnv_message(s, "routing: all traffic through the tunnel for now, %s; the lists are updated once it is up", reason);
    if (pnv_state_get(s->run_dir, "succeeded"))
        pnv_session_lists_update(s);
    watch(s);
    return NULL;
}
