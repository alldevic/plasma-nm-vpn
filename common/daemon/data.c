/* SPDX-License-Identifier: MIT */
/* Data files, read once per process. One process serves one connection, so the session keeps the files it
 * started with even when an upgrade replaces them under it (design.md, "Packages", item "Removal and upgrades"). */
#include "pnv-daemon.h"

const char *pnv_data_file(const char *path, GError **error)
{
    static GHashTable *files;
    const char *text;
    char *contents;

    if (!files)
        files = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
    if ((text = g_hash_table_lookup(files, path)))
        return text;
    if (!g_file_get_contents(path, &contents, NULL, error))
        return NULL;
    g_hash_table_insert(files, g_strdup(path), contents);
    return contents;
}

JsonNode *pnv_data_json(const char *path, GError **error)
{
    g_autoptr(JsonParser) parser = json_parser_new();
    const char *text = pnv_data_file(path, error);

    if (!text || !json_parser_load_from_data(parser, text, -1, error))
        return NULL;
    return json_node_copy(json_parser_get_root(parser));
}

gboolean pnv_data_load(const char *const *paths, GError **error)
{
    for (const char *const *p = paths; p && *p; p++)
        if (!pnv_data_file(*p, error))
            return FALSE;
    return TRUE;
}

/* While dpkg unpacks an upgrade, this daemon may already be new and plasma-nm-vpn-common still old (its nft
 * templates, helpers and guard): a connection then fails rather than running with the old rules. */
gboolean pnv_data_check_version(GError **error)
{
    g_autofree char *text = NULL;

    if (g_file_get_contents(PNV_SHARE_DIR "/version", &text, NULL, NULL) && g_strcmp0(g_strstrip(text), PNV_VERSION) == 0)
        return TRUE;
    g_set_error(error, NM_VPN_PLUGIN_ERROR, NM_VPN_PLUGIN_ERROR_LAUNCH_FAILED,
                "plasma-nm-vpn is being upgraded (plasma-nm-vpn-common is not at %s yet); connect again when it is done",
                PNV_VERSION);
    return FALSE;
}
