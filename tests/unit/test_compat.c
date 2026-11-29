/* SPDX-License-Identifier: MIT */
/* The core exemption the templates carry is the one the daemon inserts into chains of another release (8.1). */
#include <string.h>

#include "pnv-daemon.h"

static gboolean has_rule(const char *dir, const char *file, const char *chain)
{
    g_autofree char *path = g_build_filename(dir, file, NULL);
    g_autofree char *text = NULL;
    g_autofree char *line = g_strdup_printf("add rule inet plasma_nm_vpn %s %s\n", chain, pnv_cores_rule);

    if (!g_file_get_contents(path, &text, NULL, NULL) || !strstr(text, line)) {
        g_printerr("%s lacks: %s", path, line);
        return FALSE;
    }
    return TRUE;
}

#define OLD_RULE(chain) "add rule inet plasma_nm_vpn " chain " meta skuid \"plasma-nm-vpn\" return comment \"pnv-cores-1\"\n"

static gboolean has_line(const char *dir, const char *file, const char *line)
{
    g_autofree char *path = g_build_filename(dir, file, NULL);
    g_autofree char *text = NULL;

    if (!g_file_get_contents(path, &text, NULL, NULL) || !strstr(text, line)) {
        g_printerr("%s lacks: %s", path, line);
        return FALSE;
    }
    return TRUE;
}

int main(int argc, char **argv)
{
    g_assert(argc == 2);
    /* And the exemption of the 0.1.0 cores, which run through an upgrade as the shared user (8.10). */
    return !(has_rule(argv[1], "guard.nft", "guard-out-@UUID@") && has_rule(argv[1], "killswitch.nft", "ks-out-@UUID@") &&
             has_line(argv[1], "guard.nft", OLD_RULE("guard-out-@UUID@")) &&
             has_line(argv[1], "killswitch.nft", OLD_RULE("ks-out-@UUID@")));
}
