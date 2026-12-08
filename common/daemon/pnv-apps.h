/* SPDX-License-Identifier: MIT */
/* Applications that go directly (10.19, design.md, "Decided for 0.4.0", "Applications"): the units Plasma and
 * systemd start them in under the owner's app.slice, matched by the escaped desktop id, byte for byte, never
 * unescaped. The matcher is pure, for the watcher, the unit tests and the fuzz target. */
#ifndef PNV_APPS_H
#define PNV_APPS_H

#include <glib.h>

/* A desktop id as systemd writes it into a unit name: '-' as \x2d (pnv_parse_app_list allows no other character
 * systemd escapes). */
char *pnv_app_escape(const char *desktop_id);
/* app-<escaped>@<instance>.service (KIO's, autostart's) or app-<escaped>-<digits>.scope. */
gboolean pnv_app_unit_matches(const char *unit, gsize length, const char *escaped);
/* The ids an application's own scopes carry when it moves itself out of the unit Plasma started it in (11.11):
 * Chromium's browser process goes to app-org.chromium.Chromium-<pid>.scope. NULL-terminated, empty for most. */
const char *const *pnv_app_aliases(const char *desktop_id);

#endif
