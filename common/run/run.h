/* SPDX-License-Identifier: MIT */
#ifndef PNV_RUN_H
#define PNV_RUN_H

#include <glib.h>

/* As env and nohup: 125 for nmvpn's own failures, 126 and 127 for the program's. */
#define FAILED 125

int refuse(const char *format, const char *name) G_GNUC_PRINTF(1, 0);
/* nmvpn --status: 0 with a VPN of ours up, 1 without one, 2 when a kill switch blocks the traffic then. */
int status(void);
/* nmvpn --check: 0 through the VPN, 1 past it, 2 nowhere; FAILED when it cannot tell. json: for the settings' page. */
int check(const char *typed, gboolean json);

#endif
