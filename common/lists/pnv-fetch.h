/* SPDX-License-Identifier: MIT */
#ifndef PNV_FETCH_H
#define PNV_FETCH_H

#include "pnv-lists.h"

/* How the fetch leaves: through a session's fetch inbound (proxy, "socks5h://user:password@127.0.0.1:port"), bound
 * to an AmneziaWG TUN (interface), or neither (direct); ca_file replaces the system's CAs (the bench). */
typedef struct {
    const char *proxy;
    const char *interface;
    const char *ca_file;
} PnvFetchPath;

gboolean pnv_fetch_address_allowed(const char *ip);
/* GET url into out_path (written through out_path.part, renamed when complete). */
gboolean pnv_fetch(const char *url, const PnvFetchPath *path, gsize max, const char *out_path, GError **error);

#endif
