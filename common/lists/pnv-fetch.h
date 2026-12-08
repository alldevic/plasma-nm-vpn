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
/* A session of ours that has succeeded, by its run directory: its fetch inbound (*proxy, a socks5h URL with the
 * session's credentials) or, for AmneziaWG, its TUN (*interface). FALSE when none is up. */
gboolean pnv_fetch_route(char **proxy, char **interface);
/* The user name of the sessions' fetch inbounds, as the daemons set it (pnv-daemon.h). */
#ifndef PNV_FETCH_USER
#define PNV_FETCH_USER "pnv"
#endif
/* GET url into out_path (written through out_path.part, renamed when complete). */
gboolean pnv_fetch(const char *url, const PnvFetchPath *path, gsize max, const char *out_path, GError **error);

/* The subscriptions' fetch (9.18): headers (name, value pairs, NULL-terminated) go to the first URL's origin only,
 * never to another one a redirect leads to; the response's headers named in keep (lower case, NULL-terminated; a
 * name ending in '*' is a prefix) come back. Any final status is a result: the caller explains a 404 or a 403. */
typedef struct {
    long status;
    GHashTable *headers; /* lower-case name → value */
} PnvFetchResult;

gboolean pnv_fetch_with(const char *url, const char *const *headers, const char *const *keep, const PnvFetchPath *path,
                        gsize max, const char *out_path, PnvFetchResult *result, GError **error);

#endif
