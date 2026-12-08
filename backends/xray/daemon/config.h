/* SPDX-License-Identifier: MIT */
#ifndef PNV_XRAY_CONFIG_H
#define PNV_XRAY_CONFIG_H

#include "pnv-profile.h"

typedef struct {
    const char *tun;
    const char *server_ip;
    const char *parent; /* sockopt.interface, set by every session: xray's autodetection is not used; NULL only for
                         * a latency probe (10.22), which follows the routing table */
    /* The fetch inbound (9.9): SOCKS5 on 127.0.0.1:fetch_port, routed only to the proxy; 0: none. */
    guint fetch_port;
    const char *fetch_user, *fetch_password;
    gboolean ipv6;            /* the session carries IPv6 */
    const char *const *lists; /* the stored list's .dat files for the profile's mode (9.13); NULL: no routing */
    /* Applications forced through the tunnel (11.10): the source address their traffic enters the TUN with, routed
     * to the proxy before every other rule; NULL: none. */
    const char *forced_source;
} PnvXrayTarget;

JsonNode *pnv_xray_load_template(const char *path, GError **error);
char *pnv_xray_vless_config(JsonNode *template, const PnvProfile *profile, const PnvXrayTarget *target,
                            GError **error);

#endif
