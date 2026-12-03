/* SPDX-License-Identifier: MIT */
#ifndef PNV_SB_CONFIG_H
#define PNV_SB_CONFIG_H

#include "pnv-profile.h"

/* What the session contributes to the config. */
typedef struct {
    const char *tun;
    const char *tun_cidr;
    guint mtu;
    const char *server_ip;
    const char *parent; /* NULL: no bind_interface */
    const char *tun_cidr6; /* NULL: no IPv6 (8.6); the system stack takes the next address for its NAT */
    /* The fetch inbound (9.9): SOCKS5 on 127.0.0.1:fetch_port with these credentials, routed only to the proxy;
     * 0: none. */
    guint fetch_port;
    const char *fetch_user, *fetch_password;
} PnvSbTarget;

JsonNode *pnv_sb_load_template(const char *path, GError **error);
char *pnv_sb_hysteria2_config(JsonNode *template, const PnvProfile *profile, const PnvSbTarget *target,
                              GError **error);
char *pnv_sb_tuic_config(JsonNode *template, const PnvProfile *profile, const PnvSbTarget *target, GError **error);
char *pnv_sb_anytls_config(JsonNode *template, const PnvProfile *profile, const PnvSbTarget *target, GError **error);
char *pnv_sb_shadowtls_config(JsonNode *template, const PnvProfile *profile, const PnvSbTarget *target,
                              GError **error);

#endif
