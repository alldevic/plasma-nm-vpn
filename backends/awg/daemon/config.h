/* SPDX-License-Identifier: MIT */
#ifndef PNV_AWG_CONFIG_H
#define PNV_AWG_CONFIG_H

#include "pnv-profile.h"

/* The config for `awg setconf`: [Interface] with the private key, the allowlisted parameters and the header
 * protection key; one [Peer]. No Address, DNS, MTU or wg-quick keys: NM sets the interface up. ipv6: the IPv6
 * entries of allowed-ips too (a session with IPv6, 8.6). */
char *pnv_awg_config(const PnvProfile *profile, const char *server_ip, gboolean ipv6);

#endif
