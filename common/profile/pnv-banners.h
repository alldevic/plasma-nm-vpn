/* SPDX-License-Identifier: MIT */
/* The degraded states in a session's Config banner (9.4): fixed English lines the root daemon writes, and the user's
 * updater, the notifier, translates (common/updater). A line it does not know is shown as it is. */
#ifndef PNV_BANNERS_H
#define PNV_BANNERS_H

#define PNV_BANNER_IPV6_OFF "IPv6 is off for this connection: the VPN server does not reach IPv6."
#define PNV_BANNER_ROUTING_FULL "Routing is off for now: the list is not ready, so all traffic goes through the VPN."

#endif
