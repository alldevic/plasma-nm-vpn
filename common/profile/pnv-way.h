/* SPDX-License-Identifier: MIT */
/* Which way a connection of ours that routes by a mode sends an address, and by which rule: the rules in the order the
 * daemons have them. sing-box and Xray decide by names and addresses alike (backends/<core>/daemon/config.c); AmneziaWG by
 * addresses, with those of the names it saw in DNS answers (common/daemon/direct.c, resrules.c). */
#ifndef PNV_WAY_H
#define PNV_WAY_H

#include <gio/gio.h>

G_BEGIN_DECLS

typedef enum { PNV_WAY_THROUGH, PNV_WAY_PAST, PNV_WAY_NOWHERE } PnvWayTo;

typedef enum {
    PNV_WAY_ALL,
    PNV_WAY_PUBLIC_DNS,
    PNV_WAY_NO_IPV6,
    PNV_WAY_YOURS,
    PNV_WAY_RUSSIAN_NAME,
    PNV_WAY_RUSSIAN,
    PNV_WAY_NOT_RUSSIAN,
    PNV_WAY_BLOCKED,
    PNV_WAY_NOT_BLOCKED,
} PnvWayRule;

/* The values of the profile's keys, each may be NULL; the session's core, and whether it carries IPv6. */
typedef struct {
    const char *routing, *proxied_domains, *proxied_subnets, *direct_domains, *direct_subnets;
    gboolean amneziawg, ipv6;
} PnvWayRules;

/* What the lists hold: the mode's list the name and the address, the list of blocked sites the name. */
typedef struct {
    gboolean name, address, blocked_name;
} PnvWayListed;

typedef struct {
    PnvWayTo to;
    PnvWayRule rule;
    char *entry; /* of the user's lists, with PNV_WAY_YOURS; g_free */
} PnvWay;

/* The list a mode uses, "ru" or "blocked"; NULL without a mode. */
const char *pnv_way_list(const char *routing);
/* name NULL: the address alone was given, or the session sees no DNS queries. */
PnvWay pnv_way(const PnvWayRules *rules, const char *name, GInetAddress *address, const PnvWayListed *listed);
/* What the user typed, a link too: the host in ASCII without a trailing dot, or the address; NULL when there is none. */
char *pnv_way_host(const char *typed);

G_END_DECLS

#endif
