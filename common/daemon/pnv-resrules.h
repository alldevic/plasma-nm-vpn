/* SPDX-License-Identifier: MIT */
/* Root's rules for the resolver's records (10.15, design.md, "DNS-filled sets"): what root makes of a record, from
 * its name asked and its addresses only. Pure, for the daemon, the unit tests and the fuzz target. */
#ifndef PNV_RESRULES_H
#define PNV_RESRULES_H

#include "pnv-profile.h"
#include "pnv-reslink.h"

typedef enum {
    PNV_RES_LISTS,   /* nothing added: the IP lists decide */
    PNV_RES_NEVER,   /* in a range never added */
    PNV_RES_HELD,    /* a direct name's address that goes through the tunnel already: never added direct */
    PNV_RES_DIRECT,
    PNV_RES_PROXIED,
} PnvResVerdict;

typedef struct _PnvResRules {
    GPtrArray *direct_names, *proxied_names; /* the profile's direct-domains; proxied-domains and the DoH names */
    GArray *never4, *never6;                 /* PnvCidr4, PnvCidr6: the fixed ranges and the session's own */
    GArray *proxied4, *proxied6;             /* what goes through the tunnel by the IP lists and the DoH ones */
    GHashTable *live;                        /* proxied addresses added: family and address (17 bytes) → expiry */
} PnvResRules;

PnvResRules *pnv_res_rules_new(void);
void pnv_res_rules_free(PnvResRules *rules);
G_DEFINE_AUTOPTR_CLEANUP_FUNC(PnvResRules, pnv_res_rules_free)
/* The session's server or DNS address: never added. FALSE for text that is not an address. */
gboolean pnv_res_rules_never(PnvResRules *rules, const char *address);

/* A record as it came off the link: exactly a PnvResRecord, of this version, no flags but BLOCKED, a name of letters,
 * digits, '-', '_' and dots, 1 to 32 addresses of a known family, each TTL within the bounds. */
gboolean pnv_reslink_parse(const void *data, gsize length, PnvResRecord *record);
/* The name asked is the listed name or below it. */
gboolean pnv_res_name_under(const char *name, gsize length, const GPtrArray *listed);
/* What becomes of a record's address at now (monotonic, µs); a proxied one is remembered until it expires. */
PnvResVerdict pnv_res_decide(PnvResRules *rules, const PnvResRecord *record, guint index, gint64 now);

#endif
