/* SPDX-License-Identifier: MIT */
/* Shared between the library's own files, not part of its interface. */
#ifndef PNV_PROFILE_PRIVATE_H
#define PNV_PROFILE_PRIVATE_H

#include "pnv-profile.h"

/* The deepest nesting of objects and arrays, counted on the text: json-glib recurses while parsing. */
gint pnv_json_nesting(const char *text);
/* An empty result with its warnings array. */
PnvImport *pnv_import_new(const char *service);
/* The AmneziaWG .conf parser of pnv_import(), before the validators. */
PnvImport *pnv_import_conf(const char *text, const PnvList *lists, PnvProblem *problem);
/* vpn:// and its JSON (8.18), before the validators. */
PnvImport *pnv_import_amnezia(const char *text, const char *prefer, const PnvList *lists, PnvProblem *problem);

#endif
