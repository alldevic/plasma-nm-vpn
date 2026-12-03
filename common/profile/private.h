/* SPDX-License-Identifier: MIT */
/* Shared between the library's own files, not part of its interface. */
#ifndef PNV_PROFILE_PRIVATE_H
#define PNV_PROFILE_PRIVATE_H

#include <json-glib/json-glib.h>

#include "pnv-profile.h"

/* The deepest nesting of objects and arrays, counted on the text: json-glib recurses while parsing. */
gint pnv_json_nesting(const char *text);
/* An empty result with its warnings array. */
PnvImport *pnv_import_new(const char *service);
/* The AmneziaWG .conf parser of pnv_import(), before the validators. */
PnvImport *pnv_import_conf(const char *text, const PnvList *lists, PnvProblem *problem);
/* One level of a pasted or decoded JSON: UTF-8, no control characters but whitespace, nested at most 16, an object;
 * a root array is reported as array_code. The parser owns *out. */
JsonParser *pnv_json_parse(const char *key, const char *text, gsize size, PnvCode array_code, JsonObject **out,
                           PnvProblem *problem);
/* A string member, or a whole number as text; NULL when absent, empty or of another kind. */
char *pnv_json_scalar(JsonObject *o, const char *name);
JsonObject *pnv_json_object(JsonObject *o, const char *name);
/* An xray client config: its default outbound, VLESS XHTTP Reality only (8.19, 8.20). */
PnvImport *pnv_import_xray(JsonObject *root, const char *prefer, const PnvList *lists, PnvProblem *problem);
/* xray or sing-box client JSON (8.20), before the validators. */
PnvImport *pnv_import_client_json(const char *text, const char *prefer, const PnvList *lists, PnvProblem *problem);
/* vpn:// and its JSON (8.18), before the validators. */
PnvImport *pnv_import_amnezia(const char *text, const char *prefer, const PnvList *lists, PnvProblem *problem);

/* Clash and Mihomo YAML (clash.c, 9.17): whether the body looks like it, and its proxies: entries. */
typedef struct {
    char *config;      /* a one-server sing-box or xray configuration for pnv_import() */
    const char *service;
    char *remark;      /* its name */
    char *unsupported; /* why it cannot be one (its type, a transport, a plugin); NULL when it can */
} PnvClashProxy;

gboolean pnv_clash_detect(const char *body);
/* NULL when it is not a YAML document with a proxies: sequence within the limits; rules: it carries routing rules. */
GPtrArray *pnv_clash_proxies(const char *body, gsize length, gboolean *rules);

#endif
