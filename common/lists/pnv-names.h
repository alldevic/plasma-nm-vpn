/* SPDX-License-Identifier: MIT */
/* The compiled names of a list (10.16, design.md, "DNS-filled sets"): <list>.names in the store, which AmneziaWG's
 * session resolver maps read-only to tell whether a name asked is in the list. A 24-byte header ("PNVNAMES", the
 * version and the count, little-endian), then the 64-bit FNV-1a hashes of the list's names, sorted and unique. A name
 * matches when it or a parent of two labels or more is there; a hash collision sends a name through the tunnel, the
 * safe side. */
#ifndef PNV_NAMES_H
#define PNV_NAMES_H

#include <glib.h>

#define PNV_NAMES_MAGIC "PNVNAMES"
#define PNV_NAMES_VERSION 1
#define PNV_NAMES_HEADER 24
#define PNV_NAMES_MAX (8u << 20) /* names, about 64 MB */

guint64 pnv_names_hash(const char *name, gsize length);
/* The file's bytes for these names (A-labels, lowercase), sorted and deduplicated. */
GBytes *pnv_names_compile(const GPtrArray *names);
/* A file as it was mapped: its header, a size that fits the count, hashes strictly ascending. */
gboolean pnv_names_check(const guint8 *data, gsize size, const guint64 **hashes, guint64 *count);
/* The name or a parent of two labels or more among the hashes. */
gboolean pnv_names_match(const guint64 *hashes, guint64 count, const char *name, gsize length);

#endif
