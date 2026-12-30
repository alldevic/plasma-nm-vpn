/* SPDX-License-Identifier: MIT */
/* The compiled lists and their manifest (9.11). The checker writes them from a list that passed pnv_lists_check();
 * root copies them into the store against the manifest; the daemons verify each file against it before use. */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <json-glib/json-glib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "pnv-lists.h"
#include "pnv-names.h"

static gboolean fail(GError **error, const char *fmt, ...) G_GNUC_PRINTF(2, 3);

static gboolean fail(GError **error, const char *fmt, ...)
{
    va_list args;

    va_start(args, fmt);
    if (error)
        *error = g_error_new_valist(PNV_LISTS_ERROR, 0, fmt, args);
    va_end(args);
    return FALSE;
}

static void cidr4_text(const PnvCidr4 *c, char out[19])
{
    guint32 a = htonl(c->address);
    char ip[INET_ADDRSTRLEN];

    inet_ntop(AF_INET, &a, ip, sizeof ip);
    g_snprintf(out, 19, "%s/%u", ip, c->prefix);
}

static void cidr6_text(const PnvCidr6 *c, char out[44])
{
    char ip[INET6_ADDRSTRLEN];

    inet_ntop(AF_INET6, c->address, ip, sizeof ip);
    g_snprintf(out, 44, "%s/%u", ip, c->prefix);
}

static void varint(GByteArray *b, guint64 n)
{
    do {
        guint8 c = n & 0x7f;
        n >>= 7;
        c |= n ? 0x80 : 0;
        g_byte_array_append(b, &c, 1);
    } while (n);
}

static void bytes_field(GByteArray *b, guint number, const guint8 *data, gsize length)
{
    varint(b, number << 3 | 2);
    varint(b, length);
    g_byte_array_append(b, data, length);
}

static void uint_field(GByteArray *b, guint number, guint64 value)
{
    varint(b, number << 3);
    varint(b, value);
}

/* xray's geosite (Domain type 2: a suffix) and geoip, each with one entry "pnv". */
static GByteArray *geosite(const PnvRuleList *list)
{
    g_autoptr(GByteArray) site = g_byte_array_new();
    GByteArray *out = g_byte_array_new();

    bytes_field(site, 1, (const guint8 *)"PNV", 3);
    for (guint i = 0; i < list->domains->len; i++) {
        g_autoptr(GByteArray) d = g_byte_array_new();
        const char *name = list->domains->pdata[i];
        uint_field(d, 1, 2);
        bytes_field(d, 2, (const guint8 *)name, strlen(name));
        bytes_field(site, 2, d->data, d->len);
    }
    bytes_field(out, 1, site->data, site->len);
    return out;
}

static GByteArray *geoip(const PnvRuleList *list)
{
    g_autoptr(GByteArray) entry = g_byte_array_new();
    GByteArray *out = g_byte_array_new();

    bytes_field(entry, 1, (const guint8 *)"PNV", 3);
    for (guint i = 0; i < list->v4->len; i++) {
        const PnvCidr4 *c = &g_array_index(list->v4, PnvCidr4, i);
        g_autoptr(GByteArray) d = g_byte_array_new();
        guint32 a = htonl(c->address);
        bytes_field(d, 1, (const guint8 *)&a, 4);
        uint_field(d, 2, c->prefix);
        bytes_field(entry, 2, d->data, d->len);
    }
    for (guint i = 0; i < list->v6->len; i++) {
        const PnvCidr6 *c = &g_array_index(list->v6, PnvCidr6, i);
        g_autoptr(GByteArray) d = g_byte_array_new();
        bytes_field(d, 1, c->address, 16);
        uint_field(d, 2, c->prefix);
        bytes_field(entry, 2, d->data, d->len);
    }
    bytes_field(out, 1, entry->data, entry->len);
    return out;
}

static gboolean write_file(const char *dir, const char *name, const char *suffix, const void *data, gsize length,
                           GError **error)
{
    g_autofree char *path = g_strdup_printf("%s/%s%s", dir, name, suffix);

    if (length > PNV_LISTS_MAX_FILE)
        return fail(error, "%s would be larger than %u bytes", path, PNV_LISTS_MAX_FILE);
    return g_file_set_contents_full(path, data, length, G_FILE_SET_CONTENTS_CONSISTENT, 0644, error);
}

/* One sing-box source rule-set: the domains from first to first + count, and the prefixes when ips is set. */
static gboolean write_rule_set(const PnvRuleList *list, guint first, guint count, gboolean ips, const char *dir,
                               const char *file, GError **error)
{
    g_autoptr(JsonBuilder) json = json_builder_new();
    g_autoptr(JsonGenerator) gen = json_generator_new();
    g_autoptr(JsonNode) root = NULL;
    g_autofree char *text = NULL;
    gsize length;
    char buf[44];

    json_builder_begin_object(json);
    json_builder_set_member_name(json, "version");
    json_builder_add_int_value(json, 3);
    json_builder_set_member_name(json, "rules");
    json_builder_begin_array(json);
    if (count) {
        json_builder_begin_object(json);
        json_builder_set_member_name(json, "domain_suffix");
        json_builder_begin_array(json);
        for (guint i = first; i < first + count; i++)
            json_builder_add_string_value(json, list->domains->pdata[i]);
        json_builder_end_array(json);
        json_builder_end_object(json);
    }
    if (ips && (list->v4->len || list->v6->len)) {
        json_builder_begin_object(json);
        json_builder_set_member_name(json, "ip_cidr");
        json_builder_begin_array(json);
        for (guint i = 0; i < list->v4->len; i++) {
            cidr4_text(&g_array_index(list->v4, PnvCidr4, i), buf);
            json_builder_add_string_value(json, buf);
        }
        for (guint i = 0; i < list->v6->len; i++) {
            cidr6_text(&g_array_index(list->v6, PnvCidr6, i), buf);
            json_builder_add_string_value(json, buf);
        }
        json_builder_end_array(json);
        json_builder_end_object(json);
    }
    json_builder_end_array(json);
    json_builder_end_object(json);
    root = json_builder_get_root(json);
    json_generator_set_root(gen, root);
    text = json_generator_to_data(gen, &length);
    return write_file(dir, file, "", text, length, error);
}

guint pnv_lists_rule_sets(const PnvRuleList *list)
{
    return MAX(1, (list->domains->len + PNV_LISTS_CHUNK - 1) / PNV_LISTS_CHUNK);
}

gboolean pnv_lists_write(const PnvRuleList *list, const char *dir, const char *name, GError **error)
{
    g_autoptr(GString) cidrs = g_string_new("pnv-cidr 1\n");
    g_autoptr(GByteArray) site = NULL, ip = NULL;
    guint sets = pnv_lists_rule_sets(list);
    char buf[44];

    /* sing-box's source rule-sets, a chunk of domains each, the prefixes in the first: sing-box compiles a chunk in
     * about 180 MB, the whole blocked list in 1.5 GB (9.11). */
    for (guint k = 0; k < sets; k++) {
        g_autofree char *file = g_strdup_printf("%s.%u.json", name, k + 1);
        guint first = k * PNV_LISTS_CHUNK, count = MIN(PNV_LISTS_CHUNK, list->domains->len - MIN(first, list->domains->len));
        if (!write_rule_set(list, first, count, k == 0, dir, file, error))
            return FALSE;
    }
    if (list->domains->len) {
        g_autoptr(GBytes) names = pnv_names_compile(list->domains);
        site = geosite(list);
        /* AmneziaWG's session resolver matches the names by these (10.16). */
        if (!write_file(dir, name, "-site.dat", site->data, site->len, error) ||
            !write_file(dir, name, ".names", g_bytes_get_data(names, NULL), g_bytes_get_size(names), error))
            return FALSE;
    }
    if (list->v4->len || list->v6->len) {
        for (guint i = 0; i < list->v4->len; i++) {
            cidr4_text(&g_array_index(list->v4, PnvCidr4, i), buf);
            g_string_append_printf(cidrs, "%s\n", buf);
        }
        for (guint i = 0; i < list->v6->len; i++) {
            cidr6_text(&g_array_index(list->v6, PnvCidr6, i), buf);
            g_string_append_printf(cidrs, "%s\n", buf);
        }
        ip = geoip(list);
        if (!write_file(dir, name, "-ip.dat", ip->data, ip->len, error) ||
            !write_file(dir, name, ".cidr", cidrs->str, cidrs->len, error))
            return FALSE;
    }
    return TRUE;
}

gboolean pnv_lists_parse_cidr_file(const char *text, gsize length, guint max, GArray *v4, GArray *v6, GError **error)
{
    const char *p = text, *end = text + length;
    guint n = 0;

    if (length < 11 || memcmp(text, "pnv-cidr 1\n", 11) != 0)
        return fail(error, "not a pnv-cidr 1 file");
    for (p += 11; p < end;) {
        const char *eol = memchr(p, '\n', end - p);
        g_autofree char *line = NULL;
        char *slash;
        guint64 prefix;
        char *rest;

        if (!eol || eol - p > 43)
            return fail(error, "line %u is not a prefix", n + 2);
        line = g_strndup(p, eol - p);
        p = eol + 1;
        if (++n > max)
            return fail(error, "more than %u prefixes", max);
        slash = strchr(line, '/');
        if (!slash || !g_ascii_isdigit(slash[1]))
            return fail(error, "line %u is not a prefix", n + 1);
        *slash = '\0';
        prefix = g_ascii_strtoull(slash + 1, &rest, 10);
        if (*rest)
            return fail(error, "line %u is not a prefix", n + 1);
        if (strchr(line, ':')) {
            PnvCidr6 c = {.prefix = prefix};
            if (prefix > 128 || prefix == 0 || inet_pton(AF_INET6, line, c.address) != 1)
                return fail(error, "line %u is not an IPv6 prefix", n + 1);
            for (guint b = prefix; b < 128; b++)
                if (c.address[b / 8] & (0x80 >> (b % 8)))
                    return fail(error, "line %u has host bits set", n + 1);
            g_array_append_val(v6, c);
        } else {
            PnvCidr4 c = {.prefix = prefix};
            guint32 a;
            if (prefix > 32 || prefix == 0 || inet_pton(AF_INET, line, &a) != 1)
                return fail(error, "line %u is not an IPv4 prefix", n + 1);
            c.address = ntohl(a);
            if (c.address & ~(~0u << (32 - prefix)))
                return fail(error, "line %u has host bits set", n + 1);
            g_array_append_val(v4, c);
        }
    }
    return TRUE;
}

/* The manifest. */
static void manifest_list_free(PnvManifestList *l)
{
    g_free(l->name);
    g_hash_table_unref(l->files);
    g_free(l);
}

PnvManifest *pnv_manifest_new(void)
{
    PnvManifest *m = g_new0(PnvManifest, 1);

    m->lists = g_ptr_array_new_with_free_func((GDestroyNotify)manifest_list_free);
    return m;
}

void pnv_manifest_free(PnvManifest *manifest)
{
    if (!manifest)
        return;
    g_ptr_array_unref(manifest->lists);
    g_free(manifest);
}

PnvManifestList *pnv_manifest_find(const PnvManifest *manifest, const char *name)
{
    for (guint i = 0; i < manifest->lists->len; i++) {
        PnvManifestList *l = manifest->lists->pdata[i];
        if (g_str_equal(l->name, name))
            return l;
    }
    return NULL;
}

static gboolean safe_name(const char *name)
{
    return name && *name && strlen(name) < 64 && strspn(name, "abcdefghijklmnopqrstuvwxyz0123456789-.") == strlen(name) &&
           name[0] != '.';
}

/* A file opened with O_NOFOLLOW, a regular file of at most max bytes: its sha256 and size. */
static gboolean hash_file(int dirfd, const char *name, gsize max, char sha256[65], gsize *size, GError **error)
{
    g_autoptr(GChecksum) sum = g_checksum_new(G_CHECKSUM_SHA256);
    int fd = openat(dirfd, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NOCTTY);
    struct stat st;
    guint8 buf[65536];
    ssize_t n;

    *size = 0;
    if (fd < 0)
        return fail(error, "%s: %s", name, g_strerror(errno));
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || (gsize)st.st_size > max) {
        close(fd);
        return fail(error, "%s is not a regular file of at most %zu bytes", name, max);
    }
    while ((n = read(fd, buf, sizeof buf)) > 0) {
        *size += n;
        if (*size > max)
            break;
        g_checksum_update(sum, buf, n);
    }
    close(fd);
    if (n < 0 || *size > max)
        return fail(error, "%s could not be read", name);
    g_strlcpy(sha256, g_checksum_get_string(sum), 65);
    return TRUE;
}

gboolean pnv_manifest_add_list(PnvManifest *manifest, const char *dir, const char *name, gint64 published,
                               const guint counts[3], GError **error)
{
    g_autoptr(GDir) d = g_dir_open(dir, 0, error);
    PnvManifestList *l;
    const char *file;
    int dirfd;

    if (!d || !safe_name(name))
        return d ? fail(error, "bad list name") : FALSE;
    dirfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dirfd < 0)
        return fail(error, "%s: %s", dir, g_strerror(errno));
    l = g_new0(PnvManifestList, 1);
    l->name = g_strdup(name);
    l->published = published;
    memcpy(l->counts, counts, sizeof l->counts);
    l->files = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
    while ((file = g_dir_read_name(d))) {
        gsize length = strlen(name), size;
        char sha256[65];

        if (strncmp(file, name, length) != 0 || (file[length] != '.' && file[length] != '-') ||
            g_str_has_suffix(file, ".json") || !safe_name(file))
            continue;
        if (!hash_file(dirfd, file, PNV_LISTS_MAX_FILE, sha256, &size, error)) {
            close(dirfd);
            manifest_list_free(l);
            return FALSE;
        }
        g_hash_table_insert(l->files, g_strdup(file), g_strdup_printf("%s:%zu", sha256, size));
    }
    close(dirfd);
    g_ptr_array_add(manifest->lists, l);
    return TRUE;
}

char *pnv_manifest_to_string(const PnvManifest *manifest)
{
    g_autoptr(JsonBuilder) b = json_builder_new();
    g_autoptr(JsonGenerator) gen = json_generator_new();
    g_autoptr(JsonNode) root = NULL;

    json_builder_begin_object(b);
    json_builder_set_member_name(b, "version");
    json_builder_add_int_value(b, PNV_LISTS_MANIFEST_VERSION);
    json_builder_set_member_name(b, "lists");
    json_builder_begin_object(b);
    for (guint i = 0; i < manifest->lists->len; i++) {
        PnvManifestList *l = manifest->lists->pdata[i];
        g_autoptr(GList) keys = g_list_sort(g_hash_table_get_keys(l->files), (GCompareFunc)strcmp);

        json_builder_set_member_name(b, l->name);
        json_builder_begin_object(b);
        json_builder_set_member_name(b, "published");
        json_builder_add_int_value(b, l->published);
        json_builder_set_member_name(b, "counts");
        json_builder_begin_array(b);
        for (int c = 0; c < 3; c++)
            json_builder_add_int_value(b, l->counts[c]);
        json_builder_end_array(b);
        json_builder_set_member_name(b, "files");
        json_builder_begin_object(b);
        for (GList *k = keys; k; k = k->next) {
            json_builder_set_member_name(b, k->data);
            json_builder_add_string_value(b, g_hash_table_lookup(l->files, k->data));
        }
        json_builder_end_object(b);
        json_builder_end_object(b);
    }
    json_builder_end_object(b);
    json_builder_end_object(b);
    root = json_builder_get_root(b);
    json_generator_set_root(gen, root);
    json_generator_set_pretty(gen, TRUE);
    return json_generator_to_data(gen, NULL);
}

static gboolean file_entry(const char *value)
{
    const char *colon = value ? strchr(value, ':') : NULL;

    if (!colon || colon - value != 64 || !colon[1] || strspn(value, "0123456789abcdef") != 64)
        return FALSE;
    return strspn(colon + 1, "0123456789") == strlen(colon + 1) && strlen(colon + 1) <= 9;
}

PnvManifest *pnv_manifest_parse(const char *text, gsize length, GError **error)
{
    g_autoptr(JsonParser) parser = json_parser_new();
    g_autoptr(PnvManifest) m = pnv_manifest_new();
    JsonObject *root, *lists;
    JsonObjectIter it, fit;
    const char *name, *file;
    JsonNode *node, *fnode;

    if (length > (1u << 20) || !json_parser_load_from_data(parser, text, length, NULL) ||
        !json_parser_get_root(parser) || !JSON_NODE_HOLDS_OBJECT(json_parser_get_root(parser)))
        return fail(error, "the manifest is not a JSON object"), NULL;
    root = json_node_get_object(json_parser_get_root(parser));
    if (json_object_get_int_member_with_default(root, "version", 0) != PNV_LISTS_MANIFEST_VERSION)
        return fail(error, "the manifest is of another version"), NULL;
    node = json_object_get_member(root, "lists");
    if (!node || !JSON_NODE_HOLDS_OBJECT(node))
        return fail(error, "the manifest has no lists"), NULL;
    lists = json_node_get_object(node);
    json_object_iter_init(&it, lists);
    while (json_object_iter_next(&it, &name, &node)) {
        JsonObject *o = JSON_NODE_HOLDS_OBJECT(node) ? json_node_get_object(node) : NULL;
        JsonNode *files = o ? json_object_get_member(o, "files") : NULL;
        JsonNode *counts = o ? json_object_get_member(o, "counts") : NULL;
        PnvManifestList *l;

        if (!o || !safe_name(name) || !files || !JSON_NODE_HOLDS_OBJECT(files) || !counts ||
            !JSON_NODE_HOLDS_ARRAY(counts) || json_array_get_length(json_node_get_array(counts)) != 3)
            return fail(error, "the manifest's list %s is malformed", safe_name(name) ? name : "?"), NULL;
        l = g_new0(PnvManifestList, 1);
        l->name = g_strdup(name);
        l->published = json_object_get_int_member_with_default(o, "published", 0);
        for (guint c = 0; c < 3; c++)
            l->counts[c] = CLAMP(json_array_get_int_element(json_node_get_array(counts), c), 0, G_MAXUINT);
        l->files = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
        g_ptr_array_add(m->lists, l);
        json_object_iter_init(&fit, json_node_get_object(files));
        while (json_object_iter_next(&fit, &file, &fnode)) {
            const char *v = JSON_NODE_HOLDS_VALUE(fnode) ? json_node_get_string(fnode) : NULL;
            if (!safe_name(file) || !file_entry(v))
                return fail(error, "the manifest's file entry in %s is malformed", name), NULL;
            g_hash_table_insert(l->files, g_strdup(file), g_strdup(v));
        }
    }
    return g_steal_pointer(&m);
}

gboolean pnv_manifest_verify_file(const PnvManifest *manifest, const char *dir, const char *list, const char *file,
                                  GError **error)
{
    PnvManifestList *l = pnv_manifest_find(manifest, list);
    const char *want = l ? g_hash_table_lookup(l->files, file) : NULL;
    g_autofree char *got = NULL;
    char sha256[65];
    gsize size;
    int dirfd;
    gboolean ok;

    if (!want)
        return fail(error, "the manifest has no %s in list %s", file, list);
    dirfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dirfd < 0)
        return fail(error, "%s: %s", dir, g_strerror(errno));
    ok = hash_file(dirfd, file, PNV_LISTS_MAX_FILE, sha256, &size, error);
    close(dirfd);
    if (!ok)
        return FALSE;
    got = g_strdup_printf("%s:%zu", sha256, size);
    return g_str_equal(got, want) || fail(error, "%s does not match the manifest", file);
}
