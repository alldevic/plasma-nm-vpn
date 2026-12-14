/* SPDX-License-Identifier: MIT */
/* pnv-fetch (9.8, 9.11): one HTTPS GET for the lists and, later, the subscriptions. HTTPS only; redirects followed
 * by hand, each hop HTTPS again, five at most; the address connected to checked at every hop when the fetch does not
 * go through a proxy inbound; a size limit. */
#include <arpa/inet.h>
#include <curl/curl.h>
#include <errno.h>
#include <glib/gstdio.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "pnv-fetch.h"

#define MAX_HOPS 5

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

/* No loopback, private, shared, link-local, unique local, multicast, IPv4-mapped or our TUN pool (198.18.0.0/15). */
gboolean pnv_fetch_address_allowed(const char *ip)
{
    guint8 a6[16];
    guint32 a4;

    if (inet_pton(AF_INET, ip, &a4) == 1) {
        guint32 h = ntohl(a4);
        static const guint32 blocked[][2] = {{0x00000000, 8},  {0x0a000000, 8},  {0x64400000, 10}, {0x7f000000, 8},
                                             {0xa9fe0000, 16}, {0xac100000, 12}, {0xc0a80000, 16}, {0xc6120000, 15},
                                             {0xe0000000, 3}};
        for (gsize i = 0; i < G_N_ELEMENTS(blocked); i++)
            if ((h & (~0u << (32 - blocked[i][1]))) == blocked[i][0])
                return FALSE;
        return TRUE;
    }
    if (inet_pton(AF_INET6, ip, a6) != 1)
        return FALSE;
    /* Global unicast only: 2000::/3, which excludes ::1, ::ffff:0:0/96, fc00::/7, fe80::/10 and ff00::/8. */
    return (a6[0] & 0xe0) == 0x20;
}

gboolean pnv_fetch_route(char **proxy, char **interface)
{
    g_autoptr(GDir) dir = g_dir_open("/run/plasma-nm-vpn", 0, NULL);
    g_autofree char *tun = NULL;
    const char *uuid;

    *proxy = *interface = NULL;
    while (dir && (uuid = g_dir_read_name(dir))) {
        g_autofree char *path = g_build_filename("/run/plasma-nm-vpn", uuid, "state", NULL);
        g_autoptr(GKeyFile) state = g_key_file_new();
        g_autofree char *port = NULL, *password = NULL;

        if (strlen(uuid) != 36 || !g_key_file_load_from_file(state, path, G_KEY_FILE_NONE, NULL) ||
            !g_key_file_get_boolean(state, "session", "succeeded", NULL))
            continue;
        port = g_key_file_get_string(state, "session", "fetch-port", NULL);
        password = g_key_file_get_string(state, "session", "fetch-password", NULL);
        if (port && password && strspn(password, "0123456789abcdef") == strlen(password) &&
            strspn(port, "0123456789") == strlen(port)) {
            *proxy = g_strdup_printf("socks5h://pnv:%s@127.0.0.1:%s", password, port);
            return TRUE;
        }
        if (!tun)
            tun = g_strdup_printf("pnv-%.8s", uuid);
    }
    *interface = g_steal_pointer(&tun);
    return *interface != NULL;
}

typedef struct {
    FILE *out;
    gsize size, max;
    gboolean too_large;
} Sink;

static size_t sink(char *data, size_t size, size_t n, void *user)
{
    Sink *s = user;

    if (s->size + size * n > s->max) {
        s->too_large = TRUE;
        return 0;
    }
    s->size += size * n;
    return fwrite(data, size, n, s->out);
}

static gboolean host_allowed(const char *url)
{
    g_autoptr(GUri) uri = g_uri_parse(url, G_URI_FLAGS_NONE, NULL);
    const char *host = uri ? g_uri_get_host(uri) : NULL;

    if (!host || g_ascii_strcasecmp(g_uri_get_scheme(uri), "https") != 0)
        return FALSE;
    if (g_ascii_strcasecmp(host, "localhost") == 0 || g_str_has_suffix(host, ".localhost"))
        return FALSE;
    /* An address in the URL is checked as the connected one would be (a proxy hides that). */
    return !g_hostname_is_ip_address(host) || pnv_fetch_address_allowed(host);
}

/* scheme://host:port, as the headers' origin. */
static char *origin(const char *url)
{
    g_autoptr(GUri) uri = g_uri_parse(url, G_URI_FLAGS_NONE, NULL);
    return uri ? g_strdup_printf("%s://%s:%d", g_uri_get_scheme(uri), g_uri_get_host(uri),
                                 g_uri_get_port(uri) > 0 ? g_uri_get_port(uri) : 443)
               : NULL;
}

typedef struct {
    const char *const *keep;
    GHashTable *headers;
} Keep;

/* A response header line: kept when its name is asked for, the last one of a name winning. */
static size_t header_line(char *data, size_t size, size_t n, void *user)
{
    Keep *k = user;
    g_autofree char *line = g_strndup(data, size * n);
    char *colon = strchr(line, ':');

    if (!k->keep || !colon)
        return size * n;
    *colon = '\0';
    {
        g_autofree char *name = g_ascii_strdown(g_strstrip(line), -1);
        for (const char *const *want = k->keep; *want; want++) {
            gsize len = strlen(*want);
            gboolean prefix = len && (*want)[len - 1] == '*';
            if (prefix ? strncmp(name, *want, len - 1) == 0 : g_str_equal(name, *want)) {
                g_hash_table_replace(k->headers, g_steal_pointer(&name), g_strdup(g_strstrip(colon + 1)));
                break;
            }
        }
    }
    return size * n;
}

gboolean pnv_fetch(const char *url, const PnvFetchPath *path, gsize max, const char *out_path, GError **error)
{
    PnvFetchResult result = {0};
    gboolean ok = pnv_fetch_with(url, NULL, NULL, path, max, out_path, &result, error);

    if (result.headers)
        g_hash_table_unref(result.headers);
    if (ok && result.status != 200) {
        unlink(out_path);
        return fail(error, "HTTP status %ld", result.status);
    }
    return ok;
}

gboolean pnv_fetch_with(const char *url, const char *const *headers, const char *const *keep, const PnvFetchPath *path,
                        gsize max, const char *out_path, PnvFetchResult *result, GError **error)
{
    g_autofree char *current = g_strdup(url), *tmp = g_strconcat(out_path, ".part", NULL), *first = origin(url);
    CURL *curl = curl_easy_init();
    gboolean ok = FALSE;

    result->status = 0;
    result->headers = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
    if (!curl)
        return fail(error, "no curl handle");
    for (guint hop = 0; hop <= MAX_HOPS; hop++) {
        Sink s = {.max = max};
        Keep k = {keep, result->headers};
        struct curl_slist *list = NULL;
        g_autofree char *here = origin(current);
        long status = 0;
        char *location = NULL, *ip = NULL;
        CURLcode rc;

        if (!host_allowed(current)) {
            fail(error, "refused to fetch %s: HTTPS to a public host only", hop ? "a redirect" : "the URL");
            break;
        }
        s.out = fopen(tmp, "we");
        if (!s.out) {
            fail(error, "%s: %s", tmp, g_strerror(errno));
            break;
        }
        curl_easy_reset(curl);
        curl_easy_setopt(curl, CURLOPT_URL, current);
        curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "https");
        curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
        curl_easy_setopt(curl, CURLOPT_USERAGENT, "plasma-nm-vpn/" PNV_VERSION);
        curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 20L);
        curl_easy_setopt(curl, CURLOPT_LOW_SPEED_LIMIT, 1024L);
        curl_easy_setopt(curl, CURLOPT_LOW_SPEED_TIME, 60L);
        curl_easy_setopt(curl, CURLOPT_MAXFILESIZE_LARGE, (curl_off_t)max);
        curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, sink);
        curl_easy_setopt(curl, CURLOPT_WRITEDATA, &s);
        curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
        g_hash_table_remove_all(result->headers);
        curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, header_line);
        curl_easy_setopt(curl, CURLOPT_HEADERDATA, &k);
        /* The caller's headers (an HWID, a User-Agent with a token) only to the origin it named. */
        for (const char *const *h = headers; h && h[0] && h[1] && g_strcmp0(here, first) == 0; h += 2) {
            g_autofree char *line = g_strdup_printf("%s: %s", h[0], h[1]);
            if (g_ascii_strcasecmp(h[0], "user-agent") == 0)
                curl_easy_setopt(curl, CURLOPT_USERAGENT, h[1]);
            else
                list = curl_slist_append(list, line);
        }
        curl_easy_setopt(curl, CURLOPT_HTTPHEADER, list);
        if (path->ca_file)
            curl_easy_setopt(curl, CURLOPT_CAINFO, path->ca_file);
        if (path->proxy) {
            /* socks5h: the name goes to the proxy, which resolves it at the server. */
            curl_easy_setopt(curl, CURLOPT_PROXY, path->proxy);
        } else {
            curl_easy_setopt(curl, CURLOPT_PROXY, "");
            if (path->interface)
                curl_easy_setopt(curl, CURLOPT_INTERFACE, path->interface);
        }
        rc = curl_easy_perform(curl);
        fclose(s.out);
        curl_slist_free_all(list);
        if (rc != CURLE_OK) {
            if (s.too_large || rc == CURLE_FILESIZE_EXCEEDED)
                fail(error, "larger than %zu bytes", max);
            else /* libcurl's fixed text, never CURLOPT_ERRORBUFFER's: the user sees it, and the URL is a secret */
                fail(error, "%s", curl_easy_strerror(rc));
            break;
        }
        curl_easy_getinfo(curl, CURLINFO_PRIMARY_IP, &ip);
        if (!path->proxy && (!ip || !pnv_fetch_address_allowed(ip))) {
            fail(error, "refused: the host's address %s is not a public one", ip ? ip : "(none)");
            break;
        }
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
        if (status >= 300 && status < 400) {
            curl_easy_getinfo(curl, CURLINFO_REDIRECT_URL, &location);
            if (!location) {
                fail(error, "a redirect without a location");
                break;
            }
            g_free(current);
            current = g_strdup(location);
            continue;
        }
        result->status = status;
        ok = g_rename(tmp, out_path) == 0 || fail(error, "%s: %s", out_path, g_strerror(errno));
        break;
    }
    if (!ok && error && !*error)
        fail(error, "more than %d redirects", MAX_HOPS);
    unlink(tmp);
    curl_easy_cleanup(curl);
    return ok;
}
