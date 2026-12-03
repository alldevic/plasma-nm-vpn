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

gboolean pnv_fetch(const char *url, const PnvFetchPath *path, gsize max, const char *out_path, GError **error)
{
    g_autofree char *current = g_strdup(url), *tmp = g_strconcat(out_path, ".part", NULL);
    CURL *curl = curl_easy_init();
    gboolean ok = FALSE;

    if (!curl)
        return fail(error, "no curl handle");
    for (guint hop = 0; hop <= MAX_HOPS; hop++) {
        Sink s = {.max = max};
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
        if (rc != CURLE_OK) {
            if (s.too_large || rc == CURLE_FILESIZE_EXCEEDED)
                fail(error, "larger than %zu bytes", max);
            else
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
        if (status != 200) {
            fail(error, "HTTP status %ld", status);
            break;
        }
        ok = g_rename(tmp, out_path) == 0 || fail(error, "%s: %s", out_path, g_strerror(errno));
        break;
    }
    if (!ok && error && !*error)
        fail(error, "more than %d redirects", MAX_HOPS);
    unlink(tmp);
    curl_easy_cleanup(curl);
    return ok;
}
