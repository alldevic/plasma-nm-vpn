/* SPDX-License-Identifier: MIT */
/* The server's IPv6 egress (9.9): a DNS query over TCP to an IPv6 resolver, sent through the session's fetch
 * inbound. The inbound needs no address on the TUN, so the probe can run before Config. Two attempts, one target
 * each; the queries block in a worker thread and the answer comes back on the main loop. */
#include <string.h>

#include "pnv-daemon.h"

#define ATTEMPT_S 2

PnvIpv6Cache pnv_ipv6_cache_state(gboolean found, gboolean egress, gint64 checked, gint64 now)
{
    if (!found || checked > now || now - checked > PNV_IPV6_FRESH_S)
        return PNV_IPV6_UNKNOWN;
    return egress ? PNV_IPV6_YES : PNV_IPV6_NO;
}

typedef struct {
    char *targets[PNV_IPV6_ATTEMPTS];
    char *proxy;
    PnvIpv6Done done;
    gpointer data;
} Probe;

static void probe_free(Probe *p)
{
    for (guint i = 0; i < G_N_ELEMENTS(p->targets); i++)
        g_free(p->targets[i]);
    if (p->proxy)
        explicit_bzero(p->proxy, strlen(p->proxy));
    g_free(p->proxy);
    g_free(p);
}

/* "." SOA over TCP: a length-prefixed query; any answer with our ID and QR set counts. */
gboolean pnv_dns_query_via(const char *proxy, const char *target, guint timeout_s, GError **error)
{
    g_autoptr(GSocketClient) client = g_socket_client_new();
    g_autoptr(GProxyResolver) resolver = g_simple_proxy_resolver_new(proxy, NULL);
    g_autoptr(GSocketConnectable) to = g_network_address_new(target, 53);
    g_autoptr(GSocketConnection) connection = NULL;
    guint16 id = g_random_int_range(1, 65536);
    guint8 out[19] = {0, 17, id >> 8, id & 0xff, 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0, /* root */ 0, 0, 6, 0, 1};
    guint8 in[14];
    gsize n;

    g_socket_client_set_proxy_resolver(client, resolver);
    g_socket_client_set_timeout(client, timeout_s);
    if (!(connection = g_socket_client_connect(client, to, NULL, error)) ||
        !g_output_stream_write_all(g_io_stream_get_output_stream(G_IO_STREAM(connection)), out, sizeof out, NULL,
                                   NULL, error) ||
        !g_input_stream_read_all(g_io_stream_get_input_stream(G_IO_STREAM(connection)), in, sizeof in, &n, NULL,
                                 error))
        return FALSE;
    if (n == sizeof in && (in[2] << 8 | in[3]) == id && (in[4] & 0x80))
        return TRUE;
    g_set_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA, "no DNS answer from %s", target);
    return FALSE;
}

static void run(GTask *task, gpointer source G_GNUC_UNUSED, gpointer data, GCancellable *cancel G_GNUC_UNUSED)
{
    Probe *p = data;
    g_autoptr(GError) error = NULL;

    for (guint i = 0; i < G_N_ELEMENTS(p->targets); i++) {
        g_clear_error(&error);
        if (pnv_dns_query_via(p->proxy, p->targets[i], ATTEMPT_S, &error)) {
            g_task_return_pointer(task, g_strdup(p->targets[i]), g_free);
            return;
        }
    }
    g_task_return_error(task, g_steal_pointer(&error));
}

static void finished(GObject *source G_GNUC_UNUSED, GAsyncResult *result, gpointer data G_GNUC_UNUSED)
{
    Probe *p = g_task_get_task_data(G_TASK(result));
    g_autoptr(GError) error = NULL;
    g_autofree char *answered = g_task_propagate_pointer(G_TASK(result), &error);
    g_autofree char *reason = answered ? g_strdup_printf("%s answered over IPv6", answered)
                                       : g_strdup_printf("no answer over IPv6 (%s)", error->message);

    p->done(answered != NULL, reason, p->data);
}

void pnv_ipv6_probe(const GPtrArray *dns6, guint port, const char *user, const char *password, PnvIpv6Done done,
                    gpointer data)
{
    static const char *const defaults[] = {"2606:4700:4700::1111", "2620:fe::fe"};
    Probe *p = g_new0(Probe, 1);
    g_autoptr(GTask) task = g_task_new(NULL, NULL, finished, NULL);

    /* The profile's IPv6 DNS servers, or those of the default resolvers' operators, Cloudflare then Quad9. */
    for (guint i = 0; i < G_N_ELEMENTS(p->targets); i++)
        p->targets[i] = g_strdup(dns6 && dns6->len ? g_ptr_array_index(dns6, i % dns6->len) : defaults[i]);
    p->proxy = g_strdup_printf("socks5://%s:%s@127.0.0.1:%u", user, password, port);
    p->done = done;
    p->data = data;
    g_task_set_task_data(task, p, (GDestroyNotify)probe_free);
    g_task_run_in_thread(task, run);
}
