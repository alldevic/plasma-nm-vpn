/* SPDX-License-Identifier: MIT */
/* plasma-nm-vpn-resolver [--names] TUN SERVER... (10.14, 10.16): AmneziaWG's session resolver for the domain rules. systemd starts it
 * from the session's socket unit (a UDP and a TCP socket on its address on the TUN) as a dynamic user without
 * capabilities. Each query goes to the profile's DNS servers through the TUN, in turn until one answers; the answer's
 * TTLs are clamped, and when it has addresses, root is told the name asked and those addresses over the link and
 * the client is answered only after root's ack, so that its first packet finds the set element. A truncated UDP
 * answer is passed on as it is, and the client asks again over TCP, which is forwarded over TCP. Firefox's canary
 * use-application-dns.net gets NXDOMAIN, so it keeps its own DoH off. With --names it maps the blocked list's
 * compiled names at PNV_RESLINK_NAMES and marks a record whose name is there. Without the link it exits, and systemd
 * starts it again; the queries wait in the socket meanwhile. It logs no names. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include "dns.h"
#include "pnv-names.h"

#define UPSTREAM_UDP_MS 2000
#define UPSTREAM_TCP_MS 4000
#define CLIENT_TCP_MS 10000
#define UDP_WORKERS 16
#define TCP_WORKERS 8
#define TCP_MAX 65535

static const char *tun;
static GPtrArray *servers; /* struct sockaddr_storage */
static int udp_fd = -1, link_fd = -1;
static GMutex link_lock;
static const guint64 *names;
static guint64 names_count;

typedef struct {
    guint8 query[TCP_MAX];
    gsize length;
    struct sockaddr_storage client;
    socklen_t client_length;
    int tcp_fd; /* an accepted TCP client, or -1 for a UDP query */
} Job;

static void set_timeout(int fd, guint ms)
{
    struct timeval tv = {ms / 1000, (ms % 1000) * 1000};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
}

static gboolean full_io(int fd, guint8 *buffer, gsize length, gboolean write_)
{
    for (gsize done = 0; done < length;) {
        ssize_t n = write_ ? send(fd, buffer + done, length - done, MSG_NOSIGNAL) : recv(fd, buffer + done, length - done, 0);
        if (n <= 0) {
            if (n < 0 && errno == EINTR)
                continue;
            return FALSE;
        }
        done += n;
    }
    return TRUE;
}

static int upstream_socket(const struct sockaddr_storage *server, int type, guint ms)
{
    int fd = socket(server->ss_family, type | SOCK_CLOEXEC, 0);

    if (fd < 0)
        return -1;
    set_timeout(fd, ms);
    if (setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, tun, strlen(tun)) != 0 ||
        connect(fd, (const struct sockaddr *)server, server->ss_family == AF_INET ? sizeof(struct sockaddr_in)
                                                                                    : sizeof(struct sockaddr_in6)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

/* The answer of the first server that gives one that matches, into answer; its length, 0 if none did. */
static gsize forward(const guint8 *query, gsize length, gboolean tcp, guint8 *answer, gsize size)
{
    for (guint i = 0; i < servers->len; i++) {
        int fd = upstream_socket(servers->pdata[i], tcp ? SOCK_STREAM : SOCK_DGRAM, tcp ? UPSTREAM_TCP_MS : UPSTREAM_UDP_MS);
        gsize got = 0;

        if (fd < 0)
            continue;
        if (tcp) {
            guint8 prefix[2] = {length >> 8, length & 0xff};
            if (full_io(fd, prefix, 2, TRUE) && full_io(fd, (guint8 *)query, length, TRUE) && full_io(fd, prefix, 2, FALSE)) {
                got = (gsize)prefix[0] << 8 | prefix[1];
                if (got > size || !full_io(fd, answer, got, FALSE))
                    got = 0;
            }
        } else if (send(fd, query, length, 0) == (ssize_t)length) {
            /* Datagrams of another ID or question are not the answer: wait on for it until the timeout. */
            for (;;) {
                ssize_t n = recv(fd, answer, size, 0);
                if (n <= 0)
                    break;
                if (pnv_dns_matches(query, length, answer, n)) {
                    got = n;
                    break;
                }
            }
        }
        close(fd);
        if (got && pnv_dns_matches(query, length, answer, got))
            return got;
    }
    return 0;
}

/* Root's ack for the name and its addresses; without it the resolver cannot answer safely and starts over. */
static void tell_root(const PnvDnsQuestion *q, const PnvResAddress *addresses, guint count)
{
    PnvResRecord record = {.version = PNV_RESLINK_VERSION, .count = count, .name_length = q->name_length};

    if (names && pnv_names_match(names, names_count, q->name, q->name_length))
        record.flags = PNV_RESLINK_BLOCKED;
    guint8 ack = 0;

    memcpy(record.name, q->name, q->name_length);
    memcpy(record.addresses, addresses, count * sizeof *addresses);
    g_mutex_lock(&link_lock);
    if (send(link_fd, &record, sizeof record, MSG_NOSIGNAL) != sizeof record || recv(link_fd, &ack, 1, 0) != 1 ||
        ack != PNV_RESLINK_ACK) {
        g_printerr("the link to root failed: %s\n", g_strerror(errno));
        _exit(EXIT_FAILURE);
    }
    g_mutex_unlock(&link_lock);
}

/* The reply for a query, into answer; its length, 0 to give none. */
static gsize resolve(const guint8 *query, gsize length, gboolean tcp, guint8 *answer, gsize size)
{
    PnvResAddress addresses[PNV_RESLINK_MAX_ADDRESSES];
    PnvDnsQuestion q;
    guint count;
    gsize got;

    if (!pnv_dns_question(query, length, &q) || (query[2] & 0x80))
        return 0;
    if (g_str_equal(q.name, PNV_DNS_CANARY))
        return pnv_dns_reply(query, &q, 3, answer, size);
    got = forward(query, length, tcp, answer, size);
    if (!got)
        return pnv_dns_reply(query, &q, 2, answer, size);
    if (!pnv_dns_answer(answer, got, PNV_RESLINK_TTL_MIN, PNV_RESLINK_TTL_MAX, addresses, G_N_ELEMENTS(addresses),
                        &count))
        return pnv_dns_reply(query, &q, 2, answer, size);
    if (count && q.reportable)
        tell_root(&q, addresses, count);
    return got;
}

static void serve_tcp(int fd)
{
    g_autofree guint8 *query = g_malloc(TCP_MAX), *answer = g_malloc(TCP_MAX);

    set_timeout(fd, CLIENT_TCP_MS);
    for (;;) {
        guint8 prefix[2];
        gsize length, got;
        if (!full_io(fd, prefix, 2, FALSE))
            break;
        length = (gsize)prefix[0] << 8 | prefix[1];
        if (!length || !full_io(fd, query, length, FALSE) || !(got = resolve(query, length, TRUE, answer, TCP_MAX)))
            break;
        prefix[0] = got >> 8;
        prefix[1] = got & 0xff;
        if (!full_io(fd, prefix, 2, TRUE) || !full_io(fd, answer, got, TRUE))
            break;
    }
    close(fd);
}

static void work(gpointer data, gpointer user_data G_GNUC_UNUSED)
{
    g_autofree Job *job = data;
    g_autofree guint8 *answer = NULL;
    gsize got;

    if (job->tcp_fd >= 0) {
        serve_tcp(job->tcp_fd);
        return;
    }
    /* The upstream keeps to the size the client's EDNS allows, as the query goes on unchanged. */
    answer = g_malloc(TCP_MAX);
    got = resolve(job->query, job->length, FALSE, answer, TCP_MAX);
    if (got)
        sendto(udp_fd, answer, got, 0, (struct sockaddr *)&job->client, job->client_length);
}

static gboolean add_server(const char *text)
{
    struct sockaddr_storage *s = g_new0(struct sockaddr_storage, 1);
    struct sockaddr_in *v4 = (struct sockaddr_in *)s;
    struct sockaddr_in6 *v6 = (struct sockaddr_in6 *)s;

    if (inet_pton(AF_INET, text, &v4->sin_addr) == 1) {
        v4->sin_family = AF_INET;
        v4->sin_port = htons(53);
    } else if (inet_pton(AF_INET6, text, &v6->sin6_addr) == 1) {
        v6->sin6_family = AF_INET6;
        v6->sin6_port = htons(53);
    } else {
        g_free(s);
        return FALSE;
    }
    g_ptr_array_add(servers, s);
    return TRUE;
}

/* The compiled names, mapped read-only; a file that does not check out is not used, and the IP lists decide. */
static void map_names(void)
{
    struct stat st;
    void *data;
    int fd = open(PNV_RESLINK_NAMES, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);

    if (fd < 0 || fstat(fd, &st) != 0 || st.st_size <= 0 ||
        (data = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0)) == MAP_FAILED) {
        g_printerr("cannot map the compiled names: %s\n", g_strerror(errno));
    } else if (!pnv_names_check(data, st.st_size, &names, &names_count)) {
        g_printerr("the compiled names are malformed: not used\n");
        munmap(data, st.st_size);
    }
    if (fd >= 0)
        close(fd);
}

static int connect_link(void)
{
    struct sockaddr_un a = {.sun_family = AF_UNIX};
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);

    g_strlcpy(a.sun_path, PNV_RESLINK_PATH, sizeof a.sun_path);
    if (fd >= 0 && connect(fd, (struct sockaddr *)&a, sizeof a) == 0)
        return fd;
    if (fd >= 0)
        close(fd);
    return -1;
}

int main(int argc, char **argv)
{
    const char *fds = g_getenv("LISTEN_FDS"), *pid = g_getenv("LISTEN_PID");
    struct pollfd sockets[2];
    guint n = 0;
    GThreadPool *udp_pool, *tcp_pool;

    int first = 1;

    if (argc > 1 && g_str_equal(argv[1], "--names")) {
        map_names();
        first++;
    }
    if (argc < first + 2) {
        g_printerr("usage: %s [--names] TUN SERVER...\n", argv[0]);
        return EXIT_FAILURE;
    }
    tun = argv[first];
    servers = g_ptr_array_new_with_free_func(g_free);
    for (int i = first + 1; i < argc; i++)
        if (!add_server(argv[i])) {
            g_printerr("not an IP address: %s\n", argv[i]);
            return EXIT_FAILURE;
        }
    if (!fds || !pid || g_ascii_strtoull(pid, NULL, 10) != (guint64)getpid()) {
        g_printerr("not started by its socket unit\n");
        return EXIT_FAILURE;
    }
    for (int fd = 3; fd < 3 + (int)g_ascii_strtoull(fds, NULL, 10) && n < 2; fd++) {
        int type = 0;
        socklen_t size = sizeof type;
        if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &size) != 0)
            continue;
        if (type == SOCK_DGRAM)
            udp_fd = fd;
        sockets[n++] = (struct pollfd){.fd = fd, .events = POLLIN};
    }
    if (udp_fd < 0) {
        g_printerr("no UDP socket from the socket unit\n");
        return EXIT_FAILURE;
    }
    /* Root's side is up before the units start; a short wait covers a restart racing it. */
    for (guint t = 0; (link_fd = connect_link()) < 0; t += 100) {
        if (t >= 2000) {
            g_printerr("cannot reach root at %s: %s\n", PNV_RESLINK_PATH, g_strerror(errno));
            return EXIT_FAILURE;
        }
        g_usleep(100 * 1000);
    }
    /* TCP clients hold a worker while their connection lasts: they have their own. */
    udp_pool = g_thread_pool_new(work, NULL, UDP_WORKERS, FALSE, NULL);
    tcp_pool = g_thread_pool_new(work, NULL, TCP_WORKERS, FALSE, NULL);
    for (;;) {
        if (poll(sockets, n, -1) < 0) {
            if (errno == EINTR)
                continue;
            g_printerr("poll: %s\n", g_strerror(errno));
            return EXIT_FAILURE;
        }
        for (guint i = 0; i < n; i++) {
            Job *job;
            if (!(sockets[i].revents & POLLIN))
                continue;
            job = g_new0(Job, 1);
            job->tcp_fd = -1;
            if (sockets[i].fd == udp_fd) {
                ssize_t got;
                job->client_length = sizeof job->client;
                got = recvfrom(udp_fd, job->query, sizeof job->query, MSG_DONTWAIT, (struct sockaddr *)&job->client,
                               &job->client_length);
                if (got <= 0) {
                    g_free(job);
                    continue;
                }
                job->length = got;
            } else if ((job->tcp_fd = accept4(sockets[i].fd, NULL, NULL, SOCK_CLOEXEC)) < 0) {
                g_free(job);
                continue;
            }
            g_thread_pool_push(job->tcp_fd >= 0 ? tcp_pool : udp_pool, job, NULL);
        }
    }
}
