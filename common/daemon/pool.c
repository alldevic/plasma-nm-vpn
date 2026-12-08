/* SPDX-License-Identifier: MIT */
/* The TUN subnets (design.md, "TUN addressing", "IPv6 inside the tunnel"): a free /30 from the IPv4 pool and a
 * free ULA /64 from the IPv6 one, each chosen under one lock and reserved per UUID in its run directory, so that two
 * daemons connecting at once never pick the same one. */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/rtnetlink.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <net/if.h>
#include <string.h>
#include <unistd.h>

#include "pnv-daemon.h"

#define DEFAULT_POOL "198.18.0.0/15"
/* The application ID for the ULA Global ID: the machine ID never shows, and other programs derive other IDs. */
static const guint8 ula_app_id[16] = {0xb4, 0x02, 0x59, 0xf0, 0x6d, 0xfb, 0x6b, 0x01,
                                      0xb4, 0x35, 0xe7, 0xb2, 0x6d, 0xd6, 0xb4, 0x1f};
/* Candidates tried at most: a whole /48. */
#define POOL6_SEARCH 65536

static gboolean overlaps(guint32 a, guint pa, guint32 b, guint pb)
{
    guint p = MIN(pa, pb);
    guint32 mask = p ? ~0u << (32 - p) : 0;
    return ((a ^ b) & mask) == 0;
}

static gboolean overlaps6(const guint8 *a, guint pa, const guint8 *b, guint pb)
{
    guint p = MIN(pa, pb), whole = p / 8;
    guint8 mask = 0xff << (8 - p % 8);
    return memcmp(a, b, whole) == 0 && (p % 8 == 0 || ((a[whole] ^ b[whole]) & mask) == 0);
}

/* Addresses and route destinations of a family on the machine (all tables), as PnvCidr4 or PnvCidr6. */
static void dump(GArray *used, int type, int family)
{
    struct {
        struct nlmsghdr nh;
        struct rtmsg rt;
    } req = {
        .nh = {.nlmsg_len = sizeof req, .nlmsg_type = type, .nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP},
        .rt = {.rtm_family = family, .rtm_table = RT_TABLE_UNSPEC},
    };
    char buf[32768];
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    gboolean done = FALSE;

    if (fd < 0 || send(fd, &req, sizeof req, 0) < 0)
        goto out;
    while (!done) {
        ssize_t n = recv(fd, buf, sizeof buf, 0);
        if (n <= 0)
            break;
        for (struct nlmsghdr *nh = (struct nlmsghdr *)buf; NLMSG_OK(nh, (size_t)n); nh = NLMSG_NEXT(nh, n)) {
            struct rtattr *a;
            int len;
            guint prefix;

            if (nh->nlmsg_type == NLMSG_DONE || nh->nlmsg_type == NLMSG_ERROR) {
                done = TRUE;
                break;
            }
            if (type == RTM_GETADDR) {
                struct ifaddrmsg *ifa = NLMSG_DATA(nh);
                if (ifa->ifa_family != family)
                    continue;
                a = IFA_RTA(ifa);
                len = IFA_PAYLOAD(nh);
                prefix = ifa->ifa_prefixlen;
            } else {
                struct rtmsg *rt = NLMSG_DATA(nh);
                if (rt->rtm_family != family)
                    continue;
                a = RTM_RTA(rt);
                len = RTM_PAYLOAD(nh);
                prefix = rt->rtm_dst_len;
                if (prefix == 0)
                    continue; /* a default route overlaps everything and says nothing */
            }
            for (; RTA_OK(a, len); a = RTA_NEXT(a, len)) {
                /* IPv6 addresses come as IFA_ADDRESS only. */
                gboolean address = type == RTM_GETADDR && (family == AF_INET ? a->rta_type == IFA_LOCAL
                                                                             : a->rta_type == IFA_ADDRESS);
                if (!address && !(type == RTM_GETROUTE && a->rta_type == RTA_DST))
                    continue;
                if (family == AF_INET) {
                    PnvCidr4 c = {ntohl(*(guint32 *)RTA_DATA(a)), prefix};
                    g_array_append_val(used, c);
                } else {
                    PnvCidr6 c = {.prefix = prefix};
                    memcpy(c.address, RTA_DATA(a), 16);
                    g_array_append_val(used, c);
                }
            }
        }
    }
out:
    if (fd >= 0)
        close(fd);
}

static PnvCidr4 pool(void)
{
    g_autoptr(GKeyFile) conf = g_key_file_new();
    g_autofree char *value = NULL;
    g_autoptr(GArray) list = NULL;
    PnvCidr4 fallback;

    pnv_parse_cidr4_list("pool", DEFAULT_POOL, 1, &list, NULL);
    fallback = g_array_index(list, PnvCidr4, 0);
    g_clear_pointer(&list, g_array_unref);
    if (!g_key_file_load_from_file(conf, PNV_CONF, G_KEY_FILE_NONE, NULL) ||
        !(value = g_key_file_get_string(conf, "tun", "pool", NULL)))
        return fallback;
    if (!pnv_parse_cidr4_list("pool", value, 1, &list, NULL) || list->len != 1 ||
        g_array_index(list, PnvCidr4, 0).prefix > 30) {
        g_warning("%s: [tun] pool=%s is not one IPv4 subnet of /30 or larger; using %s", PNV_CONF, value, DEFAULT_POOL);
        return fallback;
    }
    return g_array_index(list, PnvCidr4, 0);
}

static gboolean read_reservation(const char *path, PnvCidr4 *out)
{
    g_autofree char *text = NULL;
    g_autoptr(GArray) list = NULL;

    if (!g_file_get_contents(path, &text, NULL, NULL) ||
        !pnv_parse_cidr4_list("subnet", g_strstrip(text), 1, &list, NULL) || list->len != 1)
        return FALSE;
    *out = g_array_index(list, PnvCidr4, 0);
    return TRUE;
}

/* The reservations in the run directories' subnet files (a session's main TUN, and its forced TUN from 0.5.0),
 * but the file being reserved: an earlier start's reservation is taken again or replaced. */
static void reserved(GArray *used, const char *uuid, const char *file)
{
    static const char *const files[] = {"subnet", "subnet-forced", NULL};
    g_autoptr(GDir) dir = g_dir_open(PNV_RUN_DIR, 0, NULL);
    const char *name;

    while (dir && (name = g_dir_read_name(dir))) {
        if (!pnv_uuid_valid(name))
            continue;
        for (const char *const *f = files; *f; f++) {
            g_autofree char *path = g_build_filename(PNV_RUN_DIR, name, *f, NULL);
            PnvCidr4 c;
            if (!(g_str_equal(name, uuid) && g_str_equal(*f, file)) && read_reservation(path, &c))
                g_array_append_val(used, c);
        }
    }
}

gboolean pnv_pool_reserve(const char *uuid, const char *run_dir, guint32 *network, GError **error)
{
    return pnv_pool_reserve_as(uuid, run_dir, "subnet", network, error);
}

gboolean pnv_pool_reserve_as(const char *uuid, const char *run_dir, const char *file, guint32 *network,
                             GError **error)
{
    g_autofree char *lock_path = g_build_filename(PNV_RUN_DIR, "pool.lock", NULL);
    g_autofree char *path = g_build_filename(run_dir, file, NULL);
    g_autoptr(GArray) used = g_array_new(FALSE, FALSE, sizeof(PnvCidr4));
    PnvCidr4 p = pool();
    guint32 count = 1u << (30 - p.prefix), start = g_str_hash(uuid) % count;
    int lock = open(lock_path, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    gboolean found = FALSE;

    if (lock < 0 || flock(lock, LOCK_EX) != 0) {
        g_set_error(error, G_IO_ERROR, g_io_error_from_errno(errno), "cannot lock %s: %s", lock_path,
                    g_strerror(errno));
        if (lock >= 0)
            close(lock);
        return FALSE;
    }
    dump(used, RTM_GETADDR, AF_INET);
    dump(used, RTM_GETROUTE, AF_INET);
    reserved(used, uuid, file);
    for (guint32 i = 0; i < count && !found; i++) {
        guint32 candidate = (p.address & (p.prefix ? ~0u << (32 - p.prefix) : 0)) + ((start + i) % count) * 4;
        found = TRUE;
        for (guint j = 0; j < used->len && found; j++) {
            PnvCidr4 *u = &g_array_index(used, PnvCidr4, j);
            found = !overlaps(candidate, 30, u->address, u->prefix);
        }
        if (found)
            *network = candidate;
    }
    if (found) {
        g_autofree char *text = g_strdup_printf("%u.%u.%u.%u/30\n", *network >> 24, *network >> 16 & 0xff,
                                                *network >> 8 & 0xff, *network & 0xff);
        found = g_file_set_contents_full(path, text, -1, G_FILE_SET_CONTENTS_CONSISTENT, 0600, error);
    } else {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_NO_SPACE, "no free /30 left in the TUN pool");
    }
    close(lock);
    return found;
}

gboolean pnv_ula_global_id(const char *machine_id, guint8 out[5])
{
    g_autoptr(GHmac) hmac = NULL;
    guint8 key[16], digest[32];
    gsize length = sizeof digest;

    if (!machine_id || strlen(machine_id) != 32)
        return FALSE;
    for (guint i = 0; i < 16; i++) {
        int hi = g_ascii_xdigit_value(machine_id[2 * i]), lo = g_ascii_xdigit_value(machine_id[2 * i + 1]);
        if (hi < 0 || lo < 0)
            return FALSE;
        key[i] = hi << 4 | lo;
    }
    /* As sd_id128_get_machine_app_specific(): HMAC-SHA256 of the application ID, keyed with the machine ID. */
    hmac = g_hmac_new(G_CHECKSUM_SHA256, key, sizeof key);
    g_hmac_update(hmac, ula_app_id, sizeof ula_app_id);
    g_hmac_get_digest(hmac, digest, &length);
    memcpy(out, digest, 5);
    return TRUE;
}

gboolean pnv_pool6_parse(const char *value, PnvCidr6 *out)
{
    g_autoptr(GArray) v4 = NULL, v6 = NULL;

    if (!pnv_parse_cidr_list("pool6", value, 1, &v4, &v6, NULL) || !v6 || v6->len != 1)
        return FALSE;
    *out = g_array_index(v6, PnvCidr6, 0);
    return out->prefix >= 32 && out->prefix <= 64;
}

/* The ULA /48 of the machine, or the [tun] pool6 override. */
static gboolean pool6(PnvCidr6 *out, GError **error)
{
    g_autoptr(GKeyFile) conf = g_key_file_new();
    g_autofree char *value = NULL, *machine_id = NULL;
    guint8 gid[5];

    if (g_key_file_load_from_file(conf, PNV_CONF, G_KEY_FILE_NONE, NULL) &&
        (value = g_key_file_get_string(conf, "tun", "pool6", NULL))) {
        if (pnv_pool6_parse(value, out))
            return TRUE;
        g_warning("%s: [tun] pool6=%s is not one IPv6 prefix from /32 to /64; using the machine's ULA prefix",
                  PNV_CONF, value);
    }
    if (!g_file_get_contents("/etc/machine-id", &machine_id, NULL, NULL) ||
        !pnv_ula_global_id(g_strstrip(machine_id), gid)) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_FAILED, "no machine ID in /etc/machine-id for the ULA prefix");
        return FALSE;
    }
    *out = (PnvCidr6){{0xfd, gid[0], gid[1], gid[2], gid[3], gid[4]}, 48};
    return TRUE;
}

gboolean pnv_pool6_pick(const PnvCidr6 *pool, guint32 start, const GArray *used, PnvCidr6 *out)
{
    guint64 count = G_GUINT64_CONSTANT(1) << (64 - pool->prefix);

    for (guint64 i = 0; i < MIN(count, POOL6_SEARCH); i++) {
        guint64 n = (start + i) % count;
        PnvCidr6 c = {.prefix = 64};
        gboolean free = TRUE;

        memcpy(c.address, pool->address, 8);
        for (guint bit = pool->prefix; bit < 64; bit++)
            c.address[bit / 8] &= ~(0x80 >> bit % 8);
        for (guint b = 0; b < 8; b++)
            c.address[7 - b] |= (n >> (8 * b)) & 0xff;
        for (guint j = 0; j < used->len && free; j++) {
            const PnvCidr6 *u = &g_array_index(used, PnvCidr6, j);
            free = !overlaps6(c.address, 64, u->address, u->prefix);
        }
        if (free) {
            *out = c;
            return TRUE;
        }
    }
    return FALSE;
}

void pnv_pool6_reserved(const char *root, const char *uuid, GArray *used)
{
    g_autoptr(GDir) dir = g_dir_open(root, 0, NULL);
    const char *name;

    while (dir && (name = g_dir_read_name(dir))) {
        g_autofree char *path = g_build_filename(root, name, "subnet6", NULL);
        g_autofree char *text = NULL;
        PnvCidr6 c;
        if (pnv_uuid_valid(name) && !g_str_equal(name, uuid) && g_file_get_contents(path, &text, NULL, NULL) &&
            pnv_pool6_parse(g_strstrip(text), &c))
            g_array_append_val(used, c);
    }
}

gboolean pnv_pool6_reserve(const char *uuid, const char *run_dir, PnvCidr6 *network, GError **error)
{
    g_autofree char *lock_path = g_build_filename(PNV_RUN_DIR, "pool.lock", NULL);
    g_autofree char *path = g_build_filename(run_dir, "subnet6", NULL);
    g_autoptr(GArray) used = g_array_new(FALSE, FALSE, sizeof(PnvCidr6));
    PnvCidr6 p;
    int lock;
    gboolean found;

    if (!pool6(&p, error))
        return FALSE;
    lock = open(lock_path, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (lock < 0 || flock(lock, LOCK_EX) != 0) {
        g_set_error(error, G_IO_ERROR, g_io_error_from_errno(errno), "cannot lock %s: %s", lock_path,
                    g_strerror(errno));
        if (lock >= 0)
            close(lock);
        return FALSE;
    }
    dump(used, RTM_GETADDR, AF_INET6);
    dump(used, RTM_GETROUTE, AF_INET6);
    pnv_pool6_reserved(PNV_RUN_DIR, uuid, used);
    found = pnv_pool6_pick(&p, g_str_hash(uuid), used, network);
    if (found) {
        char text[INET6_ADDRSTRLEN];
        g_autofree char *line = g_strdup_printf("%s/64\n", inet_ntop(AF_INET6, network->address, text, sizeof text));
        found = g_file_set_contents_full(path, line, -1, G_FILE_SET_CONTENTS_CONSISTENT, 0600, error);
    } else {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_NO_SPACE, "no free /64 left in the IPv6 TUN pool");
    }
    close(lock);
    return found;
}

/* The interface of the best IPv4 default route in the main table, not one of our tunnels: the parent the daemon
 * picks itself when NM leaves the VPN without one (5.5). */
char *pnv_default_route_device(void)
{
    struct {
        struct nlmsghdr nh;
        struct rtmsg rt;
    } req = {
        .nh = {.nlmsg_len = sizeof req, .nlmsg_type = RTM_GETROUTE, .nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP},
        .rt = {.rtm_family = AF_INET},
    };
    char buf[32768], name[IF_NAMESIZE] = "";
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    guint32 best = G_MAXUINT32;
    gboolean done = FALSE;

    if (fd < 0 || send(fd, &req, sizeof req, 0) < 0)
        goto out;
    while (!done) {
        ssize_t n = recv(fd, buf, sizeof buf, 0);
        if (n <= 0)
            break;
        for (struct nlmsghdr *nh = (struct nlmsghdr *)buf; NLMSG_OK(nh, (size_t)n); nh = NLMSG_NEXT(nh, n)) {
            struct rtmsg *rt = NLMSG_DATA(nh);
            int len = RTM_PAYLOAD(nh), oif = 0;
            guint32 metric = 0;
            char ifname[IF_NAMESIZE];

            if (nh->nlmsg_type == NLMSG_DONE || nh->nlmsg_type == NLMSG_ERROR) {
                done = TRUE;
                break;
            }
            if (rt->rtm_dst_len != 0 || rt->rtm_table != RT_TABLE_MAIN || rt->rtm_type != RTN_UNICAST)
                continue;
            for (struct rtattr *a = RTM_RTA(rt); RTA_OK(a, len); a = RTA_NEXT(a, len)) {
                if (a->rta_type == RTA_OIF)
                    oif = *(int *)RTA_DATA(a);
                else if (a->rta_type == RTA_PRIORITY)
                    metric = *(guint32 *)RTA_DATA(a);
            }
            if (oif && if_indextoname(oif, ifname) && !g_str_has_prefix(ifname, "pnv-") && metric < best) {
                best = metric;
                g_strlcpy(name, ifname, sizeof name);
            }
        }
    }
out:
    if (fd >= 0)
        close(fd);
    return *name ? g_strdup(name) : NULL;
}
