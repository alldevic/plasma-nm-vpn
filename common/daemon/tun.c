/* SPDX-License-Identifier: MIT */
/* The persistent TUN pnv-<8 characters of the UUID>: owned by the daemon, attached to by the core (0.4). It has no
 * owner, so that only CAP_NET_ADMIN holders attach: each core runs as its own user (8.10). */
#include <fcntl.h>
#include <linux/fib_rules.h>
#include <linux/if_tun.h>
#include <linux/rtnetlink.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include "pnv-daemon.h"

void pnv_tun_name(const char *uuid, char name[IFNAMSIZ])
{
    g_snprintf(name, IFNAMSIZ, "pnv-%.8s", uuid);
}

/* The forced TUN (11.9): a pnv-* name, which the guard and the kill switch pass as the tunnel. */
void pnv_tun_forced_name(const char *uuid, char name[IFNAMSIZ])
{
    g_snprintf(name, IFNAMSIZ, "pnv-%.8sf", uuid);
}

gboolean pnv_tun_exists(const char *name)
{
    return if_nametoindex(name) != 0;
}

gboolean pnv_tun_create(const char *name, guint mtu, GError **error)
{
    struct ifreq ifr = {.ifr_flags = IFF_TUN | IFF_NO_PI};
    int fd, s = -1;
    gboolean ok;

    fd = open("/dev/net/tun", O_RDWR | O_CLOEXEC);
    g_strlcpy(ifr.ifr_name, name, IFNAMSIZ);
    ok = fd >= 0 && ioctl(fd, TUNSETIFF, &ifr) == 0 && ioctl(fd, TUNSETPERSIST, 1) == 0;
    if (ok && mtu) {
        s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        ifr.ifr_mtu = mtu;
        ok = s >= 0 && ioctl(s, SIOCSIFMTU, &ifr) == 0;
    }
    if (!ok)
        g_set_error(error, G_IO_ERROR, g_io_error_from_errno(errno), "cannot create %s: %s", name, g_strerror(errno));
    if (s >= 0)
        close(s);
    if (fd >= 0)
        close(fd);
    if (!ok)
        pnv_tun_delete(name);
    return ok;
}

void pnv_tun_delete(const char *name)
{
    struct ifreq ifr = {.ifr_flags = IFF_TUN | IFF_NO_PI};
    int fd;

    if (!pnv_tun_exists(name) || (fd = open("/dev/net/tun", O_RDWR | O_CLOEXEC)) < 0)
        return;
    g_strlcpy(ifr.ifr_name, name, IFNAMSIZ);
    if (ioctl(fd, TUNSETIFF, &ifr) == 0)
        ioctl(fd, TUNSETPERSIST, 0);
    close(fd);
}

/* IFLA_CARRIER via RTM_GETLINK: 1 once the core has the TUN open, whether the link is up or not; -1 if the
 * interface is gone. Polled: no RTM_NEWLINK arrives for it while the interface is down (0.4). */
int pnv_tun_carrier(const char *name)
{
    struct {
        struct nlmsghdr nh;
        struct ifinfomsg ifi;
    } req = {
        .nh = {.nlmsg_len = sizeof req, .nlmsg_type = RTM_GETLINK, .nlmsg_flags = NLM_F_REQUEST},
        .ifi = {.ifi_family = AF_UNSPEC, .ifi_index = (int)if_nametoindex(name)},
    };
    char buf[8192];
    int fd, carrier = -1;
    ssize_t n;

    if (!req.ifi.ifi_index || (fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE)) < 0)
        return -1;
    if (send(fd, &req, sizeof req, 0) > 0 && (n = recv(fd, buf, sizeof buf, 0)) > 0) {
        struct nlmsghdr *nh = (struct nlmsghdr *)buf;
        if (NLMSG_OK(nh, (size_t)n) && nh->nlmsg_type == RTM_NEWLINK) {
            int len = IFLA_PAYLOAD(nh);
            for (struct rtattr *a = IFLA_RTA(NLMSG_DATA(nh)); RTA_OK(a, len); a = RTA_NEXT(a, len))
                if (a->rta_type == IFLA_CARRIER)
                    carrier = *(unsigned char *)RTA_DATA(a);
        }
    }
    close(fd);
    return carrier;
}

/* Every reply to a dump request, as GBytes of whole messages. */
static GPtrArray *dump(int fd, int type, int family, gsize header)
{
    struct {
        struct nlmsghdr nh;
        struct rtmsg rt; /* struct fib_rule_hdr has the same size and the family first */
    } req = {
        .nh = {.nlmsg_len = NLMSG_LENGTH(header), .nlmsg_type = type, .nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP},
        .rt = {.rtm_family = family},
    };
    GPtrArray *out = g_ptr_array_new_with_free_func((GDestroyNotify)g_bytes_unref);
    char buf[32768];
    gboolean done = FALSE;

    if (send(fd, &req, req.nh.nlmsg_len, 0) < 0)
        return out;
    while (!done) {
        ssize_t n = recv(fd, buf, sizeof buf, 0);
        if (n <= 0)
            break;
        for (struct nlmsghdr *nh = (struct nlmsghdr *)buf; NLMSG_OK(nh, (size_t)n); nh = NLMSG_NEXT(nh, n)) {
            if (nh->nlmsg_type == NLMSG_DONE || nh->nlmsg_type == NLMSG_ERROR) {
                done = TRUE;
                break;
            }
            g_ptr_array_add(out, g_bytes_new(nh, nh->nlmsg_len));
        }
    }
    return out;
}

/* Sends a dumped message back as a delete and waits for the acknowledgement. */
static void delete(int fd, GBytes *message, int type)
{
    g_autofree struct nlmsghdr *nh = g_memdup2(g_bytes_get_data(message, NULL), g_bytes_get_size(message));
    char ack[1024];

    nh->nlmsg_type = type;
    nh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    if (send(fd, nh, nh->nlmsg_len, 0) > 0)
        recv(fd, ack, sizeof ack, 0);
}

void pnv_tun_flush_rules(const char *name)
{
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    guint ifindex = if_nametoindex(name);
    g_autoptr(GPtrArray) rules = NULL, routes = NULL;
    g_autoptr(GArray) tables = g_array_new(FALSE, FALSE, sizeof(guint32));

    if (fd < 0)
        return;
    rules = dump(fd, RTM_GETRULE, AF_INET6, sizeof(struct fib_rule_hdr));
    for (guint i = 0; i < rules->len; i++) {
        const struct nlmsghdr *nh = g_bytes_get_data(rules->pdata[i], NULL);
        const struct fib_rule_hdr *frh = NLMSG_DATA(nh);
        int len = nh->nlmsg_len - NLMSG_LENGTH(sizeof *frh);
        guint32 table = frh->table;
        gboolean ours = FALSE;

        for (const struct rtattr *a = (const struct rtattr *)((const char *)frh + NLMSG_ALIGN(sizeof *frh));
             RTA_OK(a, len); a = RTA_NEXT(a, len)) {
            if (a->rta_type == FRA_OIFNAME)
                ours = strncmp(RTA_DATA(a), name, RTA_PAYLOAD(a)) == 0;
            else if (a->rta_type == FRA_TABLE)
                table = *(const guint32 *)RTA_DATA(a);
        }
        if (!ours)
            continue;
        delete(fd, rules->pdata[i], RTM_DELRULE);
        g_array_append_val(tables, table);
    }
    /* The routes in those tables go with the TUN; while it stays (a core restart), only those through it. */
    if (ifindex && tables->len)
        routes = dump(fd, RTM_GETROUTE, AF_INET6, sizeof(struct rtmsg));
    for (guint i = 0; routes && i < routes->len; i++) {
        const struct nlmsghdr *nh = g_bytes_get_data(routes->pdata[i], NULL);
        const struct rtmsg *rt = NLMSG_DATA(nh);
        int len = RTM_PAYLOAD(nh);
        guint32 table = rt->rtm_table, oif = 0;
        gboolean listed = FALSE;

        for (const struct rtattr *a = RTM_RTA(rt); RTA_OK(a, len); a = RTA_NEXT(a, len)) {
            if (a->rta_type == RTA_TABLE)
                table = *(const guint32 *)RTA_DATA(a);
            else if (a->rta_type == RTA_OIF)
                oif = *(const guint32 *)RTA_DATA(a);
        }
        for (guint j = 0; j < tables->len && !listed; j++)
            listed = g_array_index(tables, guint32, j) == table;
        if (listed && oif == ifindex && table != RT_TABLE_MAIN && table != RT_TABLE_LOCAL)
            delete(fd, routes->pdata[i], RTM_DELROUTE);
    }
    close(fd);
}
