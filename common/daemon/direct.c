/* SPDX-License-Identifier: MIT */
/* AmneziaWG's direct path (9.7, 9.14): the tunnel carries the default route, and packets the mode sends direct are
 * marked by the session's chains (rt-<uuid> for the host, rtp-<uuid> for forwarded traffic) from its interval sets.
 * The mark's ip rules lead first to the main table without its default routes (local networks and more specific
 * routes stay as they are), then to the session's table, which holds the parent's default route. The session's
 * nat-<uuid> masquerades marked packets on the parent, as the reroute keeps the tunnel's source address. Each session
 * has its own slot: the mark 0x50ss0000, the table 0x5000 + ss, the rule priorities 100 + 2 ss and the one after. The
 * shared exemption "pnv-direct-1" (any slot's mark: DNS rejected, the rest passes) heads every guard and block
 * chain. All of it is session state, removed on every session end, --daemon-gone and orphans included: marking left
 * behind would pass the shared exemption through the profile's own block. */
#include <errno.h>
#include <fcntl.h>
#include <glib-unix.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netfilter/nfnetlink_conntrack.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <nftables/libnftables.h>
#include <sys/file.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "pnv-lists.h"
#include "pnv-reslink.h"
#include "session.h"

#define IP "/usr/sbin/ip"
#define SLOTS 64
#define MARK(slot) (0x50000000u | (guint32)(slot) << 16)
/* The conntrack mark of a flow pinned to the tunnel by a proxied element (10.15): outside 0x50000000, which the
 * guard exempts. */
#define TUNNEL_MARK(slot) (0x51000000u | (guint32)(slot) << 16)

static void conntrack_flush_masked(guint32 mark, guint32 mask);
#define conntrack_flush(mark) conntrack_flush_masked(mark, 0xffff0000u)
static void lists_remove(const char *uuid, guint slot);
#define TABLE(slot) (0x5000u + (slot))
/* Applications forced through the tunnel (11.9): their mark, outside 0x50000000, which the guard exempts; its table
 * leads to the forced TUN, then nowhere; its rules after the slots' direct ones. */
#define FORCED_MARK(slot) (0x52000000u | (guint32)(slot) << 16)
#define FORCED_TABLE(slot) (0x5200u + (slot))
#define FORCED_PRIORITY(slot) (300u + 2u * (slot))
/* Answers to the local network (0.8.0): outside 0x50000000 too, as the guard and the block let them through by their
 * destination; the table holds the parent's default route. */
#define LAN_MARK(slot) (0x53000000u | (guint32)(slot) << 16)
#define LAN_TABLE(slot) (0x5300u + (slot))
#define LAN_PRIORITY(slot) (500u + 2u * (slot))
/* Private networks past the tunnel (private-direct, 0.8.0): by destination, unmarked. */
#define PRIVATE_TABLE(slot) (0x5400u + (slot))
#define PRIVATE_PRIORITY(slot) (700u + 2u * (slot))
/* A local network's rules share the first priority: deleted one at a time. */
#define LOCAL_RULES_MAX 16
/* The forced tag (11.11): a bit of the mark's low 16, which the direct marking keeps and every ip rule of ours masks
 * off, and the same bit of the flow's ct mark, for the packets the kernel sends on its own socket. */
#define FORCED_TAG 0x100u
#define PRIORITY(slot) (100u + 2u * (slot))
#define PRIVATE4 "{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 }"
#define PRIVATE6 "fc00::/7"
#define CAPS PNV_SHARE_DIR "/lists.conf"
#define CHUNK 2000

/* Exempts every slot's mark: the chains need no update when a session takes a slot. */
#define DIRECT_MATCH "meta mark and 0xff000000 == 0x50000000"
#define DIRECT_RULES(chain)                                                                                            \
    "insert rule inet plasma_nm_vpn " chain " " DIRECT_MATCH " return comment \"pnv-direct-1\"\n"                     \
    "insert rule inet plasma_nm_vpn " chain " " DIRECT_MATCH " tcp dport { 53, 853 } counter reject with tcp reset "   \
    "comment \"pnv-direct-1\"\n"                                                                                       \
    "insert rule inet plasma_nm_vpn " chain " " DIRECT_MATCH " udp dport { 53, 853 } counter reject "                  \
    "comment \"pnv-direct-1\"\n"

static char *set_name(const char *kind, const char *uuid)
{
    return g_strdelimit(g_strdup_printf("%s_%s", kind, uuid), "-", '_');
}

/* A batch of one family ("-4", "-6"): ip takes no options on the batch's lines. */
static gboolean run_ip(const char *family, const char *batch, GError **error)
{
    g_autoptr(GSubprocess) ip = g_subprocess_new(G_SUBPROCESS_FLAGS_STDIN_PIPE | G_SUBPROCESS_FLAGS_STDOUT_SILENCE |
                                                     G_SUBPROCESS_FLAGS_STDERR_PIPE,
                                                 error, IP, family, "-force", "-batch", "-", NULL);
    g_autofree char *err = NULL;

    if (!ip || !g_subprocess_communicate_utf8(ip, batch, NULL, NULL, &err, error))
        return FALSE;
    if (!g_subprocess_get_successful(ip)) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_FAILED, "ip: %s", err ? g_strstrip(err) : "failed");
        return FALSE;
    }
    return TRUE;
}

/* The slot this run directory holds, or 0. */
static guint slot_of(const char *run_dir)
{
    g_autofree char *value = pnv_state_get_string(run_dir, "direct-slot");
    guint64 slot = value ? g_ascii_strtoull(value, NULL, 10) : 0;
    return slot < SLOTS ? slot : 0;
}

/* The lowest slot no other run directory holds, under a lock against a daemon starting at the same time. */
static guint reserve_slot(PnvSession *s)
{
    gboolean used[SLOTS] = {TRUE};
    g_autoptr(GDir) dir = NULL;
    const char *name;
    guint slot = slot_of(s->run_dir);
    int lock;

    if (slot)
        return slot;
    lock = open(PNV_RUN_DIR "/direct.lock", O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (lock < 0 || flock(lock, LOCK_EX) != 0) {
        if (lock >= 0)
            close(lock);
        return 0;
    }
    dir = g_dir_open(PNV_RUN_DIR, 0, NULL);
    while (dir && (name = g_dir_read_name(dir))) {
        g_autofree char *run = NULL;
        if (!pnv_uuid_valid(name) || g_str_equal(name, s->uuid))
            continue;
        run = pnv_run_dir(name);
        used[slot_of(run)] = TRUE;
    }
    for (slot = 1; slot < SLOTS && used[slot]; slot++)
        ;
    if (slot < SLOTS) {
        g_autofree char *text = g_strdup_printf("%u", slot);
        pnv_state_set_string(s->run_dir, "direct-slot", text);
    } else {
        slot = 0;
    }
    close(lock);
    return slot;
}

static void add_elements4(GString *script, const char *set, const GArray *v4)
{
    char text[INET_ADDRSTRLEN];

    for (guint i = 0; v4 && i < v4->len; i++) {
        const PnvCidr4 *c = &g_array_index(v4, PnvCidr4, i);
        guint32 a = htonl(c->address);
        if (i % CHUNK == 0)
            g_string_append_printf(script, "%sadd element inet plasma_nm_vpn %s { ", i ? " }\n" : "", set);
        else
            g_string_append(script, ", ");
        g_string_append_printf(script, "%s/%u", inet_ntop(AF_INET, &a, text, sizeof text), c->prefix);
    }
    if (v4 && v4->len)
        g_string_append(script, " }\n");
}

static void add_elements6(GString *script, const char *set, const GArray *v6)
{
    char text[INET6_ADDRSTRLEN];

    for (guint i = 0; v6 && i < v6->len; i++) {
        const PnvCidr6 *c = &g_array_index(v6, PnvCidr6, i);
        if (i % CHUNK == 0)
            g_string_append_printf(script, "%sadd element inet plasma_nm_vpn %s { ", i ? " }\n" : "", set);
        else
            g_string_append(script, ", ");
        g_string_append_printf(script, "%s/%u", inet_ntop(AF_INET6, c->address, text, sizeof text), c->prefix);
    }
    if (v6 && v6->len)
        g_string_append(script, " }\n");
}

/* The sets in one transaction with whatever else the script holds: replaced as a whole, traffic keeps flowing. */
static void write_sets(GString *script, PnvSession *s, const GArray *list4, const GArray *list6)
{
    gboolean except_ru = g_str_equal(s->profile->routing, "except-ru");
    const char *const kinds[] = {"direct4", "proxied4", "direct6", "proxied6"};
    g_autoptr(GArray) doh4 = NULL, doh6 = NULL;

    pnv_doh_prefixes(&doh4, &doh6);

    for (guint k = 0; k < G_N_ELEMENTS(kinds); k++) {
        g_autofree char *set = set_name(kinds[k], s->uuid);
        g_string_append_printf(script, "add set inet plasma_nm_vpn %s { type %s; flags interval; auto-merge; }\n"
                                       "flush set inet plasma_nm_vpn %s\n",
                               set, k < 2 ? "ipv4_addr" : "ipv6_addr", set);
        if (k == 0)
            add_elements4(script, set, s->profile->direct4);
        else if (k == 1)
            add_elements4(script, set, s->profile->proxied4);
        else if (k == 2)
            add_elements6(script, set, s->profile->direct6);
        else
            add_elements6(script, set, s->profile->proxied6);
        /* A browser's own resolver never goes direct (10.27). */
        if (k == 1)
            add_elements4(script, set, doh4);
        if (k == 3)
            add_elements6(script, set, doh6);
        /* The list: direct in "all except Russian sites", through the tunnel in "only blocked sites". */
        if ((k == 0 && except_ru) || (k == 1 && !except_ru))
            add_elements4(script, set, list4);
        if ((k == 2 && except_ru) || (k == 3 && !except_ru))
            add_elements6(script, set, list6);
    }
}

/* The sets the session resolver fills (10.15), emptied with each core start; a list's reload keeps them. */
static void timeout_sets(GString *script, PnvSession *s)
{
    for (const char *const *k = (const char *const[]){"dd4", "dp4", "dd6", "dp6", NULL}; *k; k++) {
        g_autofree char *set = set_name(*k, s->uuid);
        g_string_append_printf(script,
                               "add set inet plasma_nm_vpn %1$s { type %2$s; flags timeout; size %3$u; }\n"
                               "flush set inet plasma_nm_vpn %1$s\n",
                               set, (*k)[2] == '4' ? "ipv4_addr" : "ipv6_addr", PNV_DNS_SET_CAP);
    }
}

/* The marking of one chain: DNS and local destinations never; then proxied before direct; in "only blocked sites"
 * the rest of the family direct. IPv6 only in a session that carries it: otherwise the guard rejects it. */
/* The elements the session resolver's answers add (10.15): proxied before direct, each pinning its flow with a
 * conntrack mark, and before the IP lists' sets. A flow that hit no element is never pinned. */
static void dns_filled(GString *script, PnvSession *s, const char *chain, guint family, guint32 mark,
                       guint32 tunnel_mark, const char *set)
{
    g_autofree char *dd = g_strdup_printf("dd%u", family), *dp = g_strdup_printf("dp%u", family);
    g_autofree char *direct = set_name(dd, s->uuid), *proxied = set_name(dp, s->uuid);
    const char *daddr = family == 4 ? "ip daddr" : "ip6 daddr";

    g_string_append_printf(script,
                           "add rule inet plasma_nm_vpn %1$s %2$s @%3$s ct mark set ct mark and 0x0000ffff or 0x%4$08x "
                           "return\n"
                           "add rule inet plasma_nm_vpn %1$s %2$s @%5$s ct mark set ct mark and 0x0000ffff or 0x%6$08x "
                           "%7$s return\n",
                           chain, daddr, proxied, tunnel_mark, direct, mark, set);
}

/* Applications forced through the tunnel (11.9, 11.11, 11.13). Every route chain of ours, forced or not, starts by
 * jumping to the shared chain fx-all, which holds for each forced session a jump of its owner's sockets to its
 * predicate fx-<uuid>, and the same verdict for the packets of its tagged flows (the kernel's own): so another
 * session's lists or pins never mark an application one session forces. The predicate returns for a unit the
 * watcher classified as not forced (apps.c) and otherwise tags the packet and its flow with the session's own tag,
 * 0x100 and its slot in the low byte, and ends the marking: with the forced mark for the proxy cores, unmarked for
 * AmneziaWG, whose tunnel is its forced path. */
#define FORCED_TAG_OF(slot) (FORCED_TAG | (guint32)(slot))

static char *forced_verdict(PnvSession *s, guint slot)
{
    guint32 mark = s->protocol->forced_unmarked ? 0 : FORCED_MARK(slot);

    return g_strdup_printf("meta mark set meta mark and 0x0000fe00 or 0x%08x ct mark set ct mark and 0xfffffe00 or "
                           "0x%08x accept",
                           mark | FORCED_TAG_OF(slot), FORCED_TAG_OF(slot));
}

static void forced_marking(GString *script, PnvSession *s G_GNUC_UNUSED, const char *chain,
                           guint slot G_GNUC_UNUSED)
{
    g_string_append_printf(script,
                           "add chain inet plasma_nm_vpn fx-all\n"
                           "add rule inet plasma_nm_vpn %s jump fx-all\n",
                           chain);
}

/* The session's predicate and its rules in fx-all, once at its start. */
static void forced_predicate(GString *script, PnvSession *s, guint slot, uid_t uid)
{
    g_autofree char *fx = g_strdup_printf("fx-%s", s->uuid), *verdict = forced_verdict(s, slot);
    g_autofree char *c5 = set_name("fcls5", s->uuid), *c4 = set_name("fcls4", s->uuid);

    g_string_append_printf(script,
                           "add chain inet plasma_nm_vpn fx-all\n"
                           "add chain inet plasma_nm_vpn %1$s\n"
                           "flush chain inet plasma_nm_vpn %1$s\n"
                           "add rule inet plasma_nm_vpn %1$s socket cgroupv2 level 5 @%2$s return\n"
                           "add rule inet plasma_nm_vpn %1$s socket cgroupv2 level 4 @%3$s return\n"
                           "add rule inet plasma_nm_vpn %1$s %4$s\n"
                           "add rule inet plasma_nm_vpn fx-all ct mark and 0x000001ff == 0x%5$08x %4$s comment "
                           "\"pnv-forced-%6$s\"\n"
                           "add rule inet plasma_nm_vpn fx-all meta skuid %7$u jump %1$s comment \"pnv-forced-%6$s\"\n",
                           fx, c5, c4, verdict, FORCED_TAG_OF(slot), s->uuid, (guint)uid);
}

/* The session's rules in fx-all, by their comment. */
static void fx_all_remove(const char *uuid)
{
    struct nft_ctx *ctx = nft_ctx_new(NFT_CTX_DEFAULT);
    g_autofree char *comment = g_strdup_printf("\"pnv-forced-%s\"", uuid);
    g_autoptr(GString) script = g_string_new(NULL);
    g_auto(GStrv) lines = NULL;

    nft_ctx_output_set_flags(ctx, NFT_CTX_OUTPUT_HANDLE);
    nft_ctx_buffer_output(ctx);
    nft_ctx_buffer_error(ctx);
    if (nft_run_cmd_from_buffer(ctx, "list chain inet plasma_nm_vpn fx-all") == 0) {
        lines = g_strsplit(nft_ctx_get_output_buffer(ctx), "\n", -1);
        for (char **l = lines; *l; l++) {
            const char *handle = strstr(*l, "# handle ");
            if (strstr(*l, comment) && handle)
                g_string_append_printf(script, "delete rule inet plasma_nm_vpn fx-all handle %s\n", handle + 9);
        }
    }
    nft_ctx_free(ctx);
    if (script->len)
        pnv_nft_run(script->str, NULL);
}

/* Applications that go directly (10.20): their sockets, in the output chain only (forwarded traffic has none). IPv6
 * only in a session that carries it: otherwise the guard rejects it, as for the lists. */
static void apps_marking(GString *script, PnvSession *s, const char *chain, const char *set)
{
    g_autofree char *apps = set_name("apps", s->uuid);

    if (!pnv_app_watch_direct(s->apps))
        return;
    g_string_append_printf(script, "add rule inet plasma_nm_vpn %s meta nfproto ipv4 socket cgroupv2 level 5 @%s %s "
                                   "return\n",
                           chain, apps, set);
    if (s->has_ip6 && !s->ipv6_off)
        g_string_append_printf(script,
                               "add rule inet plasma_nm_vpn %1$s ip6 daddr { ::1, fe80::/10, ff00::/8 } return\n"
                               "add rule inet plasma_nm_vpn %1$s meta nfproto ipv6 socket cgroupv2 level 5 @%2$s %3$s "
                               "return\n",
                               chain, apps, set);
}

/* proxied-udp in "only blocked sites" (0.8.0): UDP outside private networks stays in the tunnel; HTTP/3 to a site that
 * is not proxied is refused, so that the client goes on over TCP, directly, as with the proxy cores. */
static void udp_proxied(GString *script, PnvSession *s, const char *chain, guint family, guint32 tunnel_mark)
{
    g_autofree char *dp = g_strdup_printf("dp%u", family), *p = g_strdup_printf("proxied%u", family);
    g_autofree char *filled = set_name(dp, s->uuid), *proxied = set_name(p, s->uuid);
    g_autofree char *udp = g_strdup_printf("add rule inet plasma_nm_vpn %s meta l4proto udp %s daddr", chain,
                                           family == 4 ? "ip" : "ip6");
    const char *local = family == 4 ? PRIVATE4 : PRIVATE6;

    g_string_append_printf(script,
                           "%1$s @%2$s ct mark set ct mark and 0x0000ffff or 0x%3$08x return\n"
                           "%1$s @%4$s return\n"
                           "%1$s != %5$s udp dport 443 reject\n"
                           "%1$s != %5$s return\n",
                           udp, filled, tunnel_mark, proxied, local);
}

static void marking(GString *script, PnvSession *s, const char *chain, guint32 mark, guint32 tunnel_mark,
                    gboolean output)
{
    gboolean blocked = g_str_equal(s->profile->routing, "blocked");
    g_autofree char *d4 = set_name("direct4", s->uuid), *p4 = set_name("proxied4", s->uuid);
    g_autofree char *d6 = set_name("direct6", s->uuid), *p6 = set_name("proxied6", s->uuid);
    g_autofree char *set = g_strdup_printf("meta mark set meta mark and 0x0000ffff or 0x%08x", mark);

    /* Forced applications (11.11) before anything: no conntrack pin, set or list marks them. */
    if (output)
        forced_marking(script, s, chain, slot_of(s->run_dir));
    g_string_append_printf(script,
                           "add rule inet plasma_nm_vpn %1$s meta l4proto { tcp, udp } th dport { 53, 853 } return\n"
                           "add rule inet plasma_nm_vpn %1$s ip daddr { 127.0.0.0/8, 169.254.0.0/16, 224.0.0.0/4, "
                           "255.255.255.255 } return\n"
                           /* A pinned flow keeps its path when its element expires. */
                           "add rule inet plasma_nm_vpn %1$s ct mark and 0xffff0000 == 0x%3$08x %2$s return\n"
                           "add rule inet plasma_nm_vpn %1$s ct mark and 0xffff0000 == 0x%4$08x return\n",
                           chain, set, mark, tunnel_mark);
    if (output)
        apps_marking(script, s, chain, set);
    if (blocked && s->profile->proxied_udp)
        udp_proxied(script, s, chain, 4, tunnel_mark);
    dns_filled(script, s, chain, 4, mark, tunnel_mark, set);
    g_string_append_printf(script,
                           "add rule inet plasma_nm_vpn %1$s ip daddr @%2$s return\n"
                           "add rule inet plasma_nm_vpn %1$s ip daddr @%3$s %4$s\n",
                           chain, p4, d4, set);
    if (blocked)
        g_string_append_printf(script, "add rule inet plasma_nm_vpn %s meta nfproto ipv4 %s\n", chain, set);
    if (!s->has_ip6)
        return;
    g_string_append_printf(script, "add rule inet plasma_nm_vpn %s ip6 daddr { ::1, fe80::/10, ff00::/8 } return\n",
                           chain);
    if (blocked && s->profile->proxied_udp)
        udp_proxied(script, s, chain, 6, tunnel_mark);
    dns_filled(script, s, chain, 6, mark, tunnel_mark, set);
    g_string_append_printf(script,
                           "add rule inet plasma_nm_vpn %1$s ip6 daddr @%2$s return\n"
                           "add rule inet plasma_nm_vpn %1$s ip6 daddr @%3$s %4$s\n",
                           chain, p6, d6, set);
    if (blocked)
        g_string_append_printf(script, "add rule inet plasma_nm_vpn %s meta nfproto ipv6 %s\n", chain, set);
}

/* The parent's default gateway of the family ("-4", "-6"), NULL with none; *found tells whether a default route
 * leaves through the parent at all (point to point: no gateway). */
static char *gateway(const char *family, const char *parent, gboolean *found)
{
    g_autoptr(GSubprocess) ip = g_subprocess_new(G_SUBPROCESS_FLAGS_STDOUT_PIPE | G_SUBPROCESS_FLAGS_STDERR_SILENCE,
                                                 NULL, IP, "-j", family, "route", "show", "default", "dev", parent,
                                                 NULL);
    g_autofree char *out = NULL;
    g_autoptr(JsonParser) parser = json_parser_new();
    JsonNode *root;
    JsonArray *routes;

    *found = FALSE;
    if (!ip || !g_subprocess_communicate_utf8(ip, NULL, NULL, &out, NULL, NULL) || !out ||
        !json_parser_load_from_data(parser, out, -1, NULL) || !(root = json_parser_get_root(parser)) ||
        !JSON_NODE_HOLDS_ARRAY(root))
        return NULL;
    routes = json_node_get_array(root);
    if (!json_array_get_length(routes))
        return NULL;
    *found = TRUE;
    /* ip lists the lowest metric first. */
    return g_strdup(json_object_get_string_member_with_default(json_array_get_object_element(routes, 0), "gateway",
                                                               NULL));
}

static const char *const families[] = {"-4", "-6", NULL};

static void rules_remove(GString *batch, guint slot)
{
    g_string_append_printf(batch, "rule del priority %u\nrule del priority %u\nroute flush table %u\n", PRIORITY(slot),
                           PRIORITY(slot) + 1, TABLE(slot));
}

static void forced_rules_remove(GString *batch, guint slot)
{
    for (guint i = 0; i < LOCAL_RULES_MAX; i++)
        g_string_append_printf(batch, "rule del priority %u\n", FORCED_PRIORITY(slot));
    g_string_append_printf(batch, "rule del priority %u\nroute flush table %u\n", FORCED_PRIORITY(slot) + 1,
                           FORCED_TABLE(slot));
}

static void lan_rules_remove(GString *batch, guint slot)
{
    g_string_append_printf(batch, "rule del priority %u\nrule del priority %u\nroute flush table %u\n",
                           LAN_PRIORITY(slot), LAN_PRIORITY(slot) + 1, LAN_TABLE(slot));
}

static void private_rules_remove(GString *batch, guint slot)
{
    for (guint i = 0; i < LOCAL_RULES_MAX; i++)
        g_string_append_printf(batch, "rule del priority %u\n", PRIVATE_PRIORITY(slot));
    g_string_append_printf(batch, "rule del priority %u\nroute flush table %u\n", PRIVATE_PRIORITY(slot) + 1,
                           PRIVATE_TABLE(slot));
}

/* The parent's own links of the family: its connected prefixes. */
static GPtrArray *local_prefixes(const char *family, const char *parent)
{
    g_autoptr(GSubprocess) ip = g_subprocess_new(G_SUBPROCESS_FLAGS_STDOUT_PIPE | G_SUBPROCESS_FLAGS_STDERR_SILENCE,
                                                 NULL, IP, "-j", family, "route", "show", "dev", parent, "scope",
                                                 "link", "proto", "kernel", NULL);
    g_autofree char *out = NULL;
    g_autoptr(JsonParser) parser = json_parser_new();
    GPtrArray *prefixes = g_ptr_array_new_with_free_func(g_free);
    JsonNode *root;

    if (!ip || !g_subprocess_communicate_utf8(ip, NULL, NULL, &out, NULL, NULL) || !out ||
        !json_parser_load_from_data(parser, out, -1, NULL) || !(root = json_parser_get_root(parser)) ||
        !JSON_NODE_HOLDS_ARRAY(root))
        return prefixes;
    for (guint i = 0; i < json_array_get_length(json_node_get_array(root)) && prefixes->len < LOCAL_RULES_MAX; i++) {
        const char *dst = json_object_get_string_member_with_default(
            json_array_get_object_element(json_node_get_array(root), i), "dst", NULL);
        /* An address of ip's own making: a prefix, nothing for a shell or the batch to read. */
        if (dst && strspn(dst, "0123456789abcdef.:/") == strlen(dst) && strchr(dst, '/'))
            g_ptr_array_add(prefixes, g_strdup(dst));
    }
    return prefixes;
}

/* The forced mark's rules (11.9): with "Allow the local network", the parent's own links through main; the rest to
 * the forced TUN, and when it is gone, nowhere. IPv6 of a forced application goes nowhere in either case: its
 * own path is not built yet, and through the main TUN a split session would send it direct. */
static gboolean forced_rules_install(PnvSession *s, guint slot, GError **error)
{
    for (const char *const *f = families; *f; f++) {
        g_autoptr(GString) old = g_string_new(NULL), batch = g_string_new(NULL);
        gboolean v4 = g_str_equal(*f, "-4");

        forced_rules_remove(old, slot);
        run_ip(*f, old->str, NULL);
        /* A kernel without IPv6 (ipv6.disable=1) has no forced path of that family to make. */
        if (!v4 && !g_file_test("/proc/net/if_inet6", G_FILE_TEST_EXISTS))
            continue;
        if (v4 && s->profile->allow_lan && s->parent) {
            g_autoptr(GPtrArray) local = local_prefixes(*f, s->parent);
            for (guint i = 0; i < local->len; i++)
                g_string_append_printf(batch, "rule add fwmark 0x%08x/0xffff0000 to %s lookup main priority %u\n",
                                       FORCED_MARK(slot), (char *)local->pdata[i], FORCED_PRIORITY(slot));
        }
        g_string_append_printf(batch, "rule add fwmark 0x%08x/0xffff0000 lookup %u priority %u\n", FORCED_MARK(slot),
                               FORCED_TABLE(slot), FORCED_PRIORITY(slot) + 1);
        g_string_append_printf(batch, "route replace unreachable default metric 4294967295 table %u\n",
                               FORCED_TABLE(slot));
        if (!run_ip(*f, batch->str, error))
            return FALSE;
    }
    return TRUE;
}

static gboolean routes_install(PnvSession *s, GError **error)
{
    guint slot = slot_of(s->run_dir);

    for (const char *const *f = families; *f; f++) {
        g_autoptr(GString) old = g_string_new(NULL), batch = g_string_new(NULL);
        g_autofree char *via = NULL;
        gboolean found = FALSE;

        /* What an earlier start left; ip fails on what is not there, which is fine here. */
        rules_remove(old, slot);
        run_ip(*f, old->str, NULL);
        if (g_str_equal(*f, "-4") || s->has_ip6) {
            via = gateway(*f, s->parent, &found);
            if (!found)
                pnv_warning(s, "routing: no %s default route on %s, so direct traffic of that family stays in the "
                               "tunnel",
                            g_str_equal(*f, "-4") ? "IPv4" : "IPv6", s->parent);
        }
        if (found) {
            g_string_append_printf(batch, "rule add fwmark 0x%1$08x/0xffff0000 lookup main suppress_prefixlength 0 "
                                          "priority %2$u\n"
                                          "rule add fwmark 0x%1$08x/0xffff0000 lookup %3$u priority %4$u\n",
                                   MARK(slot), PRIORITY(slot), TABLE(slot), PRIORITY(slot) + 1);
            g_string_append_printf(batch, "route replace default %s%s dev %s table %u\n", via ? "via " : "",
                                   via ? via : "", s->parent, TABLE(slot));
        }
        if (found && !run_ip(*f, batch->str, error))
            return FALSE;
    }
    s->direct_tables[0] = TRUE;
    return TRUE;
}

/* Whether the table has a route by the parent's gateway. */
static gboolean leads_out(const char *family, guint table, const char *parent, const char *via)
{
    g_autofree char *id = g_strdup_printf("%u", table);
    g_autoptr(GSubprocess) ip = g_subprocess_new(G_SUBPROCESS_FLAGS_STDOUT_PIPE | G_SUBPROCESS_FLAGS_STDERR_SILENCE,
                                                 NULL, IP, "-j", family, "route", "show", "table", id, "dev", parent,
                                                 NULL);
    g_autofree char *out = NULL;
    g_autoptr(JsonParser) parser = json_parser_new();
    JsonNode *root;
    JsonArray *routes;

    if (!ip || !g_subprocess_communicate_utf8(ip, NULL, NULL, &out, NULL, NULL) || !out ||
        !json_parser_load_from_data(parser, out, -1, NULL) || !(root = json_parser_get_root(parser)) ||
        !JSON_NODE_HOLDS_ARRAY(root))
        return FALSE;
    routes = json_node_get_array(root);
    return json_array_get_length(routes) &&
           g_strcmp0(json_object_get_string_member_with_default(json_array_get_object_element(routes, 0), "gateway",
                                                                NULL),
                     via) == 0;
}

/* The kernel drops the slot's routes with a link that goes down, and NM puts back only its own; a new DHCP lease may
 * change the gateway. The parent stays the same, so no reconnect follows. */
static gboolean routes_again(gpointer data)
{
    PnvSession *s = data;
    guint slot = slot_of(s->run_dir);
    gboolean stale[G_N_ELEMENTS(s->direct_tables)] = {FALSE};
    gboolean (*const install[])(PnvSession *, GError **) = {routes_install, pnv_session_lan_answers,
                                                            pnv_session_private_direct};

    s->route_timer = 0;
    if (!slot || !s->parent || s->cycle_active)
        return G_SOURCE_REMOVE;
    for (const char *const *f = families; *f; f++) {
        const guint tables[] = {TABLE(slot), LAN_TABLE(slot), PRIVATE_TABLE(slot)};
        gboolean found = FALSE;
        g_autofree char *via = NULL;

        if (g_str_equal(*f, "-6") && !s->has_ip6)
            continue;
        via = gateway(*f, s->parent, &found);
        for (guint i = 0; found && i < G_N_ELEMENTS(tables); i++)
            stale[i] |= s->direct_tables[i] && !leads_out(*f, tables[i], s->parent, via);
    }
    for (guint i = 0; i < G_N_ELEMENTS(install); i++) {
        g_autoptr(GError) error = NULL;

        if (!stale[i])
            continue;
        pnv_message(s, "the routes of table 0x%x are set again on %s",
                    (const guint[]){TABLE(slot), LAN_TABLE(slot), PRIVATE_TABLE(slot)}[i], s->parent);
        if (!install[i](s, &error))
            pnv_warning(s, "%s", error->message);
    }
    return G_SOURCE_REMOVE;
}

/* A default route of the main table is new: a second later, once NM is done. */
static gboolean route_ready(gint fd, GIOCondition condition G_GNUC_UNUSED, gpointer data)
{
    PnvSession *s = data;
    _Alignas(struct nlmsghdr) char buffer[16384];
    ssize_t length;

    while ((length = recv(fd, buffer, sizeof buffer, MSG_DONTWAIT)) > 0 || (length < 0 && errno == ENOBUFS)) {
        gboolean changed = length < 0;

        for (struct nlmsghdr *h = (struct nlmsghdr *)buffer; length > 0 && NLMSG_OK(h, length);
             h = NLMSG_NEXT(h, length)) {
            const struct rtmsg *m = NLMSG_DATA(h);
            changed |= h->nlmsg_type == RTM_NEWROUTE && !m->rtm_dst_len && m->rtm_table == RT_TABLE_MAIN;
        }
        if (changed && !s->route_timer)
            s->route_timer = g_timeout_add_seconds(1, routes_again, s);
    }
    return G_SOURCE_CONTINUE;
}

static void route_watch(PnvSession *s)
{
    struct sockaddr_nl address = {.nl_family = AF_NETLINK, .nl_groups = RTMGRP_IPV4_ROUTE | RTMGRP_IPV6_ROUTE};
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, NETLINK_ROUTE);

    if (fd < 0 || bind(fd, (struct sockaddr *)&address, sizeof address)) {
        pnv_warning(s, "routing: cannot watch the routes: %s", g_strerror(errno));
        if (fd >= 0)
            close(fd);
        return;
    }
    s->route_fd = fd;
    s->route_source = g_unix_fd_add(fd, G_IO_IN, route_ready, s);
}

static void direct_cleanup(PnvSession *s)
{
    g_clear_handle_id(&s->direct_timer, g_source_remove);
    g_clear_handle_id(&s->route_timer, g_source_remove);
    if (s->route_source) {
        g_clear_handle_id(&s->route_source, g_source_remove);
        close(s->route_fd);
    }
    g_clear_pointer(&s->held4, g_array_unref);
    g_clear_pointer(&s->held6, g_array_unref);
    pnv_session_forced_block_keep(s);
    pnv_direct_remove(s->uuid, s->run_dir);
}

/* An older daemon's reconnect replaces its chains without the exemption: until it is back, that chain rejects the
 * direct traffic, which fails closed. */
static gboolean exempt_again(gpointer data G_GNUC_UNUSED)
{
    g_autoptr(GError) error = NULL;

    if (!pnv_nft_exempt_direct(&error))
        g_warning("cannot add the direct exemption: %s", error->message);
    return G_SOURCE_CONTINUE;
}

/* The list's .cidr file, already verified by routing.c against the manifest; NULL: none (the full tunnel). */
static gboolean load_list(const char *path, GArray *v4, GArray *v6, GError **error)
{
    g_autofree char *text = NULL, *name = g_path_get_basename(path);
    PnvListCaps caps = {0};
    gsize length;

    *strrchr(name, '.') = '\0';
    return g_file_get_contents(path, &text, &length, error) && pnv_lists_load_caps(CAPS, name, &caps, error) &&
           pnv_lists_parse_cidr_file(text, length, caps.v4_max + caps.v6_max, v4, v6, error);
}

static guint take_slot(PnvSession *s, GError **error)
{
    guint slot = reserve_slot(s);

    if (!slot) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_FAILED, "routing: all %u direct slots are taken", SLOTS - 1);
        return 0;
    }
    if (!s->direct_timer) {
        /* The session's first core start: flows an earlier session of the slot pinned are not ours. A reconnect keeps
         * its own pins. */
        conntrack_flush(MARK(slot));
        conntrack_flush(TUNNEL_MARK(slot));
        /* And the flows an earlier session of the slot forced: their conntrack tag would take them in (11.18). */
        conntrack_flush_masked(FORCED_TAG_OF(slot), 0x1ffu);
        pnv_session_add_cleanup(s, "direct routing", direct_cleanup);
        s->direct_timer = g_timeout_add_seconds(10, exempt_again, NULL);
        route_watch(s);
    }
    return slot;
}

/* The masquerading of the slot's mark on the parent, the rules and the table, the script, and the guard's
 * exemption. */
static gboolean finish(PnvSession *s, GString *script, guint slot, GError **error)
{
    g_string_append_printf(script,
                           "add chain inet plasma_nm_vpn nat-%1$s { type nat hook postrouting priority srcnat; policy accept; }\n"
                           "flush chain inet plasma_nm_vpn nat-%1$s\n"
                           "add rule inet plasma_nm_vpn nat-%1$s meta mark and 0xffff0000 == 0x%2$08x oifname \"%3$s\" "
                           "masquerade\n",
                           s->uuid, MARK(slot), s->parent);
    /* xray's forced traffic (11.10): the source its first rule sends to the proxy. */
    if (s->forced && s->protocol->forced_source)
        g_string_append_printf(script,
                               "add rule inet plasma_nm_vpn nat-%s meta mark and 0xffff0000 == 0x%08x oifname \"%s\" "
                               "snat ip to %s\n",
                               s->uuid, FORCED_MARK(slot), s->tun, s->forced_source);
    return routes_install(s, error) && pnv_nft_run(script->str, error) && pnv_nft_exempt_direct(error);
}

gboolean pnv_session_direct_install(PnvSession *s, const char *list, GError **error)
{
    g_autoptr(GArray) v4 = g_array_new(FALSE, FALSE, sizeof(PnvCidr4));
    g_autoptr(GArray) v6 = g_array_new(FALSE, FALSE, sizeof(PnvCidr6));
    g_autoptr(GString) script = g_string_new("add table inet plasma_nm_vpn\n");
    g_autofree char *rt = g_strdup_printf("rt-%s", s->uuid), *rtp = g_strdup_printf("rtp-%s", s->uuid);
    gint64 start = g_get_monotonic_time();
    guint slot;

    if (!s->parent) {
        g_set_error_literal(error, G_IO_ERROR, G_IO_ERROR_FAILED, "routing: no parent device for direct traffic");
        return FALSE;
    }
    if (!load_list(list, v4, v6, error) || !(slot = take_slot(s, error)))
        return FALSE;
    write_sets(script, s, v4, v6);
    pnv_session_resolver_held(s, g_str_equal(s->profile->routing, "blocked") ? v4 : NULL,
                              g_str_equal(s->profile->routing, "blocked") ? v6 : NULL);
    g_string_append_printf(script,
                           "add chain inet plasma_nm_vpn %1$s { type route hook output priority mangle; policy accept; }\n"
                           "flush chain inet plasma_nm_vpn %1$s\n"
                           "add chain inet plasma_nm_vpn %2$s { type filter hook prerouting priority mangle; policy accept; }\n"
                           "flush chain inet plasma_nm_vpn %2$s\n"
                           "add rule inet plasma_nm_vpn %2$s iifname \"pnv-*\" return\n"
                           "add rule inet plasma_nm_vpn %2$s fib daddr type local return\n",
                           rt, rtp);
    timeout_sets(script, s);
    marking(script, s, rt, MARK(slot), TUNNEL_MARK(slot), TRUE);
    marking(script, s, rtp, MARK(slot), TUNNEL_MARK(slot), FALSE);
    if (!finish(s, script, slot, error))
        return FALSE;
    s->direct_lists = TRUE;
    pnv_message(s, "routing: %u IPv4 and %u IPv6 prefixes of the list, slot %u, on %s, in %" G_GINT64_FORMAT " ms",
                v4->len, v6->len, slot, s->parent, (g_get_monotonic_time() - start) / 1000);
    return TRUE;
}

/* The applications' direct path alone (10.20): for the proxy cores, which route the lists themselves, and for
 * AmneziaWG without its lists' marking (no mode, the list not there yet, or the domain rules off). */
gboolean pnv_session_direct_apps(PnvSession *s, GError **error)
{
    g_autoptr(GString) script = g_string_new("add table inet plasma_nm_vpn\n");
    g_autofree char *rt = g_strdup_printf("rt-%s", s->uuid);
    g_autofree char *set = NULL;
    guint slot;

    if (!s->apps || s->direct_lists || !pnv_session_default_route(s))
        return TRUE;
    if (!pnv_app_watch_direct(s->apps) && !s->forced)
        return TRUE;
    if (!s->parent) {
        g_set_error_literal(error, G_IO_ERROR, G_IO_ERROR_FAILED, "applications: no parent device for direct traffic");
        return FALSE;
    }
    if (!(slot = take_slot(s, error)))
        return FALSE;
    /* The forced TUN is attached once its core runs: its address and the route into it, again after each start (a
     * link going down takes its routes); until then its table leads nowhere. No core but sing-box sets its address,
     * and NM knows nothing of it. AmneziaWG's forced path is its tunnel. */
    if (s->forced && !s->protocol->forced_unmarked) {
        /* xray (forced_source): the main TUN, which its address of the forced /30 reaches back through; NM brings it
         * up only after the Config, so up here first. */
        g_autofree char *route =
            s->protocol->forced_source
                ? g_strdup_printf("address replace %1$s/32 dev %2$s scope host\nlink set %2$s up\n"
                                  "route replace default dev %2$s table %3$u\n",
                                  s->forced_source, s->tun, FORCED_TABLE(slot))
                : g_strdup_printf("address replace %1$s dev %2$s\nlink set %2$s up\n"
                                  "route replace default dev %2$s table %3$u\n",
                                  s->forced_cidr, s->forced_tun, FORCED_TABLE(slot));
        if (!run_ip("-4", route, error))
            return FALSE;
    }
    set = g_strdup_printf("meta mark set meta mark and 0x0000ffff or 0x%08x", MARK(slot));
    g_string_append_printf(script,
                           "add chain inet plasma_nm_vpn %1$s { type route hook output priority mangle; policy accept; }\n"
                           "flush chain inet plasma_nm_vpn %1$s\n",
                           rt);
    forced_marking(script, s, rt, slot);
    g_string_append_printf(script,
                           "add rule inet plasma_nm_vpn %1$s meta l4proto { tcp, udp } th dport { 53, 853 } return\n"
                           "add rule inet plasma_nm_vpn %1$s ip daddr { 127.0.0.0/8, 169.254.0.0/16, 224.0.0.0/4, "
                           "255.255.255.255 } return\n",
                           rt);
    apps_marking(script, s, rt, set);
    if (!finish(s, script, slot, error))
        return FALSE;
    pnv_message(s, "applications: their direct path, slot %u, on %s", slot, s->parent);
    return TRUE;
}

/* With "Allow the local network", what came in from a private network behind the router (a VPN of the router's, another
 * subnet) is answered the way it came (0.8.0): the tunnel's default route would take the answers. Only answers: what this
 * computer starts itself follows the routes as before. A flow that came through the tunnel was sent to the TUN's
 * address and stays there; forwarded answers are those of published ports. Forced applications keep their own path. */
gboolean pnv_session_lan_answers(PnvSession *s, GError **error)
{
    g_autoptr(GString) script = g_string_new("add table inet plasma_nm_vpn\n");
    char tun4[INET_ADDRSTRLEN], tun6[INET6_ADDRSTRLEN];
    guint32 a4 = htonl(s->tun_address);
    guint slot;

    if (!s->profile->allow_lan || !s->parent || !pnv_session_default_route(s))
        return TRUE;
    if (!(slot = take_slot(s, error)))
        return FALSE;
    for (const char *const *f = families; *f; f++) {
        g_autoptr(GString) old = g_string_new(NULL), batch = g_string_new(NULL);
        g_autofree char *via = NULL;
        gboolean found = FALSE;

        lan_rules_remove(old, slot);
        run_ip(*f, old->str, NULL);
        if (g_str_equal(*f, "-6") && !s->has_ip6)
            continue;
        via = gateway(*f, s->parent, &found);
        if (!found)
            continue;
        g_string_append_printf(batch,
                               "rule add fwmark 0x%1$08x/0xffff0000 lookup main suppress_prefixlength 0 priority %2$u\n"
                               "rule add fwmark 0x%1$08x/0xffff0000 lookup %3$u priority %4$u\n"
                               "route replace default %5$s%6$s dev %7$s table %3$u\n",
                               LAN_MARK(slot), LAN_PRIORITY(slot), LAN_TABLE(slot), LAN_PRIORITY(slot) + 1,
                               via ? "via " : "", via ? via : "", s->parent);
        if (!run_ip(*f, batch->str, error))
            return FALSE;
    }
    g_string_append_printf(script,
                           "add chain inet plasma_nm_vpn lan-%1$s { type route hook output priority mangle + 1; "
                           "policy accept; }\n"
                           "flush chain inet plasma_nm_vpn lan-%1$s\n"
                           "add rule inet plasma_nm_vpn lan-%1$s ct direction original return\n"
                           "add rule inet plasma_nm_vpn lan-%1$s meta mark and 0x%2$08x != 0x0 return\n"
                           "add chain inet plasma_nm_vpn lanp-%1$s { type filter hook prerouting priority mangle + 1; "
                           "policy accept; }\n"
                           "flush chain inet plasma_nm_vpn lanp-%1$s\n"
                           "add rule inet plasma_nm_vpn lanp-%1$s ct direction original return\n"
                           "add rule inet plasma_nm_vpn lanp-%1$s iifname \"pnv-*\" return\n"
                           "add rule inet plasma_nm_vpn lanp-%1$s ct status and dnat == 0x0 return\n",
                           s->uuid, FORCED_TAG);
    inet_ntop(AF_INET, &a4, tun4, sizeof tun4);
    inet_ntop(AF_INET6, s->tun6.address, tun6, sizeof tun6);
    for (const char *const *c = (const char *const[]){"lan", "lanp", NULL}; *c; c++) {
        g_string_append_printf(script,
                               "add rule inet plasma_nm_vpn %1$s-%2$s ct original ip daddr != %3$s ip daddr "
                               PRIVATE4 " meta mark set meta mark and 0x0000ffff or "
                               "0x%4$08x\n",
                               *c, s->uuid, tun4, LAN_MARK(slot));
        if (s->has_ip6)
            g_string_append_printf(script,
                                   "add rule inet plasma_nm_vpn %1$s-%2$s ct original ip6 daddr != %3$s ip6 daddr "
                                   PRIVATE6 " meta mark set meta mark and 0x0000ffff or 0x%4$08x\n",
                                   *c, s->uuid, tun6, LAN_MARK(slot));
    }
    s->direct_tables[1] = TRUE;
    return pnv_nft_run(script->str, error);
}

/* What a private range's routes leave to the tunnel: a route that sends the lookup on to the next rule. */
static void throw_routes(GString *batch, guint table, const GPtrArray *hosts, const char *prefix)
{
    for (guint i = 0; hosts && i < hosts->len; i++)
        g_string_append_printf(batch, "route replace throw %s/%s table %u\n", (char *)hosts->pdata[i], prefix, table);
}

/* private-direct (0.8.0): the private ranges leave on the parent, what this computer starts too, so the private
 * networks behind the VPN server are out of reach. Rules by destination, so a socket gets the parent's address by itself.
 * Kept in the tunnel: the connection's DNS servers, the user's subnets through the VPN in a mode with lists, and
 * answers from the TUN's own address. Applications forced through the tunnel keep their own path. */
gboolean pnv_session_private_direct(PnvSession *s, GError **error)
{
    static const char *const ranges4[] = {"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", NULL};
    static const char *const ranges6[] = {PRIVATE6, NULL};
    char tun[INET6_ADDRSTRLEN], text[INET6_ADDRSTRLEN];
    guint slot;

    if (!s->profile->private_direct || (s->profile->kill_switch && !s->profile->allow_lan) || !s->parent ||
        !pnv_session_default_route(s))
        return TRUE;
    if (!(slot = take_slot(s, error)))
        return FALSE;
    for (const char *const *f = families; *f; f++) {
        gboolean v4 = g_str_equal(*f, "-4"), found = FALSE;
        g_autoptr(GString) old = g_string_new(NULL), batch = g_string_new(NULL);
        g_autofree char *via = NULL;
        guint32 a4 = htonl(s->tun_address);

        private_rules_remove(old, slot);
        run_ip(*f, old->str, NULL);
        if (!v4 && !s->has_ip6)
            continue;
        via = gateway(*f, s->parent, &found);
        if (!found)
            continue;
        inet_ntop(v4 ? AF_INET : AF_INET6, v4 ? (const void *)&a4 : s->tun6.address, tun, sizeof tun);
        g_string_append_printf(batch, "rule add from %s lookup main priority %u\n", tun, PRIVATE_PRIORITY(slot));
        for (const char *const *r = v4 ? ranges4 : ranges6; *r; r++)
            g_string_append_printf(batch,
                                   "rule add to %1$s lookup main suppress_prefixlength 0 priority %2$u\n"
                                   "route replace %1$s %3$s%4$s dev %5$s table %6$u\n",
                                   *r, PRIVATE_PRIORITY(slot), via ? "via " : "", via ? via : "", s->parent,
                                   PRIVATE_TABLE(slot));
        throw_routes(batch, PRIVATE_TABLE(slot), v4 ? s->profile->dns : s->profile->dns6, v4 ? "32" : "128");
        for (guint i = 0; v4 && s->profile->routing && s->profile->proxied4 && i < s->profile->proxied4->len; i++) {
            const PnvCidr4 *c = &g_array_index(s->profile->proxied4, PnvCidr4, i);
            guint32 a = htonl(c->address);
            g_string_append_printf(batch, "route replace throw %s/%u table %u\n",
                                   inet_ntop(AF_INET, &a, text, sizeof text), c->prefix, PRIVATE_TABLE(slot));
        }
        for (guint i = 0; !v4 && s->profile->routing && s->profile->proxied6 && i < s->profile->proxied6->len; i++) {
            const PnvCidr6 *c = &g_array_index(s->profile->proxied6, PnvCidr6, i);
            g_string_append_printf(batch, "route replace throw %s/%u table %u\n",
                                   inet_ntop(AF_INET6, c->address, text, sizeof text), c->prefix, PRIVATE_TABLE(slot));
        }
        /* Last: until its routes are whole, the table is not asked. */
        g_string_append_printf(batch, "rule add lookup %u priority %u\n", PRIVATE_TABLE(slot),
                               PRIVATE_PRIORITY(slot) + 1);
        if (!run_ip(*f, batch->str, error))
            return FALSE;
    }
    s->direct_tables[2] = TRUE;
    pnv_message(s, "private networks go directly, on %s", s->parent);
    return TRUE;
}

void pnv_session_direct_remove(PnvSession *s)
{
    g_autoptr(GError) error = NULL;

    lists_remove(s->uuid, slot_of(s->run_dir));
    s->direct_lists = FALSE;
    s->direct_tables[0] = FALSE;
    /* The lists' marking goes, the applications' and the forced path stay (11.18). */
    if (!pnv_session_direct_apps(s, &error))
        pnv_warning(s, "%s", error->message);
}

gboolean pnv_session_direct_reload(PnvSession *s, const char *list, GError **error)
{
    g_autoptr(GArray) v4 = g_array_new(FALSE, FALSE, sizeof(PnvCidr4));
    g_autoptr(GArray) v6 = g_array_new(FALSE, FALSE, sizeof(PnvCidr6));
    g_autoptr(GString) script = g_string_new("add table inet plasma_nm_vpn\n");

    if (!load_list(list, v4, v6, error))
        return FALSE;
    write_sets(script, s, v4, v6);
    if (!pnv_nft_run(script->str, error))
        return FALSE;
    pnv_session_resolver_held(s, g_str_equal(s->profile->routing, "blocked") ? v4 : NULL,
                              g_str_equal(s->profile->routing, "blocked") ? v6 : NULL);
    pnv_message(s, "routing: the list reloaded, %u IPv4 and %u IPv6 prefixes", v4->len, v6->len);
    return TRUE;
}

/* The conntrack entries of the flows the slot's DNS-filled elements pinned (10.17): a later session of the same slot
 * would otherwise restore their marks. One ctnetlink flush filtered by mark, for both families. */
static void conntrack_flush_masked(guint32 mark, guint32 mask)
{
    struct {
        struct nlmsghdr nh;
        struct nfgenmsg nf;
        struct nlattr mark_attr;
        guint32 mark;
        struct nlattr mask_attr;
        guint32 mask;
    } req = {
        .nh = {.nlmsg_len = sizeof req, .nlmsg_type = NFNL_SUBSYS_CTNETLINK << 8 | IPCTNL_MSG_CT_DELETE,
               .nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK},
        .nf = {.nfgen_family = AF_UNSPEC, .version = NFNETLINK_V0},
        .mark_attr = {.nla_len = NLA_HDRLEN + 4, .nla_type = CTA_MARK},
        .mark = htonl(mark),
        .mask_attr = {.nla_len = NLA_HDRLEN + 4, .nla_type = CTA_MARK_MASK},
        .mask = htonl(mask),
    };
    struct sockaddr_nl kernel = {.nl_family = AF_NETLINK};
    char reply[256];
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_NETFILTER);

    if (fd < 0)
        return;
    if (sendto(fd, &req, sizeof req, 0, (struct sockaddr *)&kernel, sizeof kernel) == sizeof req) {
        struct timeval tv = {1, 0};
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        if (recv(fd, reply, sizeof reply, 0) < 0)
            g_debug("conntrack flush of 0x%08x: %s", mark, g_strerror(errno));
    }
    close(fd);
}

/* The lists' marking, its sets and the slot's rules and pins; the forced path stays. */
static void lists_remove(const char *uuid, guint slot)
{
    g_autoptr(GString) script = g_string_new("add table inet plasma_nm_vpn\n");
    g_autoptr(GString) batch = g_string_new(NULL);

    g_string_append_printf(script, "destroy chain inet plasma_nm_vpn rt-%1$s\ndestroy chain inet plasma_nm_vpn rtp-%1$s\n"
                                   "destroy chain inet plasma_nm_vpn nat-%1$s\n",
                           uuid);
    for (const char *const *k = (const char *const[]){"direct4", "proxied4", "direct6", "proxied6", "dd4", "dp4", "dd6",
                                                     "dp6", NULL};
         *k; k++) {
        g_autofree char *set = set_name(*k, uuid);
        g_string_append_printf(script, "destroy set inet plasma_nm_vpn %s\n", set);
    }
    pnv_nft_run(script->str, NULL);
    if (!slot)
        return;
    conntrack_flush(MARK(slot));
    conntrack_flush(TUNNEL_MARK(slot));
    rules_remove(batch, slot);
    for (const char *const *f = families; *f; f++)
        run_ip(*f, batch->str, NULL);
}

void pnv_direct_remove(const char *uuid, const char *run_dir)
{
    g_autoptr(GString) script = g_string_new("add table inet plasma_nm_vpn\n");
    g_autoptr(GString) batch = g_string_new(NULL);
    guint slot = slot_of(run_dir);
    char tun[IFNAMSIZ], forced[IFNAMSIZ];

    g_return_if_fail(pnv_uuid_valid(uuid));
    lists_remove(uuid, slot);
    /* The forced path (11.11): its rules in fx-all and its predicate, its drops, its interfaces. */
    fx_all_remove(uuid);
    pnv_tun_name(uuid, tun);
    pnv_tun_forced_name(uuid, forced);
    g_string_append_printf(script,
                           "destroy chain inet plasma_nm_vpn fx-%1$s\ndestroy chain inet plasma_nm_vpn fxd-%1$s\n"
                           "destroy chain inet plasma_nm_vpn fxs-%1$s\ndestroy chain inet plasma_nm_vpn fxt-%1$s\n"
                           "destroy chain inet plasma_nm_vpn lan-%1$s\ndestroy chain inet plasma_nm_vpn lanp-%1$s\n"
                           "add set inet plasma_nm_vpn forced_ifs { type ifname; }\n"
                           "destroy element inet plasma_nm_vpn forced_ifs { \"%2$s\", \"%3$s\" }\n",
                           uuid, tun, forced);
    pnv_nft_run(script->str, NULL);
    if (!slot)
        return;
    conntrack_flush_masked(FORCED_TAG_OF(slot), 0x1ffu);
    forced_rules_remove(batch, slot);
    lan_rules_remove(batch, slot);
    private_rules_remove(batch, slot);
    for (const char *const *f = families; *f; f++)
        run_ip(*f, batch->str, NULL);
}

/* The reject (11.11), the backstop under the forced path: a tagged packet, or one of a tagged flow, is dropped on
 * postrouting, before mangle (so that another program's MARK or CONNMARK cannot clear the tag first), unless it
 * leaves on a forced path (the shared set forced_ifs: an AmneziaWG session's TUN, a proxy core's forced TUN or
 * xray's main TUN), on lo, or to the parent's own links with "Allow the local network" (DNS excepted). postrouting
 * takes no socket match and no reject, hence the tag and the drop. xray's TUN passes a packet of any forced tag, its
 * own session's or another's (or a block's), only with its forced source, checked after srcnat (11.18). */
static void forced_drop(GString *script, PnvSession *s, const char *path)
{
    g_autofree char *fxd = g_strdup_printf("fxd-%s", s->uuid), *fxs = g_strdup_printf("fxs-%s", s->uuid);
    g_autofree char *fxt = g_strdup_printf("fxt-%s", s->uuid);
    g_autofree char *c5 = set_name("fcls5", s->uuid), *c4 = set_name("fcls4", s->uuid);
    g_autofree char *untagged = g_strdup_printf("meta mark and 0x000001ff != 0x%1$08x ct mark and 0x000001ff != "
                                                "0x%1$08x",
                                                FORCED_TAG_OF(slot_of(s->run_dir)));
    uid_t uid;

    /* The tag again, apart from the marking, so that a marking that went wrong is still caught. */
    if (pnv_session_owner(s, &uid))
        g_string_append_printf(script,
                               "add chain inet plasma_nm_vpn %1$s { type filter hook output priority mangle + 10; "
                               "policy accept; }\n"
                               "flush chain inet plasma_nm_vpn %1$s\n"
                               "add rule inet plasma_nm_vpn %1$s socket cgroupv2 level 5 @%3$s return\n"
                               "add rule inet plasma_nm_vpn %1$s socket cgroupv2 level 4 @%4$s return\n"
                               /* A packet without a socket matches no skuid: never tagged here, but by its flow. */
                               "add rule inet plasma_nm_vpn %1$s meta skuid %2$u meta mark set meta mark and 0xfffffe00 "
                               "or 0x%5$08x ct mark set ct mark and 0xfffffe00 or 0x%5$08x\n",
                               fxt, (guint)uid, c5, c4, FORCED_TAG_OF(slot_of(s->run_dir)));

    g_string_append_printf(script,
                           "add set inet plasma_nm_vpn forced_ifs { type ifname; }\n"
                           "add element inet plasma_nm_vpn forced_ifs { \"%2$s\" }\n"
                           "add chain inet plasma_nm_vpn %1$s { type filter hook postrouting priority -300; "
                           "policy accept; }\n"
                           "flush chain inet plasma_nm_vpn %1$s\n"
                           "add rule inet plasma_nm_vpn %1$s %3$s return\n"
                           "add rule inet plasma_nm_vpn %1$s oifname \"lo\" return\n"
                           "add rule inet plasma_nm_vpn %1$s oifname @forced_ifs return\n",
                           fxd, path, untagged);
    if (s->profile->allow_lan && s->parent) {
        g_autoptr(GPtrArray) local = local_prefixes("-4", s->parent);
        for (guint i = 0; i < local->len; i++)
            g_string_append_printf(script,
                                   "add rule inet plasma_nm_vpn %1$s ip daddr %2$s meta l4proto { tcp, udp } th dport "
                                   "{ 53, 853 } counter drop\n"
                                   "add rule inet plasma_nm_vpn %1$s ip daddr %2$s return\n",
                                   fxd, (char *)local->pdata[i]);
    }
    g_string_append_printf(script, "add rule inet plasma_nm_vpn %s counter drop\n", fxd);
    if (s->protocol->forced_source)
        g_string_append_printf(script,
                               "add chain inet plasma_nm_vpn %1$s { type filter hook postrouting priority srcnat + 10; "
                               "policy accept; }\n"
                               "flush chain inet plasma_nm_vpn %1$s\n"
                               "add rule inet plasma_nm_vpn %1$s meta mark and 0x00000100 == 0x0 ct mark and "
                               "0x00000100 == 0x0 return\n"
                               "add rule inet plasma_nm_vpn %1$s oifname \"%2$s\" ip saddr != %3$s counter drop\n",
                               fxs, s->tun, s->forced_source);
}

gboolean pnv_session_forced_check(PnvSession *s, GError **error)
{
    const GPtrArray *apps = s->profile->proxied_apps;
    const char *why = NULL;
    gboolean listed = apps && apps->len;
    uid_t uid;

    if (!listed && !s->profile->run_apps)
        return TRUE;
    if (!s->profile->routing) {
        if (listed)
            pnv_message(s, "applications through the VPN: all traffic goes through it in this mode, the list changes "
                           "nothing");
        return TRUE;
    }
    if (!s->protocol->forced)
        why = "this core cannot send applications only through the VPN yet";
    else if (!pnv_session_default_route(s))
        why = "a connection that is used only for resources on it (never-default) has no mode to override";
    else if (!pnv_session_owner(s, &uid))
        why = "the connection is for all users, so its applications cannot be told apart";
    /* nmvpn starts nothing where it cannot keep its word, so the connection need not be refused for it. */
    if (why && !listed) {
        pnv_message(s, "nmvpn sends nothing through the VPN: %s", why);
        return TRUE;
    }
    if (why) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_NOT_SUPPORTED, "applications through the VPN refused: %s", why);
        return FALSE;
    }
    s->forced_wanted = TRUE;
    return TRUE;
}

static void forced_cleanup(PnvSession *s)
{
    pnv_tun_delete(s->forced_tun);
}

/* Before the core: the forced TUN, its rules, and the marking, so that a forced application's first packets go
 * nowhere rather than through the main TUN. */
gboolean pnv_session_forced_start(PnvSession *s, GError **error)
{
    g_autoptr(GString) script = g_string_new("add table inet plasma_nm_vpn\n");
    g_autofree char *rt = g_strdup_printf("rt-%s", s->uuid);
    guint32 a;
    guint slot;

    if (!s->forced_wanted || s->forced)
        return TRUE;
    if (!pnv_pool_reserve_as(s->uuid, s->run_dir, "subnet-forced", &s->forced_network, error))
        return FALSE;
    a = s->forced_network + 1;
    g_snprintf(s->forced_cidr, sizeof s->forced_cidr, "%u.%u.%u.%u/30", a >> 24, a >> 16 & 0xff, a >> 8 & 0xff,
               a & 0xff);
    g_snprintf(s->forced_source, sizeof s->forced_source, "%u.%u.%u.%u", a >> 24, a >> 16 & 0xff, a >> 8 & 0xff,
               a & 0xff);
    if (!s->protocol->forced_source && !s->protocol->forced_unmarked) {
        pnv_tun_forced_name(s->uuid, s->forced_tun);
        if (pnv_tun_exists(s->forced_tun))
            pnv_tun_delete(s->forced_tun);
        pnv_session_add_cleanup(s, "forced TUN", forced_cleanup);
        if (!pnv_tun_create(s->forced_tun, pnv_session_mtu(s), error))
            return FALSE;
    }
    if (!(slot = take_slot(s, error)))
        return FALSE;
    s->forced = TRUE;
    /* For --daemon-gone: whose traffic stays blocked under the kill switch (11.12). */
    {
        g_autofree char *uid = NULL;
        uid_t owner;
        if (pnv_session_owner(s, &owner)) {
            uid = g_strdup_printf("%u", (guint)owner);
            pnv_state_set_string(s->run_dir, "forced-uid", uid);
            pnv_state_set(s->run_dir, "forced-allow-lan", s->profile->allow_lan);
        }
    }
    if (!s->protocol->forced_unmarked && !forced_rules_install(s, slot, error))
        return FALSE;
    g_string_append_printf(script,
                           "add chain inet plasma_nm_vpn %1$s { type route hook output priority mangle; policy accept; }\n"
                           "flush chain inet plasma_nm_vpn %1$s\n",
                           rt);
    {
        uid_t uid;
        fx_all_remove(s->uuid);
        if (pnv_session_owner(s, &uid))
            forced_predicate(script, s, slot, uid);
    }
    forced_marking(script, s, rt, slot);
    forced_drop(script, s, *s->forced_tun ? s->forced_tun : s->tun);
    if (!pnv_nft_run(script->str, error))
        return FALSE;
    pnv_message(s, "applications through the VPN: %u%s, by %s at %s, slot %u",
                s->profile->proxied_apps ? s->profile->proxied_apps->len : 0, s->profile->run_apps ? " and nmvpn's" : "",
                *s->forced_tun ? s->forced_tun : s->tun,
                s->protocol->forced_source ? s->forced_source : *s->forced_tun ? s->forced_cidr : "its tunnel", slot);
    return TRUE;
}

/* The forced path's local network after the parent changed (a reconnect): its rules and the drop's returns are the
 * new parent's connected prefixes, never the old network's (11.18). */
gboolean pnv_session_forced_refresh(PnvSession *s, GError **error)
{
    g_autoptr(GString) script = g_string_new("add table inet plasma_nm_vpn\n");
    guint slot = slot_of(s->run_dir);

    if (!s->forced || !slot)
        return TRUE;
    if (!s->protocol->forced_unmarked && !forced_rules_install(s, slot, error))
        return FALSE;
    forced_drop(script, s, *s->forced_tun ? s->forced_tun : s->tun);
    return pnv_nft_run(script->str, error);
}

/* Guard and block chains of any release that lack the shared exemption: an older daemon replaces its chains on its
 * own reconnect, without it. */
gboolean pnv_nft_exempt_direct(GError **error)
{
    g_auto(GStrv) chains = pnv_nft_chains_without("pnv-direct-1", error);
    g_autoptr(GString) script = g_string_new(NULL);

    if (!chains)
        return FALSE;
    for (GStrv c = chains; *c; c++) {
        g_autofree char *rules = g_strdup_printf(DIRECT_RULES("%1$s"), *c);
        g_string_append(script, rules);
    }
    /* A chain an older daemon replaces in between fails the transaction: the next call adds it. */
    return !*chains || pnv_nft_run(script->str, error);
}
