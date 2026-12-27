/* SPDX-License-Identifier: MIT */
/* Our nftables chains in inet plasma_nm_vpn, named after the profile UUID; applied with nft -f from the
 * templates in /usr/share/plasma-nm-vpn/. Only the UUID, which the daemon has checked, is substituted. */
#include <string.h>

#include "pnv-daemon.h"

#define NFT "/usr/sbin/nft"

gboolean pnv_nft_run(const char *script, GError **error)
{
    g_autoptr(GSubprocess) nft = g_subprocess_new(G_SUBPROCESS_FLAGS_STDIN_PIPE | G_SUBPROCESS_FLAGS_STDOUT_SILENCE |
                                                      G_SUBPROCESS_FLAGS_STDERR_PIPE,
                                                  error, NFT, "-f", "-", NULL);
    g_autofree char *err = NULL;

    if (!nft || !g_subprocess_communicate_utf8(nft, script, NULL, NULL, &err, error))
        return FALSE;
    if (!g_subprocess_get_successful(nft)) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_FAILED, "nft: %s", err ? g_strstrip(err) : "failed");
        return FALSE;
    }
    return TRUE;
}

gboolean pnv_nft_load(GError **error)
{
    return pnv_data_file(PNV_DATA_DIR "/guard.nft", error) && pnv_data_file(PNV_DATA_DIR "/killswitch.nft", error);
}

/* allow-lan=yes: RFC 1918, link-local and unique local addresses stay reachable (DNS to them is already rejected
 * above). The line is the daemon's own constant; "@LAN@<chain>" in the template becomes these rules for that chain,
 * or nothing. */
static char *lan_rules(const char *chain)
{
    return g_strdup_printf("add rule inet plasma_nm_vpn %s ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, "
                           "169.254.0.0/16 } return\n"
                           "add rule inet plasma_nm_vpn %s ip6 daddr { fe80::/10, fc00::/7 } return",
                           chain, chain);
}

/* lan-discovery=yes: names and devices on the local link: multicast that no router forwards (mDNS, LLMNR), SSDP and
 * WS-Discovery's address, broadcast. Only sent, so only for an output chain; port 53 is already rejected above. */
static char *discovery_rules(const char *chain)
{
    return g_strdup_printf("add rule inet plasma_nm_vpn %1$s ip daddr { 224.0.0.0/24, 255.255.255.255 } return\n"
                           "add rule inet plasma_nm_vpn %1$s ip daddr 239.255.255.250 udp dport { 1900, 3702 } return\n"
                           "add rule inet plasma_nm_vpn %1$s ip6 daddr ff02::/16 return",
                           chain);
}

/* The exemption split (9.5, 9.12): the session's own core, in the set cores_<uuid> (systemd allows no '-' in a set
 * name), may reach its server and nothing else past the tunnel but what its routing sends direct: DNS is rejected,
 * and IPv6 in a session without it; other cores keep the blanket "pnv-cores-2" return, which stays the chain's last
 * cores rule so that an older daemon adds nothing. "# @OWN@ <chain>" in a template becomes these rules or nothing: a
 * comment to nft, as 0.1.0 and 0.2.0 feed a template's unknown lines to nft as they are (9.25). */
static char *own_set(const char *uuid)
{
    return g_strdelimit(g_strdup_printf("cores_%s", uuid), "-", '_');
}

static char *own_rules(const char *chain, const char *uuid, const PnvOwnCore *own)
{
    g_autofree char *set = own_set(uuid);
    GString *s = g_string_new(NULL);
    const char *family = strchr(own->server_ip, ':') ? "ip6" : "ip";

    g_string_append_printf(s, "add rule inet plasma_nm_vpn %s socket cgroupv2 level 2 @%s %s daddr %s return "
                              "comment \"pnv-own-server\"\n", chain, set, family, own->server_ip);
    g_string_append_printf(s, "add rule inet plasma_nm_vpn %s socket cgroupv2 level 2 @%s udp dport { 53, 853 } "
                              "counter reject comment \"pnv-own-dns\"\n", chain, set);
    g_string_append_printf(s, "add rule inet plasma_nm_vpn %s socket cgroupv2 level 2 @%s tcp dport { 53, 853 } "
                              "counter reject with tcp reset comment \"pnv-own-dns\"\n", chain, set);
    if (!own->ipv6)
        g_string_append_printf(s, "add rule inet plasma_nm_vpn %s socket cgroupv2 level 2 @%s meta nfproto ipv6 "
                                  "counter reject comment \"pnv-own-ipv6\"\n", chain, set);
    g_string_append_printf(s, "add rule inet plasma_nm_vpn %s socket cgroupv2 level 2 @%s return comment \"pnv-own\"",
                           chain, set);
    return g_string_free(s, FALSE);
}

#define OWN "# @OWN@ "

/* The template with @UUID@ and the session's lines: "# @OWN@ <chain>" (the split) and, in blocks, "@LAN@<chain>". */
static char *expand(const char *template, const char *uuid, const PnvOwnCore *own, const char *prefix, PnvLan lan)
{
    g_auto(GStrv) lines = g_strsplit(template, "\n", -1);
    g_autofree char *set = own_set(uuid);
    GString *script = g_string_new(NULL);

    g_string_append_printf(script, "add table inet plasma_nm_vpn\nadd set inet plasma_nm_vpn %s { type cgroupsv2; }\n",
                           set);
    for (GStrv l = lines; *l; l++) {
        g_auto(GStrv) parts = g_strsplit(*l, "@UUID@", -1);
        g_autofree char *joined = g_strjoinv(uuid, parts);
        g_autofree char *line = NULL;

        if (prefix) {
            g_autofree char *out_name = g_strconcat(prefix, "out-", NULL), *fwd_name = g_strconcat(prefix, "fwd-", NULL);
            g_auto(GStrv) outs = g_strsplit(joined, "ks-out-", -1);
            g_autofree char *renamed = g_strjoinv(out_name, outs);
            g_auto(GStrv) fwds = g_strsplit(renamed, "ks-fwd-", -1);
            line = g_strjoinv(fwd_name, fwds);
        } else {
            line = g_steal_pointer(&joined);
        }
        if (g_str_has_prefix(line, "@LAN@")) {
            const char *chain = line + strlen("@LAN@");
            g_autofree char *rules = lan != PNV_LAN_NO ? lan_rules(chain) : NULL;
            g_autofree char *discovery =
                lan == PNV_LAN_DISCOVERY && strstr(chain, "-out-") ? discovery_rules(chain) : NULL;
            if (rules)
                g_string_append_printf(script, "%s\n", rules);
            if (discovery)
                g_string_append_printf(script, "%s\n", discovery);
            continue;
        }
        if (g_str_has_prefix(line, OWN)) {
            g_autofree char *rules = own ? own_rules(line + strlen(OWN), uuid, own) : NULL;
            if (rules)
                g_string_append_printf(script, "%s\n", rules);
            continue;
        }
        g_string_append_printf(script, "%s\n", line);
    }
    return g_string_free(script, FALSE);
}

/* After its chains: the set goes once no chain refers to it any more (a block may outlive the session). */
static void own_set_remove(const char *uuid)
{
    g_autofree char *set = own_set(uuid);
    g_autofree char *script = g_strdup_printf("destroy set inet plasma_nm_vpn %s\n", set);
    pnv_nft_run(script, NULL);
}

gboolean pnv_guard_install(const char *uuid, const PnvOwnCore *own, GError **error)
{
    const char *template;
    g_autofree char *script = NULL;

    g_return_val_if_fail(pnv_uuid_valid(uuid), FALSE);
    if (!(template = pnv_data_file(PNV_DATA_DIR "/guard.nft", error)))
        return FALSE;
    script = expand(template, uuid, own, NULL, PNV_LAN_NO);
    return pnv_nft_run(script, error);
}

/* The proxy cores keep a UDP flow by its source address and port alone, routed once; xray also answers DNS and QUIC
 * from the flow's first server (0.6.3). So each server's DNS and QUIC enter the TUN from a source address of the
 * server's own, before other NAT (a container's masquerading); xray's forced traffic keeps its own source. For IPv4
 * a hash picks one of the addresses: a map, as nft takes a bare hash for an address in the host's byte order. */
#define UDP_SOURCES 1000

gboolean pnv_udp_sources_install(const char *uuid, const char *tun, GError **error)
{
    g_autoptr(GString) map = g_string_new(NULL);
    g_autofree char *script = NULL;

    g_return_val_if_fail(pnv_uuid_valid(uuid), FALSE);
    for (guint i = 0; i < UDP_SOURCES; i++)
        g_string_append_printf(map, "%s%u : 198.19.%u.%u", i ? ", " : "", i, i / 250, i % 250 + 1);
    script = g_strdup_printf("add table inet plasma_nm_vpn\n"
                             "add chain inet plasma_nm_vpn src-%1$s { type nat hook postrouting priority srcnat - 10; "
                             "policy accept; }\n"
                             "flush chain inet plasma_nm_vpn src-%1$s\n"
                             "add rule inet plasma_nm_vpn src-%1$s oifname != \"%2$s\" return\n"
                             "add rule inet plasma_nm_vpn src-%1$s meta mark and 0xff000000 == 0x52000000 return\n"
                             "add rule inet plasma_nm_vpn src-%1$s meta nfproto ipv4 udp dport { 53, 443, 853 } "
                             "snat ip to jhash ip daddr mod %3$d map { %4$s }\n"
                             "add rule inet plasma_nm_vpn src-%1$s meta nfproto ipv6 udp dport { 53, 443, 853 } "
                             "snat ip6 to ip6 daddr & ::ffff:ffff:ffff:ffff:ffff:ffff | fd70:6e76::\n",
                             uuid, tun, UDP_SOURCES, map->str);
    return pnv_nft_run(script, error);
}

/* Idempotent: destroy, unlike delete, does not fail on a chain that is not there. */
void pnv_guard_remove(const char *uuid)
{
    g_autofree char *script = NULL;
    g_autoptr(GError) error = NULL;

    g_return_if_fail(pnv_uuid_valid(uuid));
    script = g_strdup_printf("add table inet plasma_nm_vpn\n"
                             "destroy chain inet plasma_nm_vpn guard-out-%1$s\n"
                             "destroy chain inet plasma_nm_vpn guard-fwd-%1$s\n"
                             "destroy chain inet plasma_nm_vpn src-%1$s\n",
                             uuid);
    if (!pnv_nft_run(script, &error))
        g_warning("[%s] cannot remove the DNS and IPv6 guard: %s", uuid, error->message);
    own_set_remove(uuid);
}

static gboolean block_install(const char *prefix, const char *uuid, PnvLan lan, const PnvOwnCore *own,
                              GError **error);

gboolean pnv_killswitch_install(const char *uuid, PnvLan lan, const PnvOwnCore *own, GError **error)
{
    return block_install("ks-", uuid, lan, own, error);
}

/* The same rules under other names, for the moment the VPN steps aside (5.5); removed by the daemon, orphan
 * cleanup and --daemon-gone whatever the markers say. */
gboolean pnv_temp_block_install(const char *uuid, PnvLan lan, const PnvOwnCore *own, GError **error)
{
    return block_install("tb-", uuid, lan, own, error);
}

void pnv_temp_block_remove(const char *uuid)
{
    g_autofree char *script = g_strdup_printf("add table inet plasma_nm_vpn\n"
                                              "destroy chain inet plasma_nm_vpn tb-out-%s\n"
                                              "destroy chain inet plasma_nm_vpn tb-fwd-%s\n",
                                              uuid, uuid);
    pnv_nft_run(script, NULL);
    own_set_remove(uuid);
}

static gboolean block_install(const char *prefix, const char *uuid, PnvLan lan, const PnvOwnCore *own,
                              GError **error)
{
    const char *template;
    g_autofree char *script = NULL;

    g_return_val_if_fail(pnv_uuid_valid(uuid), FALSE);
    if (!(template = pnv_data_file(PNV_DATA_DIR "/killswitch.nft", error)))
        return FALSE;
    script = expand(template, uuid, own, prefix, lan);
    return pnv_nft_run(script, error);
}

/* The forced applications under the kill switch's block (11.12): after a session that forced them ends without an
 * explicit disconnect (a give-up, the daemon's death), every socket of the owner's is tagged and dropped off the
 * forced paths of other sessions, lo and, with allow-lan, the local network as the kill switch allows it (DNS
 * excepted): with no watcher left to tell units apart, the whole of the owner's. Names of their own, so that Clear
 * of a session that is up leaves its own forced chains; removed with the block (Clear, a successful connect). */
gboolean pnv_forced_block_install(const char *uuid, guint uid, gboolean allow_lan, GError **error)
{
    g_autoptr(GString) script = g_string_new("add table inet plasma_nm_vpn\n"
                                             "add set inet plasma_nm_vpn forced_ifs { type ifname; }\n");

    g_return_val_if_fail(pnv_uuid_valid(uuid), FALSE);
    g_string_append_printf(script,
                           "add chain inet plasma_nm_vpn fbt-%1$s { type filter hook output priority mangle + 10; "
                           "policy accept; }\n"
                           "flush chain inet plasma_nm_vpn fbt-%1$s\n"
                           "add rule inet plasma_nm_vpn fbt-%1$s meta skuid %2$u meta mark set meta mark or 0x00000100 "
                           "ct mark set ct mark or 0x00000100\n"
                           "add chain inet plasma_nm_vpn fbd-%1$s { type filter hook postrouting priority -300; "
                           "policy accept; }\n"
                           "flush chain inet plasma_nm_vpn fbd-%1$s\n"
                           "add rule inet plasma_nm_vpn fbd-%1$s meta mark and 0x00000100 == 0x0 ct mark and "
                           "0x00000100 == 0x0 return\n"
                           "add rule inet plasma_nm_vpn fbd-%1$s oifname \"lo\" return\n"
                           "add rule inet plasma_nm_vpn fbd-%1$s oifname @forced_ifs return\n"
                           "add rule inet plasma_nm_vpn fbd-%1$s meta l4proto { tcp, udp } th dport { 53, 853 } "
                           "counter drop\n",
                           uuid, uid);
    if (allow_lan) {
        g_autofree char *chain = g_strdup_printf("fbd-%s", uuid), *lan = lan_rules(chain);
        g_string_append_printf(script, "%s\n", lan);
    }
    g_string_append_printf(script, "add rule inet plasma_nm_vpn fbd-%s counter drop\n", uuid);
    return pnv_nft_run(script->str, error);
}

gboolean pnv_forced_block_present(const char *uuid)
{
    g_autofree char *chain = g_strdup_printf("fbd-%s", uuid);
    g_autoptr(GSubprocess) nft = g_subprocess_new(G_SUBPROCESS_FLAGS_STDOUT_SILENCE | G_SUBPROCESS_FLAGS_STDERR_SILENCE,
                                                  NULL, NFT, "list", "chain", "inet", "plasma_nm_vpn", chain, NULL);

    return nft && g_subprocess_wait(nft, NULL, NULL) && g_subprocess_get_successful(nft);
}

void pnv_forced_block_remove(const char *uuid)
{
    g_autofree char *script = NULL;

    g_return_if_fail(pnv_uuid_valid(uuid));
    script = g_strdup_printf("add table inet plasma_nm_vpn\ndestroy chain inet plasma_nm_vpn fbt-%1$s\n"
                             "destroy chain inet plasma_nm_vpn fbd-%1$s\n",
                             uuid);
    pnv_nft_run(script, NULL);
}

void pnv_killswitch_remove(const char *uuid)
{
    g_autofree char *script = NULL;
    g_autoptr(GError) error = NULL;

    g_return_if_fail(pnv_uuid_valid(uuid));
    script = g_strdup_printf("add table inet plasma_nm_vpn\n"
                             "destroy chain inet plasma_nm_vpn ks-out-%s\n"
                             "destroy chain inet plasma_nm_vpn ks-fwd-%s\n",
                             uuid, uuid);
    if (!pnv_nft_run(script, &error))
        g_warning("[%s] cannot remove the kill switch: %s", uuid, error->message);
    own_set_remove(uuid);
}

/* Whether this profile's kill switch chains exist (left over by an earlier session, 5.2). */
gboolean pnv_killswitch_present(const char *uuid)
{
    g_autofree char *chain = g_strdup_printf("ks-out-%s", uuid);
    g_autoptr(GSubprocess) nft = g_subprocess_new(G_SUBPROCESS_FLAGS_STDOUT_SILENCE | G_SUBPROCESS_FLAGS_STDERR_SILENCE,
                                                  NULL, NFT, "list", "chain", "inet", "plasma_nm_vpn", chain, NULL);

    return nft && g_subprocess_wait(nft, NULL, NULL) && g_subprocess_get_successful(nft);
}

GStrv pnv_killswitch_list(void)
{
    g_autoptr(GSubprocess) nft = g_subprocess_new(G_SUBPROCESS_FLAGS_STDOUT_PIPE | G_SUBPROCESS_FLAGS_STDERR_SILENCE,
                                                  NULL, NFT, "list", "table", "inet", "plasma_nm_vpn", NULL);
    g_autofree char *out = NULL;
    g_autoptr(GStrvBuilder) uuids = g_strv_builder_new();
    g_auto(GStrv) lines = NULL;

    if (nft && g_subprocess_communicate_utf8(nft, NULL, NULL, &out, NULL, NULL) && out) {
        lines = g_strsplit(out, "\n", -1);
        for (GStrv l = lines; *l; l++) {
            const char *at = strstr(*l, "chain ks-out-");
            g_autofree char *uuid = at ? g_strndup(at + strlen("chain ks-out-"), 36) : NULL;
            if (uuid && pnv_uuid_valid(uuid))
                g_strv_builder_add(uuids, uuid);
        }
    }
    return g_strv_builder_end(uuids);
}

/* The exemption of this release's cores, as the templates carry it: a chain that rejects lets them through first.
 * The comment marks it, so a chain without it is known to come from another release. A later release with a
 * different exemption gives it a new mark and adds it; it never removes or rewrites this one (design.md,
 * "Packages", item "Removal and upgrades"). */
#define CORES_MARK "pnv-cores-2"
const char pnv_cores_rule[] = "socket cgroupv2 level 2 @cores return comment \"" CORES_MARK "\"";
/* Frozen with its name and type (8.1): every release's templates and chains refer to it. */
static const char cores_set[] = "add table inet plasma_nm_vpn\nadd set inet plasma_nm_vpn cores { type cgroupsv2; }\n";

/* The chains that reject: the cores only send, so their exemption is in the output chains; direct traffic is also
 * forwarded (9.14). */
static const char *const out_prefixes[] = {"guard-out-", "ks-out-", "tb-out-", NULL};
static const char *const all_prefixes[] = {"guard-out-", "ks-out-", "tb-out-", "guard-fwd-", "ks-fwd-", "tb-fwd-", NULL};

static gboolean exempt_chain(const char *name, const char *const *prefixes)
{
    for (const char *const *p = prefixes; *p; p++)
        if (g_str_has_prefix(name, *p) && pnv_uuid_valid(name + strlen(*p)))
            return TRUE;
    return FALSE;
}

static JsonObject *member(JsonObject *o, const char *name)
{
    return json_object_has_member(o, name) ? json_object_get_object_member(o, name) : NULL;
}

/* The chains of our table that reject but lack the rule marked so: those of another release's blocks and of its
 * sessions still running through an upgrade (their guard chains are never reloaded). */
static GStrv chains_without(const char *mark, const char *const *prefixes, GError **error)
{
    g_autoptr(GSubprocess) nft = g_subprocess_new(G_SUBPROCESS_FLAGS_STDOUT_PIPE | G_SUBPROCESS_FLAGS_STDERR_SILENCE,
                                                  error, NFT, "-j", "list", "table", "inet", "plasma_nm_vpn", NULL);
    g_autofree char *out = NULL;
    g_autoptr(JsonParser) parser = json_parser_new();
    g_autoptr(GHashTable) chains = g_hash_table_new(g_str_hash, g_str_equal);
    g_autoptr(GStrvBuilder) missing = g_strv_builder_new();
    JsonArray *items;

    if (!nft || !g_subprocess_communicate_utf8(nft, NULL, NULL, &out, NULL, error))
        return NULL;
    if (!g_subprocess_get_successful(nft) || !out || !*out) /* no table: nothing to bring up to date */
        return g_strv_builder_end(missing);
    if (!json_parser_load_from_data(parser, out, -1, error))
        return NULL;
    items = json_object_get_array_member(json_node_get_object(json_parser_get_root(parser)), "nftables");
    for (guint i = 0; items && i < json_array_get_length(items); i++) {
        JsonObject *item = json_array_get_object_element(items, i), *o;
        const char *name;

        /* Each item holds one of table, chain, rule…: the getters warn about a missing member. */
        if ((o = member(item, "chain")) && (name = json_object_get_string_member_with_default(o, "name", NULL)) &&
            exempt_chain(name, prefixes) && !g_hash_table_contains(chains, name))
            g_hash_table_insert(chains, (gpointer)name, GINT_TO_POINTER(FALSE));
        if ((o = member(item, "rule")) &&
            g_strcmp0(json_object_get_string_member_with_default(o, "comment", NULL), mark) == 0 &&
            (name = json_object_get_string_member_with_default(o, "chain", NULL)) && exempt_chain(name, prefixes))
            g_hash_table_insert(chains, (gpointer)name, GINT_TO_POINTER(TRUE));
    }
    GHashTableIter it;
    gpointer name, marked;
    g_hash_table_iter_init(&it, chains);
    while (g_hash_table_iter_next(&it, &name, &marked))
        if (!GPOINTER_TO_INT(marked))
            g_strv_builder_add(missing, name);
    return g_strv_builder_end(missing);
}

gboolean pnv_nft_exempt_cores(GError **error)
{
    g_autoptr(GError) last = NULL;

    /* Before any core starts: systemd skips a missing set silently (8.9). add never recreates an existing one. */
    if (!pnv_nft_run(cores_set, error))
        return FALSE;
    /* One transaction; an old daemon replacing a chain in between makes it fail, so it is retried. */
    for (int attempt = 0; attempt < 3; attempt++) {
        g_auto(GStrv) chains = chains_without(CORES_MARK, out_prefixes, error);
        g_autoptr(GString) script = g_string_new(NULL);

        if (!chains)
            return FALSE;
        if (!*chains)
            return TRUE;
        for (GStrv c = chains; *c; c++)
            g_string_append_printf(script, "insert rule inet plasma_nm_vpn %s %s\n", *c, pnv_cores_rule);
        g_clear_error(&last);
        if (pnv_nft_run(script->str, &last))
            return TRUE;
    }
    g_propagate_error(error, g_steal_pointer(&last));
    return FALSE;
}

GStrv pnv_nft_chains_without(const char *mark, GError **error)
{
    return chains_without(mark, all_prefixes, error);
}

gboolean pnv_nft_core_exempt(const char *unit, GError **error)
{
    g_autofree char *element = g_strdup_printf("{ \"system.slice/%s\" }", unit);
    g_autofree char *get = g_strdup_printf("get element inet plasma_nm_vpn cores %s\n", element);
    g_autofree char *add = g_strdup_printf("%sadd element inet plasma_nm_vpn cores %s\n", cores_set, element);

    if (pnv_nft_run(get, NULL))
        return TRUE;
    g_warning("%s was not in the cores set (was the table flushed?): adding it", unit);
    return pnv_nft_run(add, error);
}
