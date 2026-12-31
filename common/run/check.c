/* SPDX-License-Identifier: MIT */
/* nmvpn --status and --check (0.10.0): which VPN of ours is up, and which way an address goes. Both only ask, as the
 * user: NetworkManager, the kernel's routes and the lists the daemons route by. */
#include <string.h>
#include <unistd.h>

#include "pnv-daemon.h"
#include "pnv-lists.h"
#include "pnv-way.h"
#include "run.h"

#define IP "/usr/sbin/ip"
#define SERVICE_PREFIX "org.freedesktop.NetworkManager.pnv."

typedef struct {
    const char *name, *uuid;
    NMSettingVpn *vpn; /* NULL: another user's, not shown to this one */
    gboolean leads;    /* the default route is its own, not some subnets only */
    gboolean ipv6;
    gboolean rules_off; /* for now everything goes through it */
    gboolean no_queries;
} Tunnel;

static gboolean has_line(const char *const *lines, const char *line)
{
    return g_strv_contains(lines, line);
}

static gboolean carries_ipv6(NMActiveConnection *ac)
{
    NMIPConfig *config = nm_active_connection_get_ip6_config(ac);
    GPtrArray *addresses = config ? nm_ip_config_get_addresses(config) : NULL;

    for (guint i = 0; addresses && i < addresses->len; i++) {
        g_autoptr(GInetAddress) a = g_inet_address_new_from_string(nm_ip_address_get_address(addresses->pdata[i]));
        if (a && !g_inet_address_get_is_link_local(a))
            return TRUE;
    }
    return FALSE;
}

/* Those of ours that are up. */
static GArray *tunnels(NMClient *client)
{
    const GPtrArray *active = nm_client_get_active_connections(client);
    GArray *out = g_array_new(FALSE, FALSE, sizeof(Tunnel));

    for (guint i = 0; i < active->len; i++) {
        NMActiveConnection *ac = active->pdata[i];
        NMConnection *c = NM_CONNECTION(nm_active_connection_get_connection(ac));
        NMSettingVpn *vpn = c ? nm_connection_get_setting_vpn(c) : NULL;
        NMSettingIPConfig *ip4 = c ? nm_connection_get_setting_ip4_config(c) : NULL;
        const char *service = vpn ? nm_setting_vpn_get_service_type(vpn) : NULL;
        g_auto(GStrv) lines = NULL;
        const char *banner;
        PnvSessionStatus session;
        Tunnel t = {nm_active_connection_get_id(ac), nm_active_connection_get_uuid(ac), vpn};

        if (!NM_IS_VPN_CONNECTION(ac) || nm_active_connection_get_state(ac) != NM_ACTIVE_CONNECTION_STATE_ACTIVATED ||
            (vpn ? !service || !g_str_has_prefix(service, SERVICE_PREFIX) : !pnv_session_status_read(t.uuid, &session)))
            continue;
        banner = nm_vpn_connection_get_banner(NM_VPN_CONNECTION(ac));
        lines = g_strsplit(banner ? banner : "", "\n", -1);
        t.leads = !ip4 || !nm_setting_ip_config_get_never_default(ip4);
        t.ipv6 = carries_ipv6(ac);
        t.rules_off = has_line((const char *const *)lines, PNV_BANNER_ROUTING_FULL) ||
                      has_line((const char *const *)lines, PNV_BANNER_RESOLVER_DOWN) ||
                      has_line((const char *const *)lines, PNV_BANNER_SET_FULL);
        t.no_queries = has_line((const char *const *)lines, PNV_BANNER_NO_QUERIES);
        g_array_append_val(out, t);
    }
    return out;
}

static const char *why_blocked(const char *reason)
{
    return g_strcmp0(reason, "gave-up") == 0          ? "the connection could not be restored"
           : g_strcmp0(reason, "daemon-gone") == 0    ? "the VPN service stopped unexpectedly"
           : g_strcmp0(reason, "network-change") == 0 ? "the network changed"
           : g_strcmp0(reason, "inherited") == 0      ? "the last connection attempt did not succeed"
                                                      : "the connection is down";
}

static void describe(const Tunnel *t)
{
    const char *routing = t->vpn ? nm_setting_vpn_get_data_item(t->vpn, "routing") : NULL;
    const char *list = pnv_way_list(routing);

    if (!t->vpn) {
        g_print("“%s” is up: another user's connection.\n", t->name);
        return;
    }
    g_print("“%s” is up: %s, %s%s; the kill switch is %s.\n", t->name,
            pnv_service_name(nm_setting_vpn_get_service_type(t->vpn)),
            !t->leads                   ? "for its own subnets only"
            : !list                     ? "all traffic through the VPN"
            : g_str_equal(list, "ru")   ? "all except Russian sites"
                                        : "only blocked sites",
            t->leads && list && t->rules_off ? " (off for now: all traffic through the VPN)" : "",
            g_strcmp0(nm_setting_vpn_get_data_item(t->vpn, "kill-switch"), "yes") == 0 ? "on" : "off");
}

int status(void)
{
    g_autoptr(GError) error = NULL;
    g_autoptr(NMClient) client = nm_client_new(NULL, &error);
    g_autoptr(GArray) up = NULL;
    g_auto(GStrv) blocks = pnv_status_list();
    guint standing = 0;

    if (!client)
        return refuse("cannot ask NetworkManager: %s", error->message);
    up = tunnels(client);
    for (guint i = 0; i < up->len; i++)
        describe(&g_array_index(up, Tunnel, i));
    if (!up->len)
        g_print("No VPN connection of plasma-nm-vpn is up.\n");
    for (char **uuid = blocks; *uuid; uuid++) {
        NMRemoteConnection *c = nm_client_get_connection_by_uuid(client, *uuid);
        g_autofree char *reason = pnv_status_reason(*uuid);
        gboolean live = FALSE;
        for (guint i = 0; i < up->len; i++)
            live |= g_strcmp0(g_array_index(up, Tunnel, i).uuid, *uuid) == 0;
        if (live)
            continue;
        standing++;
        g_print("The kill switch of “%s”, which is not up, blocks the traffic: %s.\n",
                c ? nm_connection_get_id(NM_CONNECTION(c)) : *uuid, why_blocked(reason));
    }
    return up->len ? 0 : standing ? 2 : 1;
}

/* The rules of pnv_way() by its enum, then the check's own. */
enum {
    OWN_SUBNETS = PNV_WAY_NOT_BLOCKED + 1,
    OWN_ROUTE,
    NO_VPN,
    KILL_SWITCH,
    NO_ROUTE,
    NOT_SHOWN,
    NOT_FOUND,
    NOT_AN_ADDRESS,
};

static const struct {
    const char *name, *why;
} rules[] = {
    [PNV_WAY_ALL] = {"all", "all traffic goes there"},
    [PNV_WAY_PUBLIC_DNS] = {"public-dns", "public DNS servers always go through the VPN"},
    [PNV_WAY_NO_IPV6] = {"no-ipv6", "the VPN carries no IPv6, and past it IPv6 is blocked"},
    [PNV_WAY_YOURS] = {"your-list", "it is in your lists"},
    [PNV_WAY_RUSSIAN_NAME] = {"russian-name", "names in .ru, .su and .рф go directly in this mode"},
    [PNV_WAY_RUSSIAN] = {"russian", "it is in the list of Russian addresses"},
    [PNV_WAY_NOT_RUSSIAN] = {"not-russian", "it is not in the list of Russian addresses"},
    [PNV_WAY_BLOCKED] = {"blocked", "it is in the list of blocked sites"},
    [PNV_WAY_NOT_BLOCKED] = {"not-blocked", "it is not in the list of blocked sites"},
    [OWN_SUBNETS] = {"own-subnets", "it is in the connection's own subnets"},
    [OWN_ROUTE] = {"own-route", "this computer has a route of its own there, to a local or private network or to the VPN "
                                "server itself"},
    [NO_VPN] = {"no-vpn", "no VPN connection of plasma-nm-vpn is up"},
    [KILL_SWITCH] = {"kill-switch", "the kill switch of a connection that is down blocks it"},
    [NO_ROUTE] = {"no-route", "there is no route to it"},
    [NOT_SHOWN] = {"not-shown", "the rules of another user's connection are not shown to you"},
    [NOT_FOUND] = {"not-found", "the name is not found (DNS)"},
    [NOT_AN_ADDRESS] = {"not-an-address", "this is not a site or an address"},
};

enum { UNKNOWN = PNV_WAY_NOWHERE + 1 };
static const char *const ways[] = {"through", "past", "nowhere", "unknown"};

typedef struct {
    char *site, *address, *interface, *entry;
    const char *connection; /* the client's */
    int way, rule;
} Answer;

static void answer_clear(Answer *a)
{
    g_free(a->site);
    g_free(a->address);
    g_free(a->interface);
    g_free(a->entry);
}
G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC(Answer, answer_clear)

/* The interface the kernel sends this user's packets to, NULL without a route. */
static char *route(const char *address)
{
    g_autofree char *uid = g_strdup_printf("%u", getuid()), *out = NULL;
    g_autoptr(GSubprocess) ip = g_subprocess_new(G_SUBPROCESS_FLAGS_STDOUT_PIPE | G_SUBPROCESS_FLAGS_STDERR_SILENCE,
                                                 NULL, IP, "-j", "route", "get", address, "uid", uid, NULL);
    g_autoptr(JsonParser) parser = json_parser_new();
    JsonNode *root;
    JsonArray *routes;

    if (!ip || !g_subprocess_communicate_utf8(ip, NULL, NULL, &out, NULL, NULL) || !out ||
        !json_parser_load_from_data(parser, out, -1, NULL) || !(root = json_parser_get_root(parser)) ||
        !JSON_NODE_HOLDS_ARRAY(root))
        return NULL;
    routes = json_node_get_array(root);
    return json_array_get_length(routes)
               ? g_strdup(json_object_get_string_member_with_default(json_array_get_object_element(routes, 0), "dev", NULL))
               : NULL;
}

/* sing-box reads the very files the daemons route by; it says nothing where none matches. */
static gboolean listed(const char *list, const char *value)
{
    g_autoptr(GDir) dir = g_dir_open(PNV_LISTS_STORE, 0, NULL);
    g_autofree char *prefix = g_strconcat(list, ".", NULL);
    const char *file;

    while (dir && (file = g_dir_read_name(dir))) {
        g_autofree char *path = g_build_filename(PNV_LISTS_STORE, file, NULL), *out = NULL;
        g_autoptr(GSubprocess) match = NULL;

        if (!g_str_has_prefix(file, prefix) || !g_str_has_suffix(file, ".srs"))
            continue;
        match = g_subprocess_new(G_SUBPROCESS_FLAGS_STDOUT_PIPE | G_SUBPROCESS_FLAGS_STDERR_MERGE, NULL,
                                 PNV_CORE_DIR "/sing-box", "rule-set", "match", "-f", "binary", path, value, NULL);
        if (match && g_subprocess_communicate_utf8(match, NULL, NULL, &out, NULL, NULL) && out &&
            strstr(out, "match rules"))
            return TRUE;
    }
    return FALSE;
}

/* IPv4 first, as programs mostly end up with it. */
static GInetAddress *look_up(const char *site)
{
    g_autoptr(GResolver) resolver = g_resolver_get_default();
    GList *found = g_resolver_lookup_by_name(resolver, site, NULL, NULL);
    GInetAddress *address = NULL;

    for (GList *l = found; l; l = l->next)
        if (!address || (g_inet_address_get_family(address) == G_SOCKET_FAMILY_IPV6 &&
                         g_inet_address_get_family(l->data) == G_SOCKET_FAMILY_IPV4))
            address = l->data;
    if (address)
        g_object_ref(address);
    g_resolver_free_addresses(found);
    return address;
}

static gboolean local_ipv6(GInetAddress *address)
{
    return g_inet_address_get_is_link_local(address) || (g_inet_address_to_bytes(address)[0] & 0xfe) == 0xfc;
}

static void decide(Answer *a, int way, int rule)
{
    a->way = way;
    a->rule = rule;
}

static void by_rules(Answer *a, const Tunnel *t, GInetAddress *address)
{
    const char *(*item)(NMSettingVpn *, const char *) = nm_setting_vpn_get_data_item;
    PnvWayRules r = {t->rules_off ? NULL : item(t->vpn, "routing"), item(t->vpn, "proxied-domains"),
                     item(t->vpn, "proxied-subnets"), item(t->vpn, "direct-domains"), item(t->vpn, "direct-subnets"),
                     g_str_equal(nm_setting_vpn_get_service_type(t->vpn), PNV_SERVICE_AMNEZIAWG), t->ipv6};
    const char *list = pnv_way_list(r.routing), *name = r.amneziawg && t->no_queries ? NULL : a->site;
    PnvWayListed in = {0};
    PnvWay way;

    if (list) {
        in.address = listed(list, a->address);
        if (name && r.amneziawg)
            in.blocked_name = listed("blocked", name);
        else if (name)
            in.name = listed(list, name);
    }
    way = pnv_way(&r, name, address, &in);
    decide(a, way.to, way.rule);
    a->entry = way.entry;
}

static void find(Answer *a, NMClient *client, const char *typed)
{
    g_autofree char *host = pnv_way_host(typed);
    g_autoptr(GInetAddress) address = host ? g_inet_address_new_from_string(host) : NULL;
    g_autoptr(GArray) up = tunnels(client);
    g_auto(GStrv) blocks = pnv_status_list();
    const Tunnel *into = NULL, *leading = NULL;
    gboolean blocked = !up->len && *blocks;

    if (!host)
        return decide(a, UNKNOWN, NOT_AN_ADDRESS);
    if (!address) {
        a->site = g_strdup(host);
        if (!(address = look_up(host)))
            return blocked ? decide(a, PNV_WAY_NOWHERE, KILL_SWITCH) : decide(a, UNKNOWN, NOT_FOUND);
    }
    a->address = g_inet_address_to_string(address);
    a->interface = route(a->address);
    for (guint i = 0; i < up->len; i++) {
        const Tunnel *t = &g_array_index(up, Tunnel, i);
        char tun[IFNAMSIZ];
        pnv_tun_name(t->uuid, tun);
        if (g_strcmp0(tun, a->interface) == 0)
            into = t;
        if (t->leads)
            leading = t;
    }
    /* Without IPv6 in the VPN the kernel's route is still the network's, and the daemon's guard drops it there. */
    if (!into && leading && !leading->ipv6 && g_inet_address_get_family(address) == G_SOCKET_FAMILY_IPV6 &&
        !local_ipv6(address))
        into = leading;
    if (into)
        a->connection = into->name;
    if (into && !into->vpn)
        decide(a, UNKNOWN, NOT_SHOWN);
    else if (into && !into->leads)
        decide(a, PNV_WAY_THROUGH, OWN_SUBNETS);
    else if (into)
        by_rules(a, into, address);
    else if (!a->interface)
        decide(a, PNV_WAY_NOWHERE, NO_ROUTE);
    else if (blocked)
        decide(a, PNV_WAY_NOWHERE, KILL_SWITCH);
    else
        decide(a, PNV_WAY_PAST, up->len ? OWN_ROUTE : NO_VPN);
}

static void print_json(const Answer *a)
{
    const char *const members[][2] = {{"site", a->site},         {"address", a->address},       {"interface", a->interface},
                                      {"entry", a->entry},       {"connection", a->connection}, {"way", ways[a->way]},
                                      {"rule", rules[a->rule].name}};
    g_autoptr(JsonObject) object = json_object_new();
    g_autoptr(JsonNode) node = json_node_new(JSON_NODE_OBJECT);
    g_autofree char *text = NULL;

    for (guint i = 0; i < G_N_ELEMENTS(members); i++)
        if (members[i][1])
            json_object_set_string_member(object, members[i][0], members[i][1]);
    json_node_set_object(node, object);
    text = json_to_string(node, FALSE);
    g_print("%s\n", text);
}

static void print_text(const Answer *a, const char *typed)
{
    g_autofree char *what = a->site && a->address ? g_strdup_printf("%s (%s)", a->site, a->address)
                                                  : g_strdup(a->site ? a->site : a->address ? a->address : typed);
    g_autofree char *entry = a->entry ? g_strdup_printf("“%s” is in your lists", a->entry) : NULL;
    const char *why = entry ? entry : rules[a->rule].why;

    if (a->way == UNKNOWN)
        g_printerr("nmvpn: %s: %s\n", what, why);
    else if (a->way == PNV_WAY_NOWHERE)
        g_print("%s goes nowhere: %s.\n", what, why);
    else if (a->way == PNV_WAY_THROUGH)
        g_print("%s goes through the VPN “%s”: %s.\n", what, a->connection, why);
    else if (a->connection)
        g_print("%s goes past the VPN “%s”, directly: %s.\n", what, a->connection, why);
    else if (a->rule == OWN_ROUTE)
        g_print("%s goes past the VPN, through %s: %s.\n", what, a->interface, why);
    else
        g_print("%s goes directly: %s.\n", what, why);
}

int check(const char *typed, gboolean json)
{
    g_autoptr(GError) error = NULL;
    g_autoptr(NMClient) client = nm_client_new(NULL, &error);
    g_auto(Answer) answer = {0};

    if (!client)
        return refuse("cannot ask NetworkManager: %s", error->message);
    find(&answer, client, typed);
    if (json)
        print_json(&answer);
    else
        print_text(&answer, typed);
    return answer.way == UNKNOWN ? FAILED : answer.way;
}
