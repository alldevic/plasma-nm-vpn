/* SPDX-License-Identifier: MIT */
/* The session internals, shared by plugin.c and core.c. */
#ifndef PNV_SESSION_H
#define PNV_SESSION_H

#include <arpa/inet.h>

#include "pnv-daemon.h"

struct PnvSession {
    NMVpnServicePlugin *plugin;
    NMConnection *connection;
    const PnvProtocol *protocol;
    PnvProfile *profile;
    GPtrArray *cleanups;
    char *uuid;
    char *run_dir;
    char *scope, *guard, *core;
    char tun[IFNAMSIZ];
    char *server_ip;
    gboolean server_literal;
    guint32 network;  /* the reserved /30, host byte order */
    guint32 tun_address;
    guint tun_prefix;
    char tun_cidr[24];
    gboolean has_ip6;      /* HAS_IP6 and an Ip6Config (8.6) */
    PnvCidr6 tun6;         /* the TUN's IPv6 address and the prefix NM gets */
    const GArray *routes6; /* the tunnel's IPv6 routes (PnvCidr6); NULL: all IPv6 */
    char tun6_cidr[INET6_ADDRSTRLEN + 4];
    /* The server's IPv6 egress (9.9): wanted, the profile asks for IPv6 and the probe decides; off, rejected in nft
     * after a negative probe while NM held IPv6; banner, the degraded state for the Config. */
    gboolean ipv6_wanted, ipv6_off, ipv6_probing;
    gboolean config_sent; /* a Config went to NM in this session */
    /* Routing (9.12): the verified paths of the list's files for this core start; fallback, the full tunnel because
     * the list is not usable (the banner says so); the store watched meanwhile. */
    GStrv rule_sets;
    gboolean routing_fallback;
    const char *routing_ext;
    GFileMonitor *lists_monitor;
    gint64 lists_published; /* the publication of the list in use */
    guint direct_timer;     /* AmneziaWG's direct path: the shared exemption checked again (9.14) */
    gboolean direct_tables[3]; /* the slot's tables in use: direct traffic, answers, private networks (0.8.1) */
    guint route_source;        /* rtnetlink: the parent's default route comes back or changes (0.8.1) */
    int route_fd;
    guint route_timer;
    gboolean direct_lists;  /* the lists' marking is in place (AmneziaWG); else, the applications' alone (10.20) */
    /* AmneziaWG's session resolver (10.14): its address (host byte order, 0: none), root's end of its link and the
     * watch of its service. */
    guint32 resolver_address;
    int link_fd;
    guint link_source, resolver_watch;
    GHashTable *link_peers; /* fd → its source id, 0 while paused by the rate limit */
    /* Root's side (10.15): the rules, the direct elements added (key → expiry), the domain rules off for this core
     * start, the rate limit's window, the list's prefixes that go through the tunnel. */
    struct _PnvResRules *res_rules;
    GHashTable *res_direct;
    gboolean resolver_down;
    gint64 rate_window;
    guint rate_count, rate_timer;
    GArray *held4, *held6;
    GStrv resolver_servers;
    /* The domain rules' degraded state for the banner (10.17), NULL: none; the records since the core start and the
     * check that some came. */
    const char *domain_banner;
    /* Applications (10.19): the watcher, and its degraded state for the banner, NULL: none. */
    struct PnvAppWatch *apps;
    const char *apps_banner;
    /* Applications forced through the tunnel (11.9): wanted (proxied-apps in a split mode, allowed at Connect), and
     * in place; the forced TUN and its /30. */
    gboolean forced_wanted, forced;
    char forced_tun[IFNAMSIZ]; /* empty with forced_source: the main TUN */
    guint32 forced_network;
    char forced_cidr[24];
    char forced_source[16]; /* the first address of the /30 (11.10) */
    guint res_records, quiet_timer;
    gint64 names_published; /* of the compiled names the resolver maps, 0: none */
    gboolean names_missing; /* the resolver runs without them: the lists are updated once the session is up */
    PnvIpv6Cache ipv6_cache;
    const char *banner;
    /* The fetch inbound of the proxy cores (9.9): a SOCKS5 inbound on 127.0.0.1:fetch_port, routed to the proxy. */
    guint fetch_port;
    char fetch_password[33];
    char *parent;
    NMClient *client;
    NMActiveConnection *ac;
    guint core_watch;
    gboolean core_ready;
    char *test_hook;
    gboolean kill_switch;          /* the kill switch chains were installed by this session */
    gboolean inherited;            /* working under the chains of an earlier session, until success */
    gboolean give_up;              /* set before nm_vpn_service_plugin_failure, which calls disconnect */
    guint deactivation_reason;     /* NMActiveConnectionStateReason seen on the VPN connection, 0: none */
    gboolean live_started, live_succeeded, live_stopped;
    guint live_failures, live_timer;
    /* The reconnect cycle (5.5). */
    gboolean cycle_active, cycle_redo;
    guint cycle_attempt, cycle_timer, sleep_watch, cycle_count;
    gint64 cycle_deadline;
    char *cycle_trigger;
    gboolean reparenting;  /* waiting for NM to assign a parent device (5.5) */
    gint64 reparent_deadline;
    gboolean temp_block;   /* the temporary block chain is installed */
    guint pending_timer;
};

/* Steps 1 and 2 of Connect (design.md, "Core supervision and cleanup"), then resolution and the TUN. */
gboolean pnv_session_prepare(PnvSession *s, GError **error);
void pnv_session_send_config(PnvSession *s);
/* After the core has started: the IPv6 probe if the session wants it, then the Config (now, or after the probe
 * when the profile has no fresh result). */
void pnv_session_configure(PnvSession *s);
void pnv_session_succeeded(PnvSession *s);
void pnv_session_reconnect(PnvSession *s, const char *trigger);
void pnv_session_stop_core(PnvSession *s);
gboolean pnv_session_default_route(PnvSession *s);
/* Starts the lists update without waiting (routing.c, 9.12). */
void pnv_session_lists_update(PnvSession *s);
#ifdef PNV_TEST_HOOKS
gboolean pnv_test_hook(PnvSession *s, const char *name);
#endif

#endif
