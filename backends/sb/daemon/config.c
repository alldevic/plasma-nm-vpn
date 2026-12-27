/* SPDX-License-Identifier: MIT */
/* The sing-box configs: the template of each protocol for the pinned core version, filled from the validated
 * profile and the session. Only this generated config reaches the core. The TUN inbound, the interface binding
 * and extra are the same for every protocol (8.12). */
#include <arpa/inet.h>

#include "config.h"

static JsonObject *object(JsonObject *parent, const char *member)
{
    return json_object_get_object_member(parent, member);
}

static void set_string(JsonObject *o, const char *member, const char *value)
{
    json_object_set_string_member(o, member, value);
}

static JsonArray *strings(const GPtrArray *values)
{
    JsonArray *a = json_array_new();
    for (guint i = 0; values && i < values->len; i++)
        json_array_add_string_element(a, values->pdata[i]);
    return a;
}

/* extra goes into the outbound only; its objects merge into the generator's (tls), its other members are added.
 * The validator has already checked every path against the allowlist. */
static void merge(JsonObject *into, JsonObject *from)
{
    JsonObjectIter iter;
    const char *name;
    JsonNode *node;

    json_object_iter_init(&iter, from);
    while (json_object_iter_next(&iter, &name, &node)) {
        if (JSON_NODE_HOLDS_OBJECT(node) && json_object_has_member(into, name) &&
            JSON_NODE_HOLDS_OBJECT(json_object_get_member(into, name)))
            merge(object(into, name), json_node_get_object(node));
        else
            json_object_set_member(into, name, json_node_copy(node));
    }
}

/* 443 → server_port; anything else → server_ports with a:b ranges (a single port is a:a) and hop_interval. */
static void set_ports(JsonObject *outbound, const PnvHysteria2 *h)
{
    JsonArray *ranges;
    g_autofree char *interval = NULL;

    if (h->ports->len == 1 && g_array_index(h->ports, PnvPortRange, 0).first == g_array_index(h->ports, PnvPortRange, 0).last) {
        json_object_set_int_member(outbound, "server_port", g_array_index(h->ports, PnvPortRange, 0).first);
        return;
    }
    ranges = json_array_new();
    for (guint i = 0; i < h->ports->len; i++) {
        PnvPortRange r = g_array_index(h->ports, PnvPortRange, i);
        g_autofree char *text = g_strdup_printf("%u:%u", r.first, r.last);
        json_array_add_string_element(ranges, text);
    }
    json_object_set_array_member(outbound, "server_ports", ranges);
    interval = g_strdup_printf("%us", h->hop_interval);
    set_string(outbound, "hop_interval", interval);
}

/* The outbound with this tag, or NULL. */
static JsonObject *outbound_tagged(JsonNode *root, const char *tag)
{
    JsonArray *outbounds = json_object_get_array_member(json_node_get_object(root), "outbounds");

    for (guint i = 0; outbounds && i < json_array_get_length(outbounds); i++) {
        JsonObject *o = json_array_get_object_element(outbounds, i);
        if (o && g_strcmp0(json_object_get_string_member_with_default(o, "tag", NULL), tag) == 0)
            return o;
    }
    return NULL;
}

/* A copy of the template with the TUN inbound filled; *proxy is the outbound tagged "proxy", the one route.final
 * names, which extra goes into. */
static JsonNode *start(JsonNode *template, const PnvSbTarget *target, JsonObject **proxy, GError **error)
{
    JsonNode *root;
    JsonObject *tun;
    JsonArray *address;

    if (!JSON_NODE_HOLDS_OBJECT(template)) {
        g_set_error_literal(error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA, "the template is not a JSON object");
        return NULL;
    }
    root = json_node_copy(template);
    if (!(*proxy = outbound_tagged(root, "proxy"))) {
        g_set_error_literal(error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA, "the template has no outbound tagged proxy");
        json_node_unref(root);
        return NULL;
    }
    tun = json_array_get_object_element(json_object_get_array_member(json_node_get_object(root), "inbounds"), 0);
    set_string(tun, "interface_name", target->tun);
    address = json_array_new();
    json_array_add_string_element(address, target->tun_cidr);
    if (target->tun_cidr6)
        json_array_add_string_element(address, target->tun_cidr6);
    json_object_set_array_member(tun, "address", address);
    json_object_set_int_member(tun, "mtu", target->mtu);
    return root;
}

/* dial: the outbound that connects to the server (the proxy itself, or the one it detours through), bound to the
 * parent device; extra goes into the outbound the protocol names (the proxy's own, ShadowTLS's for ShadowTLS). */
static void add_fetch(JsonObject *config, const PnvSbTarget *target)
{
    JsonObject *inbound = json_object_new(), *user = json_object_new(), *rule = json_object_new();
    JsonObject *route = object(config, "route");
    JsonArray *users = json_array_new(), *rules;

    json_object_set_string_member(inbound, "type", "socks");
    json_object_set_string_member(inbound, "tag", "fetch");
    json_object_set_string_member(inbound, "listen", "127.0.0.1");
    json_object_set_int_member(inbound, "listen_port", target->fetch_port);
    json_object_set_string_member(user, "username", target->fetch_user);
    json_object_set_string_member(user, "password", target->fetch_password);
    json_array_add_object_element(users, user);
    json_object_set_array_member(inbound, "users", users);
    json_array_add_object_element(json_object_get_array_member(config, "inbounds"), inbound);
    if (!json_object_has_member(route, "rules"))
        json_object_set_array_member(route, "rules", json_array_new());
    rules = json_object_get_array_member(route, "rules");
    json_object_set_string_member(rule, "inbound", "fetch");
    json_object_set_string_member(rule, "outbound", "proxy");
    json_array_add_object_element(rules, rule);
}

static JsonArray *strings_of(const char *const *values)
{
    JsonArray *a = json_array_new();
    for (; values && *values; values++)
        json_array_add_string_element(a, *values);
    return a;
}

static JsonArray *ptr_strings(const GPtrArray *values)
{
    JsonArray *a = json_array_new();
    for (guint i = 0; values && i < values->len; i++)
        json_array_add_string_element(a, values->pdata[i]);
    return a;
}

static JsonArray *cidrs(const GArray *v4, const GArray *v6)
{
    JsonArray *a = json_array_new();
    char ip[INET6_ADDRSTRLEN], text[INET6_ADDRSTRLEN + 4];

    for (guint i = 0; v4 && i < v4->len; i++) {
        const PnvCidr4 *c = &g_array_index(v4, PnvCidr4, i);
        guint32 n = htonl(c->address);
        inet_ntop(AF_INET, &n, ip, sizeof ip);
        g_snprintf(text, sizeof text, "%s/%u", ip, c->prefix);
        json_array_add_string_element(a, text);
    }
    for (guint i = 0; v6 && i < v6->len; i++) {
        const PnvCidr6 *c = &g_array_index(v6, PnvCidr6, i);
        inet_ntop(AF_INET6, c->address, ip, sizeof ip);
        g_snprintf(text, sizeof text, "%s/%u", ip, c->prefix);
        json_array_add_string_element(a, text);
    }
    return a;
}

/* {"<match>": values, "outbound": outbound} or, with outbound NULL, {"<match>": values, "action": "reject"};
 * no values: no rule, NULL. */
static JsonObject *add_rule(JsonArray *rules, const char *match, JsonArray *values, const char *outbound)
{
    JsonObject *rule = json_object_new();

    if (!json_array_get_length(values)) {
        json_array_unref(values);
        json_object_unref(rule);
        return NULL;
    }
    json_object_set_array_member(rule, match, values);
    if (outbound)
        json_object_set_string_member(rule, "outbound", outbound);
    else
        json_object_set_string_member(rule, "action", "reject");
    json_array_add_object_element(rules, rule);
    return rule;
}

/* What the mode sends direct. sing-box keeps a UDP flow by its source port and routes it once, so in "all except Russian
 * sites" a port reused after a direct flow would take DNS and foreign datagrams past the tunnel: only TCP goes direct
 * there, HTTP/3 is refused so that the client goes on over TCP, and other UDP falls through to the proxy (0.6.3); with
 * proxied-udp in "only blocked sites" too (0.8.0). */
static void add_direct(JsonArray *rules, const char *match, JsonArray *values, gboolean tcp_only)
{
    JsonObject *quic = tcp_only ? add_rule(rules, match, json_array_ref(values), NULL) : NULL;
    JsonObject *direct = add_rule(rules, match, values, "direct");

    if (quic) {
        json_object_set_string_member(quic, "network", "udp");
        json_object_set_int_member(quic, "port", 443);
        json_object_set_string_member(direct, "network", "tcp");
    }
}

/* The suffixes that make "all except Russian sites" what it says: never from a list (9.4). */
static const char *const russian_suffixes[] = {"ru", "su", "xn--p1ai", NULL};
static const char *const udp[] = {"udp", NULL};

/* The profile's mode (9.5, 9.12): DNS and the fetches through the proxy before anything goes direct; the user's
 * entries before the lists, proxied before direct; direct traffic bound to the parent device; the core's own
 * resolver remote, through the proxy; destinations never overridden by the sniffer, nothing resolved by answer. */
static void add_routing(JsonObject *config, const PnvProfile *profile, const PnvSbTarget *target)
{
    gboolean except_ru = g_str_equal(profile->routing, "except-ru"), tcp_only = except_ru || profile->proxied_udp;
    JsonObject *route = object(config, "route"), *direct = json_object_new(), *dns;
    JsonObject *server = json_object_new(), *sniff = json_object_new(), *dns_rule = json_object_new();
    JsonArray *rules, *rule_set = json_array_new(), *tags = json_array_new(), *servers = json_array_new();
    guint n = 0;

    if (!json_object_has_member(config, "dns"))
        json_object_set_object_member(config, "dns", json_object_new());
    dns = object(config, "dns");
    if (!json_object_has_member(route, "rules"))
        json_object_set_array_member(route, "rules", json_array_new());
    rules = json_object_get_array_member(route, "rules");

    json_object_set_string_member(direct, "type", "direct");
    json_object_set_string_member(direct, "tag", "direct");
    if (target->parent)
        json_object_set_string_member(direct, "bind_interface", target->parent);
    json_array_add_object_element(json_object_get_array_member(config, "outbounds"), direct);

    json_object_set_string_member(server, "type", "udp");
    json_object_set_string_member(server, "tag", "remote");
    json_object_set_string_member(server, "server", target->dns);
    json_object_set_string_member(server, "detour", "proxy");
    json_array_add_object_element(servers, server);
    json_object_set_array_member(dns, "servers", servers);
    json_object_set_string_member(dns, "final", "remote");
    json_object_set_string_member(route, "default_domain_resolver", "remote");

    json_object_set_string_member(sniff, "action", "sniff");
    json_array_add_object_element(rules, sniff);
    json_object_set_string_member(dns_rule, "protocol", "dns");
    json_object_set_string_member(dns_rule, "outbound", "proxy");
    json_array_add_object_element(rules, dns_rule);
    {
        JsonObject *ports = json_object_new();
        JsonArray *list = json_array_new();
        json_array_add_int_element(list, 53);
        json_array_add_int_element(list, 853);
        json_object_set_array_member(ports, "port", list);
        json_object_set_string_member(ports, "outbound", "proxy");
        json_array_add_object_element(rules, ports);
    }
    add_rule(rules, "domain_suffix", strings_of(pnv_doh_names), "proxy");
    add_rule(rules, "ip_cidr", strings_of(pnv_doh_ips), "proxy");
    if (!target->tun_cidr6) {
        JsonObject *v6 = json_object_new();
        json_object_set_int_member(v6, "ip_version", 6);
        json_object_set_string_member(v6, "action", "reject");
        json_array_add_object_element(rules, v6);
    }
    add_rule(rules, "domain_suffix", ptr_strings(profile->proxied_domains), "proxy");
    add_rule(rules, "ip_cidr", cidrs(profile->proxied4, profile->proxied6), "proxy");
    add_direct(rules, "domain_suffix", ptr_strings(profile->direct_domains), tcp_only);
    add_direct(rules, "ip_cidr", cidrs(profile->direct4, profile->direct6), tcp_only);
    if (except_ru)
        add_direct(rules, "domain_suffix", strings_of(russian_suffixes), except_ru);
    for (const char *const *path = target->rule_sets; *path; path++) {
        JsonObject *rs = json_object_new();
        g_autofree char *tag = g_strdup_printf("list-%u", ++n);
        json_object_set_string_member(rs, "type", "local");
        json_object_set_string_member(rs, "tag", tag);
        json_object_set_string_member(rs, "format", "binary");
        json_object_set_string_member(rs, "path", *path);
        json_array_add_object_element(rule_set, rs);
        json_array_add_string_element(tags, tag);
    }
    json_object_set_array_member(route, "rule_set", rule_set);
    if (except_ru)
        add_direct(rules, "rule_set", tags, TRUE);
    else
        add_rule(rules, "rule_set", tags, "proxy");
    if (tcp_only && !except_ru) {
        json_object_set_int_member(add_rule(rules, "network", strings_of(udp), NULL), "port", 443);
        add_rule(rules, "network", strings_of(udp), "proxy");
    }
    json_object_set_string_member(route, "final", except_ru ? "proxy" : "direct");
}

/* The forced inbound (11.5): its own TUN, on the gvisor stack, whose streams never return through the kernel to
 * another TUN; the first route rule sends it to the proxy, before the sniffer, DNS, the lists and final. */
static void add_forced(JsonObject *config, const PnvSbTarget *target)
{
    JsonObject *inbound = json_object_new(), *rule = json_object_new(), *route;
    JsonArray *address = json_array_new(), *tags = json_array_new(), *rules = json_array_new(), *old;

    json_object_set_string_member(inbound, "type", "tun");
    json_object_set_string_member(inbound, "tag", "forced");
    json_object_set_string_member(inbound, "interface_name", target->forced_tun);
    json_array_add_string_element(address, target->forced_cidr);
    json_object_set_array_member(inbound, "address", address);
    json_object_set_int_member(inbound, "mtu", target->mtu);
    json_object_set_boolean_member(inbound, "auto_route", FALSE);
    json_object_set_string_member(inbound, "stack", "gvisor");
    json_array_add_object_element(json_object_get_array_member(config, "inbounds"), inbound);

    json_array_add_string_element(tags, "forced");
    json_object_set_array_member(rule, "inbound", tags);
    json_object_set_string_member(rule, "outbound", "proxy");
    json_array_add_object_element(rules, rule);
    route = object(config, "route");
    if (json_object_has_member(route, "rules")) {
        old = json_object_get_array_member(route, "rules");
        for (guint i = 0; i < json_array_get_length(old); i++)
            json_array_add_element(rules, json_node_copy(json_array_get_element(old, i)));
    }
    json_object_set_array_member(route, "rules", rules);
}

static char *finish(JsonNode *root, JsonObject *extra_into, JsonObject *dial, const PnvProfile *profile,
                    const PnvSbTarget *target)
{
    if (target->parent)
        set_string(dial, "bind_interface", target->parent);
    if (target->fetch_port)
        add_fetch(json_node_get_object(root), target);
    if (profile->routing && target->rule_sets)
        add_routing(json_node_get_object(root), profile, target);
    if (profile->extra)
        merge(extra_into, profile->extra);
    /* After extra, which cannot reach the route. */
    if (target->forced_tun)
        add_forced(json_node_get_object(root), target);
    return json_to_string(root, TRUE);
}

char *pnv_sb_hysteria2_config(JsonNode *template, const PnvProfile *profile, const PnvSbTarget *target,
                              GError **error)
{
    const PnvHysteria2 *h = &profile->hysteria2;
    g_autoptr(JsonNode) root = NULL;
    JsonObject *outbound, *tls, *obfs;

    if (h->tls_pin_sha256) {
        /* sing-box 1.14 pins the public key (certificate_public_key_sha256), Hysteria2 links the certificate. */
        g_set_error_literal(error, G_IO_ERROR, G_IO_ERROR_NOT_SUPPORTED,
                            "tls-pin-sha256 is not supported: sing-box pins the public key, not the certificate");
        return NULL;
    }
    if (!(root = start(template, target, &outbound, error)))
        return NULL;
    tls = object(outbound, "tls");

    set_string(outbound, "server", target->server_ip);
    set_ports(outbound, h);
    set_string(outbound, "password", h->password);
    if (h->up_mbps)
        json_object_set_int_member(outbound, "up_mbps", h->up_mbps);
    if (h->down_mbps)
        json_object_set_int_member(outbound, "down_mbps", h->down_mbps);
    if (h->obfs_salamander) {
        obfs = json_object_new();
        set_string(obfs, "type", "salamander");
        set_string(obfs, "password", h->obfs_password);
        json_object_set_object_member(outbound, "obfs", obfs);
    }
    set_string(tls, "server_name", h->tls_sni ? h->tls_sni : profile->server);
    if (h->tls_alpn)
        json_object_set_array_member(tls, "alpn", strings(h->tls_alpn));
    if (h->tls_insecure)
        json_object_set_boolean_member(tls, "insecure", TRUE);
    return finish(root, outbound, outbound, profile, target);
}

/* TUIC v5 (8.13): ALPN h3 when the profile has none; udp-relay-mode stream is sing-box's udp_over_stream, which
 * excludes udp_relay_mode. */
char *pnv_sb_tuic_config(JsonNode *template, const PnvProfile *profile, const PnvSbTarget *target, GError **error)
{
    const PnvTuic *t = &profile->tuic;
    g_autoptr(JsonNode) root = NULL;
    JsonObject *outbound, *tls;

    if (!(root = start(template, target, &outbound, error)))
        return NULL;
    tls = object(outbound, "tls");
    set_string(outbound, "server", target->server_ip);
    json_object_set_int_member(outbound, "server_port", t->port);
    set_string(outbound, "uuid", t->uuid);
    if (t->password)
        set_string(outbound, "password", t->password);
    set_string(outbound, "congestion_control", t->congestion_control);
    if (g_str_equal(t->udp_relay_mode, "stream"))
        json_object_set_boolean_member(outbound, "udp_over_stream", TRUE);
    else
        set_string(outbound, "udp_relay_mode", t->udp_relay_mode);
    if (t->zero_rtt)
        json_object_set_boolean_member(outbound, "zero_rtt_handshake", TRUE);
    if (t->heartbeat) {
        g_autofree char *heartbeat = g_strdup_printf("%us", t->heartbeat);
        set_string(outbound, "heartbeat", heartbeat);
    }
    set_string(tls, "server_name", t->tls_sni ? t->tls_sni : profile->server);
    if (t->tls_alpn) {
        json_object_set_array_member(tls, "alpn", strings(t->tls_alpn));
    } else {
        JsonArray *h3 = json_array_new();
        json_array_add_string_element(h3, "h3");
        json_object_set_array_member(tls, "alpn", h3);
    }
    if (t->tls_insecure)
        json_object_set_boolean_member(tls, "insecure", TRUE);
    return finish(root, outbound, outbound, profile, target);
}

/* AnyTLS (8.14): TLS over TCP, always with the uTLS fingerprint of the profile. */
char *pnv_sb_anytls_config(JsonNode *template, const PnvProfile *profile, const PnvSbTarget *target, GError **error)
{
    const PnvAnytls *a = &profile->anytls;
    g_autoptr(JsonNode) root = NULL;
    JsonObject *outbound, *tls, *utls;

    if (!(root = start(template, target, &outbound, error)))
        return NULL;
    tls = object(outbound, "tls");
    set_string(outbound, "server", target->server_ip);
    json_object_set_int_member(outbound, "server_port", a->port);
    set_string(outbound, "password", a->password);
    set_string(tls, "server_name", a->tls_sni ? a->tls_sni : profile->server);
    if (a->tls_alpn)
        json_object_set_array_member(tls, "alpn", strings(a->tls_alpn));
    if (a->tls_insecure)
        json_object_set_boolean_member(tls, "insecure", TRUE);
    utls = json_object_new();
    json_object_set_boolean_member(utls, "enabled", TRUE);
    set_string(utls, "fingerprint", a->tls_fingerprint);
    json_object_set_object_member(tls, "utls", utls);
    return finish(root, outbound, outbound, profile, target);
}

/* Trojan (9.16a): TLS or Reality with uTLS; over TCP, or WebSocket or gRPC as a sing-box transport. */
char *pnv_sb_trojan_config(JsonNode *template, const PnvProfile *profile, const PnvSbTarget *target, GError **error)
{
    const PnvTrojan *t = &profile->trojan;
    g_autoptr(JsonNode) root = NULL;
    JsonObject *outbound, *tls, *utls;

    if (!(root = start(template, target, &outbound, error)))
        return NULL;
    tls = object(outbound, "tls");
    set_string(outbound, "server", target->server_ip);
    json_object_set_int_member(outbound, "server_port", t->port);
    set_string(outbound, "password", t->password);
    set_string(tls, "server_name", t->tls_sni ? t->tls_sni : profile->server);
    if (t->tls_alpn)
        json_object_set_array_member(tls, "alpn", strings(t->tls_alpn));
    if (t->tls_insecure)
        json_object_set_boolean_member(tls, "insecure", TRUE);
    utls = json_object_new();
    json_object_set_boolean_member(utls, "enabled", TRUE);
    set_string(utls, "fingerprint", t->tls_fingerprint);
    json_object_set_object_member(tls, "utls", utls);
    if (t->reality_pbk) {
        JsonObject *reality = json_object_new();
        json_object_set_boolean_member(reality, "enabled", TRUE);
        set_string(reality, "public_key", t->reality_pbk);
        set_string(reality, "short_id", t->reality_sid ? t->reality_sid : "");
        json_object_set_object_member(tls, "reality", reality);
    }
    if (!g_str_equal(t->transport, "tcp")) {
        JsonObject *transport = json_object_new();
        set_string(transport, "type", t->transport);
        if (g_str_equal(t->transport, "ws")) {
            set_string(transport, "path", t->ws_path);
            if (t->ws_host) {
                JsonObject *headers = json_object_new();
                set_string(headers, "Host", t->ws_host);
                json_object_set_object_member(transport, "headers", headers);
            }
        } else if (t->grpc_service) {
            set_string(transport, "service_name", t->grpc_service);
        }
        json_object_set_object_member(outbound, "transport", transport);
    }
    return finish(root, outbound, outbound, profile, target);
}

/* VMess (10.10): AEAD only (alter_id 0). auto becomes aes-128-gcm: sing-box's own auto picks zero over TLS, which
 * xray's servers refuse (10.4). WebSocket over TLS asks for HTTP/1.1, which it needs, unless the profile has an ALPN. */
char *pnv_sb_vmess_config(JsonNode *template, const PnvProfile *profile, const PnvSbTarget *target, GError **error)
{
    const PnvVmess *v = &profile->vmess;
    g_autoptr(JsonNode) root = NULL;
    JsonObject *outbound;

    if (!(root = start(template, target, &outbound, error)))
        return NULL;
    set_string(outbound, "server", target->server_ip);
    json_object_set_int_member(outbound, "server_port", v->port);
    set_string(outbound, "uuid", v->uuid);
    set_string(outbound, "security", g_str_equal(v->cipher, "auto") ? "aes-128-gcm" : v->cipher);
    json_object_set_int_member(outbound, "alter_id", 0);
    if (v->security) {
        JsonObject *tls = json_object_new(), *utls = json_object_new();
        json_object_set_boolean_member(tls, "enabled", TRUE);
        set_string(tls, "server_name", v->tls_sni ? v->tls_sni : profile->server);
        if (v->tls_alpn) {
            json_object_set_array_member(tls, "alpn", strings(v->tls_alpn));
        } else if (g_str_equal(v->transport, "ws")) {
            JsonArray *alpn = json_array_new();
            json_array_add_string_element(alpn, "http/1.1");
            json_object_set_array_member(tls, "alpn", alpn);
        }
        if (v->tls_insecure)
            json_object_set_boolean_member(tls, "insecure", TRUE);
        json_object_set_boolean_member(utls, "enabled", TRUE);
        set_string(utls, "fingerprint", v->tls_fingerprint);
        json_object_set_object_member(tls, "utls", utls);
        json_object_set_object_member(outbound, "tls", tls);
    }
    if (!g_str_equal(v->transport, "tcp")) {
        JsonObject *transport = json_object_new();
        gboolean ws = g_str_equal(v->transport, "ws");
        set_string(transport, "type", v->transport);
        if (ws || g_str_equal(v->transport, "httpupgrade")) {
            const char *host = ws ? v->ws_host : v->hu_host;
            set_string(transport, "path", ws ? v->ws_path : v->hu_path);
            if (ws && host) {
                JsonObject *headers = json_object_new();
                set_string(headers, "Host", host);
                json_object_set_object_member(transport, "headers", headers);
            } else if (host) {
                set_string(transport, "host", host);
            }
        } else if (v->grpc_service) {
            set_string(transport, "service_name", v->grpc_service);
        }
        json_object_set_object_member(outbound, "transport", transport);
    }
    return finish(root, outbound, outbound, profile, target);
}

/* Shadowsocks (9.16b): the method and its password; UDP over TCP when the profile asks for it. */
char *pnv_sb_shadowsocks_config(JsonNode *template, const PnvProfile *profile, const PnvSbTarget *target,
                                GError **error)
{
    const PnvShadowsocks *ss = &profile->shadowsocks;
    g_autoptr(JsonNode) root = NULL;
    JsonObject *outbound;

    if (!(root = start(template, target, &outbound, error)))
        return NULL;
    set_string(outbound, "server", target->server_ip);
    json_object_set_int_member(outbound, "server_port", ss->port);
    set_string(outbound, "method", ss->method);
    set_string(outbound, "password", ss->password);
    if (ss->udp_over_tcp) {
        JsonObject *uot = json_object_new();
        json_object_set_boolean_member(uot, "enabled", TRUE);
        json_object_set_int_member(uot, "version", 2);
        json_object_set_object_member(outbound, "udp_over_tcp", uot);
    }
    return finish(root, outbound, outbound, profile, target);
}

/* ShadowTLS (8.15): the Shadowsocks outbound, tagged proxy, detours through the ShadowTLS one, which dials the server
 * and takes extra; UDP over TCP is in the template, as UDP and the liveness check need it. */
char *pnv_sb_shadowtls_config(JsonNode *template, const PnvProfile *profile, const PnvSbTarget *target,
                              GError **error)
{
    const PnvShadowtls *st = &profile->shadowtls;
    g_autoptr(JsonNode) root = NULL;
    JsonObject *ss, *outbound, *tls, *utls;

    if (!(root = start(template, target, &ss, error)))
        return NULL;
    if (!(outbound = outbound_tagged(root, "shadowtls"))) {
        g_set_error_literal(error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA, "the template has no outbound tagged shadowtls");
        return NULL;
    }
    set_string(ss, "method", st->ss_method);
    set_string(ss, "password", st->ss_password);
    tls = object(outbound, "tls");
    set_string(outbound, "server", target->server_ip);
    json_object_set_int_member(outbound, "server_port", st->port);
    json_object_set_int_member(outbound, "version", st->version);
    set_string(outbound, "password", st->password);
    set_string(tls, "server_name", st->tls_sni);
    if (st->tls_alpn)
        json_object_set_array_member(tls, "alpn", strings(st->tls_alpn));
    if (st->tls_insecure)
        json_object_set_boolean_member(tls, "insecure", TRUE);
    utls = json_object_new();
    json_object_set_boolean_member(utls, "enabled", TRUE);
    set_string(utls, "fingerprint", st->tls_fingerprint);
    json_object_set_object_member(tls, "utls", utls);
    return finish(root, outbound, outbound, profile, target);
}

JsonNode *pnv_sb_load_template(const char *path, GError **error)
{
    g_autoptr(JsonParser) parser = json_parser_new();

    if (!json_parser_load_from_file(parser, path, error))
        return NULL;
    return json_node_copy(json_parser_get_root(parser));
}
