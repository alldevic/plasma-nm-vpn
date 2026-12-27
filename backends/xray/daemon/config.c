/* SPDX-License-Identifier: MIT */
/* The xray config for VLESS with Reality over XHTTP or, from 9.10, TCP (raw, optionally with Vision), and from 10.8
 * Reality over gRPC and TLS over XHTTP, WebSocket, gRPC and HTTPUpgrade: the template for the pinned xray version,
 * filled from the validated profile and the session. extra goes into the outbound, xhttp-extra into
 * xhttpSettings.extra. */
#include <arpa/inet.h>

#include "config.h"

static JsonObject *member(JsonObject *parent, const char *name)
{
    return json_object_get_object_member(parent, name);
}

static JsonObject *child(JsonObject *parent, const char *name)
{
    if (!json_object_has_member(parent, name))
        json_object_set_object_member(parent, name, json_object_new());
    return member(parent, name);
}

static void merge(JsonObject *into, JsonObject *from)
{
    JsonObjectIter iter;
    const char *name;
    JsonNode *node;

    json_object_iter_init(&iter, from);
    while (json_object_iter_next(&iter, &name, &node)) {
        if (JSON_NODE_HOLDS_OBJECT(node) && json_object_has_member(into, name) &&
            JSON_NODE_HOLDS_OBJECT(json_object_get_member(into, name)))
            merge(member(into, name), json_node_get_object(node));
        else
            json_object_set_member(into, name, json_node_copy(node));
    }
}

static void add_fetch(JsonObject *config, const PnvXrayTarget *target)
{
    JsonObject *inbound = json_object_new(), *settings = json_object_new(), *account = json_object_new();
    JsonObject *rule = json_object_new();
    JsonArray *accounts = json_array_new(), *tags = json_array_new();
    JsonArray *rules = json_object_get_array_member(member(config, "routing"), "rules");
    g_autoptr(GList) old = json_array_get_elements(rules);
    JsonArray *ordered = json_array_new();

    json_object_set_string_member(inbound, "tag", "fetch");
    json_object_set_string_member(inbound, "listen", "127.0.0.1");
    json_object_set_int_member(inbound, "port", target->fetch_port);
    json_object_set_string_member(inbound, "protocol", "socks");
    json_object_set_string_member(settings, "auth", "password");
    /* No UDP: xray then relays datagrams from any local address an associate came from, unauthenticated (11.18). */
    json_object_set_string_member(account, "user", target->fetch_user);
    json_object_set_string_member(account, "pass", target->fetch_password);
    json_array_add_object_element(accounts, account);
    json_object_set_array_member(settings, "accounts", accounts);
    json_object_set_object_member(inbound, "settings", settings);
    json_array_add_object_element(json_object_get_array_member(config, "inbounds"), inbound);
    /* First: whatever the other rules say, a fetch goes to the proxy. */
    json_object_set_string_member(rule, "type", "field");
    json_array_add_string_element(tags, "fetch");
    json_object_set_array_member(rule, "inboundTag", tags);
    json_object_set_string_member(rule, "outboundTag", "proxy");
    json_array_add_object_element(ordered, rule);
    for (GList *l = old; l; l = l->next)
        json_array_add_element(ordered, json_node_copy(l->data));
    json_object_set_array_member(member(config, "routing"), "rules", ordered);
}

static JsonObject *field_rule(const char *outbound)
{
    JsonObject *rule = json_object_new();

    json_object_set_string_member(rule, "type", "field");
    json_object_set_string_member(rule, "outboundTag", outbound);
    return rule;
}

/* A rule matching any of the values; none: no rule, NULL. */
static JsonObject *add_rule(JsonArray *rules, const char *match, JsonArray *values, const char *outbound)
{
    JsonObject *rule;

    if (!json_array_get_length(values)) {
        json_array_unref(values);
        return NULL;
    }
    rule = field_rule(outbound);
    json_object_set_array_member(rule, match, values);
    json_array_add_object_element(rules, rule);
    return rule;
}

/* What the mode sends direct. xray keeps a UDP flow by its source port and routes it once, so in "all except Russian
 * sites" a port reused after a direct flow would take DNS and foreign datagrams past the tunnel: only TCP goes direct
 * there, HTTP/3 is refused so that the client goes on over TCP, and other UDP falls through to the proxy (0.6.3); with
 * proxied-udp in "only blocked sites" too (0.8.0). */
static void add_direct(JsonArray *rules, const char *match, JsonArray *values, gboolean tcp_only)
{
    JsonObject *quic = tcp_only ? add_rule(rules, match, json_array_ref(values), "block") : NULL;
    JsonObject *direct = add_rule(rules, match, values, "direct");

    if (quic) {
        json_object_set_string_member(quic, "network", "udp");
        json_object_set_string_member(quic, "port", "443");
        json_object_set_string_member(direct, "network", "tcp");
    }
}

static void take(JsonArray *array, char *value)
{
    json_array_add_string_element(array, value);
    g_free(value);
}

/* Domains as xray's suffix matches. */
static JsonArray *domains(const char *const *names, const GPtrArray *more)
{
    JsonArray *out = json_array_new();

    for (const char *const *n = names; n && *n; n++)
        take(out, g_strdup_printf("domain:%s", *n));
    for (guint i = 0; more && i < more->len; i++)
        take(out, g_strdup_printf("domain:%s", (const char *)more->pdata[i]));
    return out;
}

static JsonArray *strings(const char *const *values)
{
    JsonArray *out = json_array_new();

    for (const char *const *v = values; *v; v++)
        json_array_add_string_element(out, *v);
    return out;
}

static JsonArray *cidrs(const GArray *v4, const GArray *v6)
{
    JsonArray *out = json_array_new();
    char text[INET6_ADDRSTRLEN];

    for (guint i = 0; v4 && i < v4->len; i++) {
        const PnvCidr4 *c = &g_array_index(v4, PnvCidr4, i);
        guint32 a = htonl(c->address);
        take(out, g_strdup_printf("%s/%u", inet_ntop(AF_INET, &a, text, sizeof text),
                                                           c->prefix));
    }
    for (guint i = 0; v6 && i < v6->len; i++) {
        const PnvCidr6 *c = &g_array_index(v6, PnvCidr6, i);
        take(out, g_strdup_printf("%s/%u", inet_ntop(AF_INET6, c->address, text, sizeof text),
                                                           c->prefix));
    }
    return out;
}

static const char *const russian_suffixes[] = {"ru", "su", "xn--p1ai", NULL};

/* Applications forced through the tunnel (11.10): their traffic enters the TUN with an address of its own (the
 * daemon's SNAT), and this rule, before every other, the fetch's included, sends that source to the proxy alone. */
static void add_forced(JsonObject *config, const PnvXrayTarget *target)
{
    JsonObject *rule = json_object_new();
    JsonArray *source = json_array_new(), *rules = json_object_get_array_member(member(config, "routing"), "rules");
    g_autoptr(GList) old = json_array_get_elements(rules);
    JsonArray *ordered = json_array_new();

    json_object_set_string_member(rule, "type", "field");
    take(source, g_strdup_printf("%s/32", target->forced_source));
    json_object_set_array_member(rule, "source", source);
    json_object_set_string_member(rule, "outboundTag", "proxy");
    json_array_add_object_element(ordered, rule);
    for (GList *l = old; l; l = l->next)
        json_array_add_element(ordered, json_node_copy(l->data));
    json_object_set_array_member(member(config, "routing"), "rules", ordered);
}

/* The profile's mode (9.6, 9.13): sniffed names for routing only, nothing resolved; DNS and the DoH endpoints to
 * the proxy before anything goes direct; the user's entries before the list, proxied before direct; direct traffic
 * bound to the parent device. The fetch rule goes first afterwards (add_fetch). The list's .dat files are read from
 * the store, xray's asset directory (XRAY_LOCATION_ASSET), at start: a new list applies at the next reconnect. */
static void add_routing(JsonObject *config, const PnvProfile *profile, const PnvXrayTarget *target)
{
    gboolean except_ru = g_str_equal(profile->routing, "except-ru"), tcp_only = except_ru || profile->proxied_udp;
    JsonObject *tun = json_array_get_object_element(json_object_get_array_member(config, "inbounds"), 0);
    JsonObject *sniffing = json_object_new(), *direct = json_object_new(), *block = json_object_new();
    JsonObject *stream = json_object_new(), *sockopt = json_object_new(), *routing = json_object_new(), *final;
    JsonArray *outbounds = json_object_get_array_member(config, "outbounds"), *rules = json_array_new();
    JsonArray *over = json_array_new(), *tun_tag = json_array_new();

    json_object_set_boolean_member(sniffing, "enabled", TRUE);
    json_array_add_string_element(over, "http");
    json_array_add_string_element(over, "tls");
    json_array_add_string_element(over, "quic");
    json_object_set_array_member(sniffing, "destOverride", over);
    json_object_set_boolean_member(sniffing, "routeOnly", TRUE);
    json_object_set_object_member(tun, "sniffing", sniffing);

    json_object_set_string_member(direct, "tag", "direct");
    json_object_set_string_member(direct, "protocol", "freedom");
    json_object_set_string_member(sockopt, "interface", target->parent);
    json_object_set_object_member(stream, "sockopt", sockopt);
    json_object_set_object_member(direct, "streamSettings", stream);
    json_array_add_object_element(outbounds, direct);
    json_object_set_string_member(block, "tag", "block");
    json_object_set_string_member(block, "protocol", "blackhole");
    json_array_add_object_element(outbounds, block);

    {
        JsonObject *dns = field_rule("proxy");
        json_object_set_string_member(dns, "port", "53,853");
        json_array_add_object_element(rules, dns);
    }
    add_rule(rules, "domain", domains(pnv_doh_names, NULL), "proxy");
    add_rule(rules, "ip", strings(pnv_doh_ips), "proxy");
    if (!target->ipv6) {
        static const char *const v6[] = {"::/0", NULL};
        add_rule(rules, "ip", strings(v6), "block");
    }
    add_rule(rules, "domain", domains(NULL, profile->proxied_domains), "proxy");
    add_rule(rules, "ip", cidrs(profile->proxied4, profile->proxied6), "proxy");
    add_direct(rules, "domain", domains(NULL, profile->direct_domains), tcp_only);
    add_direct(rules, "ip", cidrs(profile->direct4, profile->direct6), tcp_only);
    if (except_ru)
        add_direct(rules, "domain", domains(russian_suffixes, NULL), except_ru);
    for (const char *const *path = target->lists; *path; path++) {
        g_autofree char *file = g_path_get_basename(*path);
        const char *match = g_str_has_suffix(file, "-site.dat") ? "domain" : "ip";
        JsonArray *ext = json_array_new();
        take(ext, g_strdup_printf("ext:%s:pnv", file));
        if (except_ru)
            add_direct(rules, match, ext, TRUE);
        else
            add_rule(rules, match, ext, "proxy");
    }
    if (tcp_only && !except_ru) {
        JsonObject *quic = field_rule("block"), *udp = field_rule("proxy");
        json_object_set_string_member(quic, "network", "udp");
        json_object_set_string_member(quic, "port", "443");
        json_array_add_object_element(rules, quic);
        json_object_set_string_member(udp, "network", "udp");
        json_array_add_object_element(rules, udp);
    }
    final = field_rule(except_ru ? "proxy" : "direct");
    json_array_add_string_element(tun_tag, "tun");
    json_object_set_array_member(final, "inboundTag", tun_tag);
    json_array_add_object_element(rules, final);

    json_object_set_string_member(routing, "domainStrategy", "AsIs");
    json_object_set_array_member(routing, "rules", rules);
    json_object_set_object_member(config, "routing", routing);
}

/* SNI and Host stay names even though the address is an IP. */
static const char *host_of(const PnvProfile *profile, const char *host)
{
    return host ? host : g_hostname_is_ip_address(profile->server) ? profile->vless.tls_sni : profile->server;
}

char *pnv_xray_vless_config(JsonNode *template, const PnvProfile *profile, const PnvXrayTarget *target,
                            GError **error)
{
    const PnvVless *v = &profile->vless;
    g_autoptr(JsonNode) root = NULL;
    JsonObject *outbound, *server, *stream, *xhttp, *reality, *settings;

    if (!JSON_NODE_HOLDS_OBJECT(template)) {
        g_set_error_literal(error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA, "the template is not a JSON object");
        return NULL;
    }
    root = json_node_copy(template);
    json_object_set_string_member(
        member(json_array_get_object_element(json_object_get_array_member(json_node_get_object(root), "inbounds"), 0),
               "settings"),
        "name", target->tun);
    outbound = json_array_get_object_element(json_object_get_array_member(json_node_get_object(root), "outbounds"), 0);
    /* The flat settings: Xray 26.12 refuses the nested vnext (0.6.2). */
    server = member(outbound, "settings");
    stream = member(outbound, "streamSettings");
    xhttp = member(stream, "xhttpSettings");
    reality = member(stream, "realitySettings");

    json_object_set_string_member(server, "address", target->server_ip);
    json_object_set_int_member(server, "port", v->port);
    json_object_set_string_member(server, "id", v->uuid);
    json_object_set_string_member(server, "encryption", v->encryption);

    json_object_set_string_member(stream, "network", v->transport);
    if (!g_str_equal(v->transport, "xhttp"))
        json_object_remove_member(stream, "xhttpSettings");
    if (g_str_equal(v->transport, "raw")) {
        /* VLESS over TCP (9.10): xray's raw transport, Vision as its flow. */
        if (v->flow)
            json_object_set_string_member(server, "flow", v->flow);
    } else if (g_str_equal(v->transport, "xhttp")) {
        json_object_set_string_member(xhttp, "host", host_of(profile, v->xhttp_host));
        json_object_set_string_member(xhttp, "path", v->xhttp_path);
        json_object_set_string_member(xhttp, "mode", v->xhttp_mode);
        if (v->xhttp_extra)
            json_object_set_object_member(xhttp, "extra", json_object_ref(v->xhttp_extra));
    } else if (g_str_equal(v->transport, "grpc")) {
        settings = child(stream, "grpcSettings");
        if (v->grpc_service)
            json_object_set_string_member(settings, "serviceName", v->grpc_service);
    } else {
        /* ws or httpupgrade: a path and a Host. */
        gboolean ws = g_str_equal(v->transport, "ws");
        settings = child(stream, ws ? "wsSettings" : "httpupgradeSettings");
        json_object_set_string_member(settings, "path", ws ? v->ws_path : v->hu_path);
        json_object_set_string_member(settings, "host", host_of(profile, ws ? v->ws_host : v->hu_host));
    }

    if (g_str_equal(v->security, "reality")) {
        json_object_set_string_member(reality, "serverName", v->tls_sni);
        json_object_set_string_member(reality, "fingerprint", v->tls_fingerprint);
        json_object_set_string_member(reality, "password", v->reality_pbk);
        json_object_set_string_member(reality, "shortId", v->reality_sid ? v->reality_sid : "");
        if (v->reality_spx)
            json_object_set_string_member(reality, "spiderX", v->reality_spx);
    } else {
        /* xray checks the certificate by its own roots and the server name, or by a pin (10.4, 10.9); it has no way
         * to skip the check. */
        json_object_remove_member(stream, "realitySettings");
        json_object_set_string_member(stream, "security", "tls");
        settings = child(stream, "tlsSettings");
        json_object_set_string_member(settings, "serverName", v->tls_sni);
        json_object_set_string_member(settings, "fingerprint", v->tls_fingerprint);
        if (v->tls_alpn) {
            JsonArray *alpn = json_array_new();
            for (guint i = 0; i < v->tls_alpn->len; i++)
                json_array_add_string_element(alpn, v->tls_alpn->pdata[i]);
            json_object_set_array_member(settings, "alpn", alpn);
        }
        if (v->tls_pin_sha256) {
            gsize n;
            const guint8 *b = g_bytes_get_data(v->tls_pin_sha256, &n);
            GString *hex = g_string_new(NULL);
            for (gsize i = 0; i < n; i++)
                g_string_append_printf(hex, "%02x", b[i]);
            json_object_set_string_member(settings, "pinnedPeerCertSha256", hex->str);
            g_string_free(hex, TRUE);
        }
    }
    /* Without a parent (a latency probe, 10.22) the dial follows the routing table. */
    if (target->parent)
        json_object_set_string_member(member(stream, "sockopt"), "interface", target->parent);
    else
        json_object_remove_member(stream, "sockopt");

    if (profile->routing && target->lists)
        add_routing(json_node_get_object(root), profile, target);
    if (target->fetch_port)
        add_fetch(json_node_get_object(root), target);
    if (target->forced_source)
        add_forced(json_node_get_object(root), target);
    if (profile->extra)
        merge(outbound, profile->extra);
    /* Xray 26.12 ignores the legacy mux: a profile of 0.6.1 keeps multiplexing as settings.multiplex, unless its extra
     * gives that itself (0.6.2). */
    if (json_object_has_member(outbound, "mux")) {
        JsonNode *mux = json_object_get_member(outbound, "mux");
        JsonObject *multiplex = JSON_NODE_HOLDS_OBJECT(mux) ? pnv_xray_multiplex(json_node_get_object(mux)) : NULL;
        if (multiplex && !json_object_has_member(server, "multiplex"))
            json_object_set_object_member(server, "multiplex", multiplex);
        else if (multiplex)
            json_object_unref(multiplex);
        json_object_remove_member(outbound, "mux");
    }
    return json_to_string(root, TRUE);
}

JsonNode *pnv_xray_load_template(const char *path, GError **error)
{
    g_autoptr(JsonParser) parser = json_parser_new();

    if (!json_parser_load_from_file(parser, path, error))
        return NULL;
    return json_node_copy(json_parser_get_root(parser));
}
