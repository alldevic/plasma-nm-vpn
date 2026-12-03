/* SPDX-License-Identifier: MIT */
/* The sing-box configs: the template of each protocol for the pinned core version, filled from the validated
 * profile and the session. Only this generated config reaches the core. The TUN inbound, the interface binding
 * and extra are the same for every protocol (8.12). */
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

static char *finish(JsonNode *root, JsonObject *extra_into, JsonObject *dial, const PnvProfile *profile,
                    const PnvSbTarget *target)
{
    if (target->parent)
        set_string(dial, "bind_interface", target->parent);
    if (target->fetch_port)
        add_fetch(json_node_get_object(root), target);
    if (profile->extra)
        merge(extra_into, profile->extra);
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
