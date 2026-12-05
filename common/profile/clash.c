/* SPDX-License-Identifier: MIT */
/* Clash and Mihomo subscriptions (9.17): the entries of proxies: only, each turned into a one-server sing-box or xray
 * configuration that pnv_import() then reads by its own rules; groups, rules, DNS and the rest are never read. The
 * document is walked at fixed paths, so aliases cannot multiply the work; nodes and depth are capped. */
#include <string.h>
#include <yaml.h>

#include "private.h"

#define MAX_NODES 200000
#define MAX_DEPTH 32

static yaml_node_t *node(yaml_document_t *doc, int id)
{
    return id ? yaml_document_get_node(doc, id) : NULL;
}

static const char *scalar(yaml_node_t *n)
{
    return n && n->type == YAML_SCALAR_NODE ? (const char *)n->data.scalar.value : NULL;
}

/* The value of a key in a mapping, or NULL. */
static yaml_node_t *member(yaml_document_t *doc, yaml_node_t *map, const char *key)
{
    if (!map || map->type != YAML_MAPPING_NODE)
        return NULL;
    for (yaml_node_pair_t *p = map->data.mapping.pairs.start; p < map->data.mapping.pairs.top; p++)
        if (g_strcmp0(scalar(node(doc, p->key)), key) == 0)
            return node(doc, p->value);
    return NULL;
}

static const char *text(yaml_document_t *doc, yaml_node_t *map, const char *key)
{
    return scalar(member(doc, map, key));
}

static gboolean truth(yaml_document_t *doc, yaml_node_t *map, const char *key)
{
    const char *v = text(doc, map, key);
    return v && (g_ascii_strcasecmp(v, "true") == 0 || g_str_equal(v, "1"));
}

static gint depth(yaml_document_t *doc, yaml_node_t *n, gint level)
{
    gint max = level;

    if (!n || level > MAX_DEPTH)
        return level;
    if (n->type == YAML_SEQUENCE_NODE)
        for (yaml_node_item_t *i = n->data.sequence.items.start; i < n->data.sequence.items.top; i++)
            max = MAX(max, depth(doc, node(doc, *i), level + 1));
    else if (n->type == YAML_MAPPING_NODE)
        for (yaml_node_pair_t *p = n->data.mapping.pairs.start; p < n->data.mapping.pairs.top; p++)
            max = MAX(max, depth(doc, node(doc, p->value), level + 1));
    return max;
}

/* A scalar as a JSON string, or as a number when it is one (ports). */
static void add(JsonBuilder *b, const char *name, const char *value, gboolean number)
{
    gint64 n;

    if (!value || !*value)
        return;
    json_builder_set_member_name(b, name);
    if (number && g_ascii_string_to_signed(value, 10, 0, 65535, &n, NULL))
        json_builder_add_int_value(b, n);
    else
        json_builder_add_string_value(b, value);
}

static void add_strings(JsonBuilder *b, const char *name, yaml_document_t *doc, yaml_node_t *list)
{
    if (!list)
        return;
    json_builder_set_member_name(b, name);
    json_builder_begin_array(b);
    if (list->type == YAML_SEQUENCE_NODE) {
        for (yaml_node_item_t *i = list->data.sequence.items.start; i < list->data.sequence.items.top; i++)
            if (scalar(node(doc, *i)))
                json_builder_add_string_value(b, scalar(node(doc, *i)));
    } else if (scalar(list)) {
        json_builder_add_string_value(b, scalar(list));
    }
    json_builder_end_array(b);
}

/* sing-box's tls from Mihomo's sni, alpn, skip-cert-verify, client-fingerprint and reality-opts. */
static void tls(JsonBuilder *b, yaml_document_t *doc, yaml_node_t *p, const char *sni_key)
{
    yaml_node_t *reality = member(doc, p, "reality-opts");
    const char *fp = text(doc, p, "client-fingerprint");

    json_builder_set_member_name(b, "tls");
    json_builder_begin_object(b);
    json_builder_set_member_name(b, "enabled");
    json_builder_add_boolean_value(b, TRUE);
    add(b, "server_name", text(doc, p, sni_key), FALSE);
    add_strings(b, "alpn", doc, member(doc, p, "alpn"));
    if (truth(doc, p, "skip-cert-verify")) {
        json_builder_set_member_name(b, "insecure");
        json_builder_add_boolean_value(b, TRUE);
    }
    if (fp) {
        json_builder_set_member_name(b, "utls");
        json_builder_begin_object(b);
        json_builder_set_member_name(b, "enabled");
        json_builder_add_boolean_value(b, TRUE);
        add(b, "fingerprint", fp, FALSE);
        json_builder_end_object(b);
    }
    if (reality) {
        json_builder_set_member_name(b, "reality");
        json_builder_begin_object(b);
        json_builder_set_member_name(b, "enabled");
        json_builder_add_boolean_value(b, TRUE);
        add(b, "public_key", text(doc, reality, "public-key"), FALSE);
        add(b, "short_id", text(doc, reality, "short-id"), FALSE);
        json_builder_end_object(b);
    }
    json_builder_end_object(b);
}

/* Mihomo's WebSocket with v2ray-http-upgrade is HTTPUpgrade (10.12). */
static const char *network_of(yaml_document_t *doc, yaml_node_t *p)
{
    const char *network = text(doc, p, "network");
    if (g_strcmp0(network, "ws") == 0 && truth(doc, member(doc, p, "ws-opts"), "v2ray-http-upgrade"))
        return "httpupgrade";
    return network;
}

/* sing-box's transport from Mihomo's ws-opts and grpc-opts; FALSE for a network it does not take. */
static gboolean sb_transport(JsonBuilder *b, yaml_document_t *doc, yaml_node_t *p, const char *network,
                             gboolean httpupgrade)
{
    yaml_node_t *ws = member(doc, p, "ws-opts"), *grpc = member(doc, p, "grpc-opts");
    const char *host = text(doc, member(doc, ws, "headers"), "Host");

    if (!network || g_strcmp0(network, "tcp") == 0)
        return TRUE;
    if (g_strcmp0(network, "ws") != 0 && g_strcmp0(network, "grpc") != 0 &&
        !(httpupgrade && g_strcmp0(network, "httpupgrade") == 0))
        return FALSE;
    json_builder_set_member_name(b, "transport");
    json_builder_begin_object(b);
    add(b, "type", network, FALSE);
    add(b, "path", text(doc, ws, "path"), FALSE);
    if (host && g_strcmp0(network, "httpupgrade") == 0) {
        add(b, "host", host, FALSE);
    } else if (host) {
        json_builder_set_member_name(b, "headers");
        json_builder_begin_object(b);
        add(b, "Host", host, FALSE);
        json_builder_end_object(b);
    }
    add(b, "service_name", text(doc, grpc, "grpc-service-name"), FALSE);
    json_builder_end_object(b);
    return TRUE;
}

static void server(JsonBuilder *b, yaml_document_t *doc, yaml_node_t *p, const char *type)
{
    add(b, "type", type, FALSE);
    add(b, "tag", "proxy", FALSE);
    add(b, "server", text(doc, p, "server"), FALSE);
    add(b, "server_port", text(doc, p, "port"), TRUE);
}

/* One proxy as a sing-box outbound (and ShadowTLS's second one); xray's for VLESS, which sing-box lacks XHTTP for. */
static char *convert(yaml_document_t *doc, yaml_node_t *p, const char **service, char **unsupported)
{
    g_autoptr(JsonBuilder) b = json_builder_new();
    g_autoptr(JsonGenerator) gen = json_generator_new();
    g_autoptr(JsonNode) root = NULL;
    const char *type = text(doc, p, "type"), *network = text(doc, p, "network");

    json_builder_begin_object(b);
    json_builder_set_member_name(b, "outbounds");
    json_builder_begin_array(b);
    json_builder_begin_object(b);
    if (g_strcmp0(type, "hysteria2") == 0) {
        yaml_node_t *ports = member(doc, p, "ports");
        *service = PNV_SERVICE_HYSTERIA2;
        server(b, doc, p, "hysteria2");
        /* Mihomo's 443,5000-6000 is sing-box's ["443", "5000:6000"]. */
        if (scalar(ports)) {
            g_auto(GStrv) parts = g_strsplit(scalar(ports), ",", 64);
            json_builder_set_member_name(b, "server_ports");
            json_builder_begin_array(b);
            for (GStrv part = parts; *part; part++)
                json_builder_add_string_value(b, g_strdelimit(g_strstrip(*part), "-", ':'));
            json_builder_end_array(b);
        }
        add(b, "password", text(doc, p, "password"), FALSE);
        if (text(doc, p, "obfs")) {
            json_builder_set_member_name(b, "obfs");
            json_builder_begin_object(b);
            add(b, "type", text(doc, p, "obfs"), FALSE);
            add(b, "password", text(doc, p, "obfs-password"), FALSE);
            json_builder_end_object(b);
        }
        tls(b, doc, p, "sni");
    } else if (g_strcmp0(type, "tuic") == 0) {
        *service = PNV_SERVICE_TUIC;
        server(b, doc, p, "tuic");
        add(b, "uuid", text(doc, p, "uuid"), FALSE);
        add(b, "password", text(doc, p, "password"), FALSE);
        add(b, "congestion_control", text(doc, p, "congestion-controller"), FALSE);
        add(b, "udp_relay_mode", text(doc, p, "udp-relay-mode"), FALSE);
        tls(b, doc, p, "sni");
    } else if (g_strcmp0(type, "anytls") == 0) {
        *service = PNV_SERVICE_ANYTLS;
        server(b, doc, p, "anytls");
        add(b, "password", text(doc, p, "password"), FALSE);
        tls(b, doc, p, "sni");
    } else if (g_strcmp0(type, "trojan") == 0) {
        *service = PNV_SERVICE_TROJAN;
        server(b, doc, p, "trojan");
        add(b, "password", text(doc, p, "password"), FALSE);
        tls(b, doc, p, "sni");
        if (!sb_transport(b, doc, p, network, FALSE))
            *unsupported = g_strconcat("trojan over ", network, NULL);
    } else if (g_strcmp0(type, "vmess") == 0) {
        /* VMess (10.12): sing-box's outbound; alterId other than 0 is refused by the import. */
        network = network_of(doc, p);
        *service = PNV_SERVICE_VMESS;
        server(b, doc, p, "vmess");
        add(b, "uuid", text(doc, p, "uuid"), FALSE);
        add(b, "security", text(doc, p, "cipher"), FALSE);
        add(b, "alter_id", text(doc, p, "alterId"), TRUE);
        if (truth(doc, p, "tls"))
            tls(b, doc, p, "servername");
        if (!sb_transport(b, doc, p, network, TRUE))
            *unsupported = g_strconcat("vmess over ", network, NULL);
    } else if (g_strcmp0(type, "ss") == 0) {
        const char *plugin = text(doc, p, "plugin");
        yaml_node_t *opts = member(doc, p, "plugin-opts");
        server(b, doc, p, "shadowsocks");
        add(b, "method", text(doc, p, "cipher"), FALSE);
        add(b, "password", text(doc, p, "password"), FALSE);
        if (truth(doc, p, "udp-over-tcp")) {
            json_builder_set_member_name(b, "udp_over_tcp");
            json_builder_add_boolean_value(b, TRUE);
        }
        *service = PNV_SERVICE_SHADOWSOCKS;
        if (g_strcmp0(plugin, "shadow-tls") == 0) {
            /* Mihomo's ShadowTLS: Shadowsocks over a shadowtls outbound to the same server. */
            *service = PNV_SERVICE_SHADOWTLS;
            add(b, "detour", "shadowtls", FALSE);
            json_builder_end_object(b);
            json_builder_begin_object(b);
            add(b, "type", "shadowtls", FALSE);
            add(b, "tag", "shadowtls", FALSE);
            add(b, "server", text(doc, p, "server"), FALSE);
            add(b, "server_port", text(doc, p, "port"), TRUE);
            add(b, "version", text(doc, opts, "version"), TRUE);
            add(b, "password", text(doc, opts, "password"), FALSE);
            json_builder_set_member_name(b, "tls");
            json_builder_begin_object(b);
            json_builder_set_member_name(b, "enabled");
            json_builder_add_boolean_value(b, TRUE);
            add(b, "server_name", text(doc, opts, "host"), FALSE);
            json_builder_end_object(b);
        } else if (plugin) {
            *unsupported = g_strconcat("shadowsocks with the plugin ", plugin, NULL);
        }
    } else if (g_strcmp0(type, "vless") == 0) {
        yaml_node_t *reality = member(doc, p, "reality-opts"), *xhttp = member(doc, p, "xhttp-opts");
        *service = PNV_SERVICE_VLESS;
        add(b, "protocol", "vless", FALSE);
        json_builder_set_member_name(b, "settings");
        json_builder_begin_object(b);
        add(b, "address", text(doc, p, "server"), FALSE);
        add(b, "port", text(doc, p, "port"), TRUE);
        add(b, "id", text(doc, p, "uuid"), FALSE);
        add(b, "flow", text(doc, p, "flow"), FALSE);
        add(b, "encryption", text(doc, p, "encryption"), FALSE);
        json_builder_end_object(b);
        json_builder_set_member_name(b, "streamSettings");
        json_builder_begin_object(b);
        network = network_of(doc, p);
        add(b, "network", network ? network : "tcp", FALSE);
        add(b, "security", reality ? "reality" : truth(doc, p, "tls") ? "tls" : "none", FALSE);
        if (!reality && truth(doc, p, "tls")) {
            /* TLS (10.12); skip-cert-verify reaches the import as allowInsecure, which it refuses for xray. */
            json_builder_set_member_name(b, "tlsSettings");
            json_builder_begin_object(b);
            add(b, "serverName", text(doc, p, "servername"), FALSE);
            add(b, "fingerprint", text(doc, p, "client-fingerprint"), FALSE);
            add_strings(b, "alpn", doc, member(doc, p, "alpn"));
            if (truth(doc, p, "skip-cert-verify")) {
                json_builder_set_member_name(b, "allowInsecure");
                json_builder_add_boolean_value(b, TRUE);
            }
            json_builder_end_object(b);
        }
        if (g_strcmp0(network, "ws") == 0 || g_strcmp0(network, "httpupgrade") == 0) {
            yaml_node_t *ws = member(doc, p, "ws-opts");
            json_builder_set_member_name(b, g_str_equal(network, "ws") ? "wsSettings" : "httpupgradeSettings");
            json_builder_begin_object(b);
            add(b, "path", text(doc, ws, "path"), FALSE);
            add(b, "host", text(doc, member(doc, ws, "headers"), "Host"), FALSE);
            json_builder_end_object(b);
        } else if (g_strcmp0(network, "grpc") == 0) {
            json_builder_set_member_name(b, "grpcSettings");
            json_builder_begin_object(b);
            add(b, "serviceName", text(doc, member(doc, p, "grpc-opts"), "grpc-service-name"), FALSE);
            json_builder_end_object(b);
        }
        if (reality) {
            json_builder_set_member_name(b, "realitySettings");
            json_builder_begin_object(b);
            add(b, "serverName", text(doc, p, "servername"), FALSE);
            add(b, "publicKey", text(doc, reality, "public-key"), FALSE);
            add(b, "shortId", text(doc, reality, "short-id"), FALSE);
            add(b, "fingerprint", text(doc, p, "client-fingerprint"), FALSE);
            json_builder_end_object(b);
        }
        if (xhttp) {
            json_builder_set_member_name(b, "xhttpSettings");
            json_builder_begin_object(b);
            add(b, "path", text(doc, xhttp, "path"), FALSE);
            add(b, "host", text(doc, xhttp, "host"), FALSE);
            add(b, "mode", text(doc, xhttp, "mode"), FALSE);
            json_builder_end_object(b);
        }
        json_builder_end_object(b);
    } else {
        *unsupported = g_strdup(type ? type : "no type");
    }
    json_builder_end_object(b);
    json_builder_end_array(b);
    json_builder_end_object(b);
    root = json_builder_get_root(b);
    json_generator_set_root(gen, root);
    return json_generator_to_data(gen, NULL);
}

static void clash_proxy_free(gpointer data)
{
    PnvClashProxy *p = data;
    g_free(p->config);
    g_free(p->remark);
    g_free(p->unsupported);
    g_free(p);
}

gboolean pnv_clash_detect(const char *body)
{
    for (const char *line = body; line; line = strchr(line, '\n')) {
        line += *line == '\n';
        if (g_str_has_prefix(line, "proxies:"))
            return TRUE;
    }
    return FALSE;
}

GPtrArray *pnv_clash_proxies(const char *body, gsize length, gboolean *rules)
{
    yaml_parser_t parser;
    yaml_document_t doc;
    yaml_node_t *root, *proxies;
    GPtrArray *out = NULL;

    if (!yaml_parser_initialize(&parser))
        return NULL;
    yaml_parser_set_input_string(&parser, (const unsigned char *)body, length);
    if (!yaml_parser_load(&parser, &doc)) {
        yaml_parser_delete(&parser);
        return NULL;
    }
    root = yaml_document_get_root_node(&doc);
    proxies = member(&doc, root, "proxies");
    if (root && doc.nodes.top - doc.nodes.start <= MAX_NODES && proxies && proxies->type == YAML_SEQUENCE_NODE &&
        depth(&doc, proxies, 0) <= MAX_DEPTH) {
        yaml_node_t *r = member(&doc, root, "rules");
        *rules = (r && r->type == YAML_SEQUENCE_NODE && r->data.sequence.items.top > r->data.sequence.items.start) ||
                 member(&doc, root, "rule-providers");
        out = g_ptr_array_new_with_free_func(clash_proxy_free);
        for (yaml_node_item_t *i = proxies->data.sequence.items.start; i < proxies->data.sequence.items.top; i++) {
            yaml_node_t *p = node(&doc, *i);
            PnvClashProxy *proxy;
            if (!p || p->type != YAML_MAPPING_NODE)
                continue;
            proxy = g_new0(PnvClashProxy, 1);
            proxy->remark = g_strdup(text(&doc, p, "name"));
            proxy->config = convert(&doc, p, &proxy->service, &proxy->unsupported);
            g_ptr_array_add(out, proxy);
        }
    }
    yaml_document_delete(&doc);
    yaml_parser_delete(&parser);
    return out;
}
