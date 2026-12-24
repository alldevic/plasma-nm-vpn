/* SPDX-License-Identifier: MIT */
/* The daemon for the protocols of the sing-box core: Hysteria2, TUIC (8.13), AnyTLS (8.14), ShadowTLS (8.15),
 * Trojan (9.16a), Shadowsocks (9.16b). */
#include <linux/capability.h>
#include <string.h>

#include "config.h"
#include "pnv-daemon.h"

static const char *const singbox_args[] = {"run", "-c", "${CREDENTIALS_DIRECTORY}/config.json", NULL};

static const PnvCore singbox = {
    .binary = "sing-box",
    .args = singbox_args,
    .capabilities = 1ULL << CAP_NET_ADMIN,
};

#define TEMPLATE_DIR PNV_SHARE_DIR "/sb"

typedef char *(*Generator)(JsonNode *template, const PnvProfile *profile, const PnvSbTarget *target, GError **error);

/* The template of the protocol, filled by its generator; the config never stays in memory after the start. */
static gboolean start_core(PnvSession *session, const char *template_path, Generator generate, GError **error)
{
    g_autoptr(JsonNode) template = pnv_data_json(template_path, error);
    PnvSbTarget target = {
        .tun = pnv_session_tun(session),
        .tun_cidr = pnv_session_tun_cidr(session),
        .mtu = pnv_session_mtu(session),
        .server_ip = pnv_session_server_ip(session),
        .parent = pnv_session_parent(session),
        .tun_cidr6 = pnv_session_tun6_cidr(session),
        .fetch_port = pnv_session_fetch_port(session),
        .fetch_user = PNV_FETCH_USER,
        .fetch_password = pnv_session_fetch_password(session),
        .rule_sets = pnv_session_rule_sets(session, ".srs"),
        .forced_tun = pnv_session_forced_tun(session),
        .forced_cidr = pnv_session_forced_cidr(session),
    };
    const PnvProfile *profile = pnv_session_profile(session);

    /* The core's own resolver asks the profile's first DNS server, or the daemon's default, through the proxy. */
    target.dns = profile->dns && profile->dns->len ? profile->dns->pdata[0] : "1.1.1.1";
    g_autofree char *config = template ? generate(template, profile, &target, error) : NULL;
    gboolean ok = config && pnv_session_start_core(session, &singbox, config, error);

    if (config)
        explicit_bzero(config, strlen(config));
    return ok;
}

/* Latency on demand (10.22): the session's config for a probe, without the TUN, with the fetch inbound as the
 * probe's SOCKS inbound. */
static char *probe(const char *template_path, Generator generate, const PnvProfile *profile, const char *server_ip,
                   guint port, const char *user, const char *password, GError **error)
{
    g_autoptr(JsonNode) template = pnv_sb_load_template(template_path, error);
    PnvSbTarget target = {.tun = "pnv-probe", .tun_cidr = "198.18.0.1/30", .mtu = 1400, .server_ip = server_ip,
                          .fetch_port = port, .fetch_user = user, .fetch_password = password};
    g_autofree char *config = NULL;
    char *out;

    target.dns = profile->dns && profile->dns->len ? profile->dns->pdata[0] : "1.1.1.1";
    if (!template || !(config = generate(template, profile, &target, error)))
        return NULL;
    out = pnv_probe_strip(config, error);
    explicit_bzero(config, strlen(config));
    return out;
}

#define PROBE(name, file, generator)                                                                                \
    static char *name##_probe(const PnvProfile *profile, const char *server_ip, guint port, const char *user,       \
                              const char *password, GError **error)                                                \
    {                                                                                                                \
        return probe(TEMPLATE_DIR "/" file, generator, profile, server_ip, port, user, password, error);            \
    }

PROBE(hysteria2, "hysteria2.json", pnv_sb_hysteria2_config)
PROBE(tuic, "tuic.json", pnv_sb_tuic_config)
PROBE(trojan, "trojan.json", pnv_sb_trojan_config)
PROBE(vmess, "vmess.json", pnv_sb_vmess_config)
PROBE(shadowsocks, "shadowsocks.json", pnv_sb_shadowsocks_config)
PROBE(anytls, "anytls.json", pnv_sb_anytls_config)
PROBE(shadowtls, "shadowtls.json", pnv_sb_shadowtls_config)

static gboolean hysteria2_connect(PnvSession *session, GError **error)
{
    return start_core(session, TEMPLATE_DIR "/hysteria2.json", pnv_sb_hysteria2_config, error);
}

static gboolean tuic_connect(PnvSession *session, GError **error)
{
    return start_core(session, TEMPLATE_DIR "/tuic.json", pnv_sb_tuic_config, error);
}

static gboolean trojan_connect(PnvSession *session, GError **error)
{
    return start_core(session, TEMPLATE_DIR "/trojan.json", pnv_sb_trojan_config, error);
}

static gboolean vmess_connect(PnvSession *session, GError **error)
{
    return start_core(session, TEMPLATE_DIR "/vmess.json", pnv_sb_vmess_config, error);
}

static gboolean shadowsocks_connect(PnvSession *session, GError **error)
{
    return start_core(session, TEMPLATE_DIR "/shadowsocks.json", pnv_sb_shadowsocks_config, error);
}

static gboolean anytls_connect(PnvSession *session, GError **error)
{
    return start_core(session, TEMPLATE_DIR "/anytls.json", pnv_sb_anytls_config, error);
}

static gboolean shadowtls_connect(PnvSession *session, GError **error)
{
    return start_core(session, TEMPLATE_DIR "/shadowtls.json", pnv_sb_shadowtls_config, error);
}

static const PnvProtocol hysteria2 = {
    .service = PNV_SERVICE_HYSTERIA2,
    .name = "hysteria2",
    .lists = (const PnvListFile[]){{"extra/", TEMPLATE_DIR "/hysteria2-extra.list"}, {NULL}},
    .data_files = (const char *const[]){TEMPLATE_DIR "/hysteria2.json", NULL},
    .connect = hysteria2_connect,
    .probe_config = hysteria2_probe,
    .probe_core = "sing-box",
    .forced = TRUE,
    .udp_sources = TRUE,
    .fetch_udp = TRUE,
};

static const PnvProtocol tuic = {
    .service = PNV_SERVICE_TUIC,
    .name = "tuic",
    .lists = (const PnvListFile[]){{"extra/", TEMPLATE_DIR "/tuic-extra.list"},
                                    {"congestion-control/", TEMPLATE_DIR "/tuic-congestion-control.list"},
                                    {"udp-relay-mode/", TEMPLATE_DIR "/tuic-udp-relay-mode.list"},
                                    {NULL}},
    .data_files = (const char *const[]){TEMPLATE_DIR "/tuic.json", NULL},
    .connect = tuic_connect,
    .probe_config = tuic_probe,
    .probe_core = "sing-box",
    .forced = TRUE,
    .udp_sources = TRUE,
    .fetch_udp = TRUE,
};

static const PnvProtocol trojan = {
    .service = PNV_SERVICE_TROJAN,
    .name = "trojan",
    .lists = (const PnvListFile[]){{"extra/", TEMPLATE_DIR "/trojan-extra.list"},
                                   {"tls-fingerprint/", TEMPLATE_DIR "/tls-fingerprint.list"},
                                   {NULL}},
    .data_files = (const char *const[]){TEMPLATE_DIR "/trojan.json", NULL},
    .connect = trojan_connect,
    .probe_config = trojan_probe,
    .probe_core = "sing-box",
    .forced = TRUE,
    .udp_sources = TRUE,
    .fetch_udp = TRUE,
};

static const PnvProtocol vmess = {
    .service = PNV_SERVICE_VMESS,
    .name = "vmess",
    .lists = (const PnvListFile[]){{"extra/", TEMPLATE_DIR "/vmess-extra.list"},
                                   {"tls-fingerprint/", TEMPLATE_DIR "/tls-fingerprint.list"},
                                   {NULL}},
    .data_files = (const char *const[]){TEMPLATE_DIR "/vmess.json", NULL},
    .connect = vmess_connect,
    .probe_config = vmess_probe,
    .probe_core = "sing-box",
    .forced = TRUE,
    .udp_sources = TRUE,
    .fetch_udp = TRUE,
};

static const PnvProtocol shadowsocks = {
    .service = PNV_SERVICE_SHADOWSOCKS,
    .name = "shadowsocks",
    .lists = (const PnvListFile[]){{"extra/", TEMPLATE_DIR "/shadowsocks-extra.list"},
                                   {"ss-method/", TEMPLATE_DIR "/shadowtls-ss-method.list"},
                                   {NULL}},
    .data_files = (const char *const[]){TEMPLATE_DIR "/shadowsocks.json", NULL},
    .connect = shadowsocks_connect,
    .probe_config = shadowsocks_probe,
    .probe_core = "sing-box",
    .forced = TRUE,
    .udp_sources = TRUE,
    .fetch_udp = TRUE,
};

static const PnvProtocol anytls = {
    .service = PNV_SERVICE_ANYTLS,
    .name = "anytls",
    .lists = (const PnvListFile[]){{"extra/", TEMPLATE_DIR "/anytls-extra.list"},
                                    {"tls-fingerprint/", TEMPLATE_DIR "/tls-fingerprint.list"},
                                    {NULL}},
    .data_files = (const char *const[]){TEMPLATE_DIR "/anytls.json", NULL},
    .connect = anytls_connect,
    .probe_config = anytls_probe,
    .probe_core = "sing-box",
    .forced = TRUE,
    .udp_sources = TRUE,
    .fetch_udp = TRUE,
};

static const PnvProtocol shadowtls = {
    .service = PNV_SERVICE_SHADOWTLS,
    .name = "shadowtls",
    .lists = (const PnvListFile[]){{"extra/", TEMPLATE_DIR "/shadowtls-extra.list"},
                                    {"tls-fingerprint/", TEMPLATE_DIR "/tls-fingerprint.list"},
                                    {"ss-method/", TEMPLATE_DIR "/shadowtls-ss-method.list"},
                                    {NULL}},
    .data_files = (const char *const[]){TEMPLATE_DIR "/shadowtls.json", NULL},
    .connect = shadowtls_connect,
    .probe_config = shadowtls_probe,
    .probe_core = "sing-box",
    .forced = TRUE,
    .udp_sources = TRUE,
    .fetch_udp = TRUE,
};

static const PnvProtocol *const protocols[] = {&hysteria2, &tuic, &anytls, &shadowtls, &trojan, &shadowsocks, &vmess, NULL};

int main(int argc, char **argv)
{
    return pnv_daemon_main(argc, argv, protocols);
}
