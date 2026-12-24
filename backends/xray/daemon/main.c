/* SPDX-License-Identifier: MIT */
/* The daemon for the protocols of the xray core: VLESS over XHTTP or TCP with Reality. xray gets the daemon's TUN as fd 3 through
 * plasma-nm-vpn-tun-fd, which holds CAP_NET_ADMIN to attach and drops it before exec: xray runs with no
 * capabilities and leaves the link alone. */
#include <linux/capability.h>
#include <string.h>

#include "config.h"
#include "pnv-daemon.h"
#include "pnv-lists.h"

#define DATA_DIR PNV_SHARE_DIR "/xray"
#define TUN_FD "/usr/lib/plasma-nm-vpn/plasma-nm-vpn-tun-fd"

static gboolean vless_connect(PnvSession *session, GError **error)
{
    const char *args[] = {pnv_session_tun(session), "XRAY_TUN_FD", PNV_CORE_DIR "/xray", "run", "-c",
                          "${CREDENTIALS_DIRECTORY}/config.json", NULL};
    /* ext: files are opened only inside the asset directory: the lists' store (9.6). */
    static const char *const environment[] = {"XRAY_LOCATION_ASSET=" PNV_LISTS_STORE, NULL};
    const PnvCore xray = {
        .binary = TUN_FD, .args = args, .capabilities = 1ULL << CAP_NET_ADMIN, .environment = environment};
    g_autoptr(JsonNode) template = pnv_data_json(DATA_DIR "/vless.json", error);
    PnvXrayTarget target = {
        .tun = pnv_session_tun(session),
        .server_ip = pnv_session_server_ip(session),
        .parent = pnv_session_parent(session),
        .fetch_port = pnv_session_fetch_port(session),
        .fetch_user = PNV_FETCH_USER,
        .fetch_password = pnv_session_fetch_password(session),
        .ipv6 = pnv_session_tun6_cidr(session) != NULL,
        .lists = pnv_session_rule_sets(session, ".dat"),
        .forced_source = pnv_session_forced_source(session),
    };
    g_autofree char *config = template ? pnv_xray_vless_config(template, pnv_session_profile(session), &target, error)
                                       : NULL;
    gboolean ok = config && pnv_session_start_core(session, &xray, config, error);

    if (config)
        explicit_bzero(config, strlen(config));
    return ok;
}

/* Latency on demand (10.22): the session's config for a probe, without the TUN, with the fetch inbound as the
 * probe's SOCKS inbound. */
static char *vless_probe(const PnvProfile *profile, const char *server_ip, guint port, const char *user,
                         const char *password, GError **error)
{
    g_autoptr(JsonNode) template = pnv_xray_load_template(DATA_DIR "/vless.json", error);
    PnvXrayTarget target = {.tun = "pnv-probe", .server_ip = server_ip, .fetch_port = port, .fetch_user = user,
                            .fetch_password = password};
    g_autofree char *config = NULL;
    char *out;

    if (!template || !(config = pnv_xray_vless_config(template, profile, &target, error)))
        return NULL;
    out = pnv_probe_strip(config, error);
    explicit_bzero(config, strlen(config));
    return out;
}

static const PnvListFile lists[] = {
    {"extra/", DATA_DIR "/vless-extra.list"},
    {"xhttp-extra/", DATA_DIR "/xhttp-extra.list"},
    {"tls-fingerprint/", DATA_DIR "/tls-fingerprint.list"},
    {"xhttp-mode/", DATA_DIR "/xhttp-mode.list"},
    {NULL},
};

static const PnvProtocol vless = {
    .service = PNV_SERVICE_VLESS,
    .name = "vless",
    .lists = lists,
    .data_files = (const char *const[]){DATA_DIR "/vless.json", NULL},
    .connect = vless_connect,
    .probe_config = vless_probe,
    .probe_core = "xray",
    .forced = TRUE,
    .forced_source = TRUE,
    .udp_sources = TRUE,
};

static const PnvProtocol *const protocols[] = {&vless, NULL};

int main(int argc, char **argv)
{
    return pnv_daemon_main(argc, argv, protocols);
}
