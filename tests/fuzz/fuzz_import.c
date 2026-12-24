/* SPDX-License-Identifier: MIT */
/* The import parsers (6.6), one target per format (FUZZ_PREFIX): the input follows the format's opening, so the
 * fuzzer spends its time inside the parser. Built once per format by CMake. */
#include <string.h>

#include <gio/gio.h>

#include "pnv-profile.h"

int LLVMFuzzerTestOneInput(const guint8 *bytes, size_t size);

/* Small lists in the shape of the cores' ones, so allowlisted parameters are reachable. */
static const char *const lists[][2] = {
    {"extra/", "udp_fragment\nnetwork\ntls\ntls.min_version\ntls.disable_sni\nmax_concurrent_streams\nmin_idle_session\n"},
    {"xhttp-extra/", "headers\nheaders.*\nxPaddingBytes\n"},
    {"tls-fingerprint/", "chrome\nfirefox\n"},
    {"xhttp-mode/", "auto\npacket-up\n"},
    {"extra/", "mux\nmux.enabled\nstreamSettings\nstreamSettings.realitySettings\n"
               "streamSettings.realitySettings.mldsa65Verify\nsettings\nsettings.multiplex\n"
               "settings.multiplex.maxInnerConns\nsettings.multiplex.xudpProxyUDP443\n"},
    {"xhttp-extra/", "xmux\nxmux.maxConcurrency\nuplinkChunkSize\n"},
    {"congestion-control/", "cubic\nbbr\n"},
    {"udp-relay-mode/", "native\nquic\nstream\n"},
    {"ss-method/", "2022-blake3-aes-128-gcm 16\naes-128-gcm\n"},
    {"awg/", "awg-jc Jc uint16\nawg-h1 H1 u32range\nawg-i1 I1 chain\nawg-randomtrailers RandomTrailers onoff\n"},
};

static void check(const char *value)
{
    g_assert(!strchr(value, '\n') && g_utf8_validate(value, -1, NULL));
}

#ifdef FUZZ_AMNEZIA
/* vpn:// (8.19, FUZZ_AMNEZIA): the first byte picks the layer. 0: the rest is the JSON, compressed and encoded here
 * as AmneziaVPN does, so mutations reach the JSON through the decoder; 1: the rest follows vpn:// as it is (the
 * decoder itself); otherwise the rest is pasted JSON. */
static char *amnezia(const guint8 *bytes, size_t size)
{
    g_autoptr(GConverter) z = NULL;
    g_autofree guint8 *packed = NULL;
    g_autofree char *b64 = NULL;
    gsize read, written;

    if (!size || bytes[0] > 1)
        return g_strndup((const char *)bytes + (size ? 1 : 0), size ? size - 1 : 0);
    if (bytes[0] == 1) {
        g_autofree char *rest = g_strndup((const char *)bytes + 1, size - 1);
        return g_strconcat("vpn://", rest, NULL);
    }
    z = G_CONVERTER(g_zlib_compressor_new(G_ZLIB_COMPRESSOR_FORMAT_ZLIB, 8));
    packed = g_malloc(size + 128);
    memset(packed, 0, 4);
    if (g_converter_convert(z, bytes + 1, size - 1, packed + 4, size + 124, G_CONVERTER_INPUT_AT_END, &read,
                            &written, NULL) != G_CONVERTER_FINISHED)
        return g_strdup("");
    b64 = g_base64_encode(packed, written + 4);
    for (char *c = b64; *c; c++)
        *c = *c == '+' ? '-' : *c == '/' ? '_' : *c;
    return g_strconcat("vpn://", b64, NULL);
}
#endif

int LLVMFuzzerTestOneInput(const guint8 *bytes, size_t size)
{
    g_autoptr(PnvList) all = pnv_list_new();
    g_autofree char *text = g_malloc(strlen(FUZZ_PREFIX) + size + 1);
    g_auto(PnvProblem) problem = {0};
    g_autoptr(PnvImport) import = NULL;
    GHashTableIter it;
    gpointer key, value;

    for (guint i = 0; i < G_N_ELEMENTS(lists); i++) {
        g_autoptr(PnvList) one = pnv_list_parse(lists[i][1], "fuzz", NULL);
        pnv_list_merge(all, one, lists[i][0]);
    }
#ifdef FUZZ_AMNEZIA
    g_free(text);
    text = amnezia(bytes, size);
#elif defined(FUZZ_VMESS)
    /* vmess:// (10.10): the input is v2rayN's JSON, encoded here, so mutations reach the JSON. */
    {
        g_autofree char *b64 = g_base64_encode(bytes, size);
        g_free(text);
        text = g_strconcat("vmess://", b64, NULL);
    }
#else
    memcpy(text, FUZZ_PREFIX, strlen(FUZZ_PREFIX));
    memcpy(text + strlen(FUZZ_PREFIX), bytes, size);
    text[strlen(FUZZ_PREFIX) + size] = '\0';
#endif
    import = pnv_import(text, NULL, all, &problem);
    if (!import) {
        g_autofree char *reason = pnv_problem_describe(&problem);
        g_assert(!strchr(reason, '\n'));
        g_assert((problem.code >= PNV_CODES_VALIDATOR_FIRST && problem.code <= PNV_CODES_PARSER_LAST) ||
                 (problem.code >= PNV_CODES_VALIDATOR2_FIRST && problem.code <= PNV_CODES_VALIDATOR3_LAST) ||
                 (problem.code >= PNV_CODES_VALIDATOR4_FIRST && problem.code <= PNV_CODES_VALIDATOR5_LAST));
        return 0;
    }
    /* What comes out passed the validators: no line breaks, valid UTF-8. */
    g_hash_table_iter_init(&it, import->data);
    while (g_hash_table_iter_next(&it, &key, &value))
        check(value);
    g_hash_table_iter_init(&it, import->secrets);
    while (g_hash_table_iter_next(&it, &key, &value))
        check(value);
    for (guint i = 0; i < import->warnings->len; i++) {
        PnvCode code = g_array_index(import->warnings, PnvProblem, i).code;
        g_assert((code >= PNV_CODES_PARSER_FIRST && code <= PNV_CODES_PARSER_LAST) ||
                 (code >= PNV_CODES_PARSER2_FIRST && code <= PNV_CODES_PARSER2_LAST) ||
                 (code >= PNV_CODES_PARSER3_FIRST && code <= PNV_CODES_PARSER3_LAST));
    }
    return 0;
}
