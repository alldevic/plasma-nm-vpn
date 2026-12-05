# libFuzzer targets (clang): cmake -DCMAKE_C_COMPILER=clang -DPNV_FUZZ=ON; run with the seeds in corpus/.
foreach(target profile extra subscription user-lists)
    string(REPLACE "-" "_" source ${target})
    add_executable(fuzz-${target} fuzz_${source}.c)
    target_link_libraries(fuzz-${target} PRIVATE pnv-profile)
    target_link_options(fuzz-${target} PRIVATE -fsanitize=fuzzer)
endforeach()

# The import parsers (6.6): one target per format, the input following the format's opening.
foreach(format "hysteria2|hy2://" "vless|vless://" "amneziawg|[Interface]\\n" "tuic|tuic://" "anytls|anytls://"
        "trojan|trojan://" "shadowsocks|ss://" "client-json|{")
    string(REPLACE "|" ";" pair "${format}")
    list(GET pair 0 name)
    list(GET pair 1 prefix)
    add_executable(fuzz-import-${name} fuzz_import.c)
    target_compile_definitions(fuzz-import-${name} PRIVATE "FUZZ_PREFIX=\"${prefix}\"")
    target_link_libraries(fuzz-import-${name} PRIVATE pnv-profile)
    target_link_options(fuzz-import-${name} PRIVATE -fsanitize=fuzzer)
endforeach()
# vmess:// (10.10): the input is the JSON, which the harness encodes (fuzz_import.c).
add_executable(fuzz-import-vmess fuzz_import.c)
target_compile_definitions(fuzz-import-vmess PRIVATE "FUZZ_PREFIX=\"\"" FUZZ_VMESS)
target_link_libraries(fuzz-import-vmess PRIVATE pnv-profile)
target_link_options(fuzz-import-vmess PRIVATE -fsanitize=fuzzer)
# vpn:// (8.19): the harness encodes the input as AmneziaVPN does, or passes it as it is (fuzz_import.c).
add_executable(fuzz-import-amnezia fuzz_import.c)
target_compile_definitions(fuzz-import-amnezia PRIVATE "FUZZ_PREFIX=\"\"" FUZZ_AMNEZIA)
target_link_libraries(fuzz-import-amnezia PRIVATE pnv-profile)
target_link_options(fuzz-import-amnezia PRIVATE -fsanitize=fuzzer)
# The rule lists' parsers (9.11): the first byte picks one (fuzz_lists.c).
add_executable(fuzz-lists fuzz_lists.c)
target_link_libraries(fuzz-lists PRIVATE pnv-lists)
target_link_options(fuzz-lists PRIVATE -fsanitize=fuzzer)
# The session resolver's DNS handling (10.14): an upstream's answer, a client's query.
add_executable(fuzz-dns fuzz_dns.c)
target_link_libraries(fuzz-dns PRIVATE pnv-dns)
target_link_options(fuzz-dns PRIVATE -fsanitize=fuzzer)
# Root's reading of the resolver's records (10.15).
add_executable(fuzz-reslink fuzz_reslink.c)
target_link_libraries(fuzz-reslink PRIVATE pnv-resrules)
target_link_options(fuzz-reslink PRIVATE -fsanitize=fuzzer)
# The compiled names the session resolver maps (10.16).
add_executable(fuzz-names fuzz_names.c)
target_link_libraries(fuzz-names PRIVATE pnv-dns)
target_link_options(fuzz-names PRIVATE -fsanitize=fuzzer)
# The application matcher (10.19).
add_executable(fuzz-appmatch fuzz_appmatch.c)
target_link_libraries(fuzz-appmatch PRIVATE pnv-resrules)
target_link_options(fuzz-appmatch PRIVATE -fsanitize=fuzzer)
