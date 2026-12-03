add_library(pnv-sb-config STATIC config.c)
target_include_directories(pnv-sb-config PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(pnv-sb-config PUBLIC pnv-profile)

add_executable(plasma-nm-vpn-service-sb main.c)
target_link_libraries(plasma-nm-vpn-service-sb PRIVATE pnv-daemon pnv-sb-config)
install(TARGETS plasma-nm-vpn-service-sb DESTINATION lib/plasma-nm-vpn)
install(FILES ${CMAKE_CURRENT_SOURCE_DIR}/../data/plasma-nm-vpn-hysteria2.name ${CMAKE_CURRENT_SOURCE_DIR}/../data/plasma-nm-vpn-tuic.name
        ${CMAKE_CURRENT_SOURCE_DIR}/../data/plasma-nm-vpn-anytls.name ${CMAKE_CURRENT_SOURCE_DIR}/../data/plasma-nm-vpn-shadowtls.name
        ${CMAKE_CURRENT_SOURCE_DIR}/../data/plasma-nm-vpn-trojan.name ${CMAKE_CURRENT_SOURCE_DIR}/../data/plasma-nm-vpn-shadowsocks.name
        DESTINATION lib/NetworkManager/VPN)
install(FILES ${CMAKE_CURRENT_SOURCE_DIR}/../data/plasma-nm-vpn-sb.conf DESTINATION share/dbus-1/system.d)
install(FILES ${CMAKE_CURRENT_SOURCE_DIR}/../data/hysteria2.json ${CMAKE_CURRENT_SOURCE_DIR}/../data/hysteria2-extra.list
        ${CMAKE_CURRENT_SOURCE_DIR}/../data/tls-fingerprint.list ${CMAKE_CURRENT_SOURCE_DIR}/../data/services
        ${CMAKE_CURRENT_SOURCE_DIR}/../data/tuic.json ${CMAKE_CURRENT_SOURCE_DIR}/../data/tuic-extra.list
        ${CMAKE_CURRENT_SOURCE_DIR}/../data/tuic-congestion-control.list
        ${CMAKE_CURRENT_SOURCE_DIR}/../data/tuic-udp-relay-mode.list
        ${CMAKE_CURRENT_SOURCE_DIR}/../data/anytls.json ${CMAKE_CURRENT_SOURCE_DIR}/../data/anytls-extra.list
        ${CMAKE_CURRENT_SOURCE_DIR}/../data/trojan.json ${CMAKE_CURRENT_SOURCE_DIR}/../data/trojan-extra.list
        ${CMAKE_CURRENT_SOURCE_DIR}/../data/shadowsocks.json ${CMAKE_CURRENT_SOURCE_DIR}/../data/shadowsocks-extra.list
        ${CMAKE_CURRENT_SOURCE_DIR}/../data/shadowtls.json ${CMAKE_CURRENT_SOURCE_DIR}/../data/shadowtls-extra.list
        ${CMAKE_CURRENT_SOURCE_DIR}/../data/shadowtls-ss-method.list
        DESTINATION ${PNV_SHARE}/sb)
# The 0.1.0 files at their old paths, for a 0.1.0 daemon running during the upgrade (compat/README.md).
install(DIRECTORY ${PROJECT_SOURCE_DIR}/compat/0.1.0/sb/ DESTINATION share/plasma-nm-vpn/sb)
