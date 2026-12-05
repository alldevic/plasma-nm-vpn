# One editor module per protocol of the package (6.3, 8.16): its static library (the unit tests link it) and its
# plugin with the metadata plasma-nm finds it by.
function(pnv_sb_editor protocol name)
    pnv_editor_metadata(${CMAKE_CURRENT_BINARY_DIR}/plasmanetworkmanagement_pnv_${protocol}ui.json
        SERVICE org.freedesktop.NetworkManager.pnv.${protocol}
        NAME "${name}" DESCRIPTION "${name} VPN connection (plasma-nm-vpn)"
        NAME_RU "${name}" DESCRIPTION_RU "VPN-соединение ${name} (plasma-nm-vpn)")
    add_library(pnv-${protocol}-editor STATIC ${protocol}widget.cpp)
    set_target_properties(pnv-${protocol}-editor PROPERTIES POSITION_INDEPENDENT_CODE ON)
    target_compile_definitions(pnv-${protocol}-editor PRIVATE TRANSLATION_DOMAIN="plasma-nm-vpn")
    target_include_directories(pnv-${protocol}-editor PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
    target_link_libraries(pnv-${protocol}-editor PUBLIC pnv-editor-common)

    add_library(plasmanetworkmanagement_pnv_${protocol}ui MODULE ${protocol}ui.cpp)
    target_include_directories(plasmanetworkmanagement_pnv_${protocol}ui PRIVATE ${CMAKE_CURRENT_BINARY_DIR})
    target_link_libraries(plasmanetworkmanagement_pnv_${protocol}ui PRIVATE pnv-${protocol}-editor)
    pnv_editor_install(plasmanetworkmanagement_pnv_${protocol}ui)
endfunction()

pnv_sb_editor(hysteria2 "Hysteria2")
pnv_sb_editor(tuic "TUIC")
pnv_sb_editor(anytls "AnyTLS")
pnv_sb_editor(shadowtls "ShadowTLS")
pnv_sb_editor(trojan "Trojan")
pnv_sb_editor(shadowsocks "Shadowsocks")
pnv_sb_editor(vmess "VMess")
