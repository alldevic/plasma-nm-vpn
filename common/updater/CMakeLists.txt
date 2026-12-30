# The updater (9.8, 9.18): the user's subscriptions and the notifier of degraded states, autostarted in the Plasma
# session. Its core is a static library, which the unit tests link.
# The user's lists (9.15) are expanded into the defaults: their code, built here without the widgets library.
add_library(pnv-updater-core STATIC store.cpp fetchclient.cpp explain.cpp parse.cpp merge.cpp startvpn.cpp importlink.cpp
    ${PROJECT_SOURCE_DIR}/common/widgets/routinglists.cpp ${PROJECT_SOURCE_DIR}/common/widgets/messages.cpp
    ${PROJECT_SOURCE_DIR}/common/widgets/guardstatus.cpp)
target_compile_definitions(pnv-updater-core PRIVATE TRANSLATION_DOMAIN="plasma-nm-vpn" PNV_VERSION="${PNV_VERSION}"
    PNV_WIDGETS_STATIC_DEFINE PUBLIC QT_NO_KEYWORDS)
target_include_directories(pnv-updater-core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR} ${PROJECT_SOURCE_DIR}/common/widgets
    ${PROJECT_BINARY_DIR}/common/widgets)
target_link_libraries(pnv-updater-core PUBLIC Qt6::Core Qt6::Network KF6::I18n KF6::NetworkManagerQt pnv-profile)
add_dependencies(pnv-updater-core pnv-widgets)

add_executable(plasma-nm-vpn-updater main.cpp updater.cpp networks.cpp byitself.cpp notifier.cpp nmconnections.cpp)
target_compile_definitions(plasma-nm-vpn-updater PRIVATE TRANSLATION_DOMAIN="plasma-nm-vpn" PNV_VERSION="${PNV_VERSION}")
target_link_libraries(plasma-nm-vpn-updater PRIVATE pnv-updater-core Qt6::DBus KF6::Notifications KF6::NetworkManagerQt)
install(TARGETS plasma-nm-vpn-updater DESTINATION lib/plasma-nm-vpn)
install(FILES plasma-nm-vpn.notifyrc DESTINATION ${KDE_INSTALL_KNOTIFYRCDIR})
install(FILES plasma-nm-vpn-updater.desktop DESTINATION ${KDE_INSTALL_AUTOSTARTDIR})
# Started on demand too: the module (9.20) reaches it before the session's autostart has, or after it quit.
install(FILES io.github.alldevic.PlasmaNmVpn.service DESTINATION ${KDE_INSTALL_DBUSSERVICEDIR})
