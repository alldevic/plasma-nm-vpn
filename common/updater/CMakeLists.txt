# The updater (9.8, 9.18): the user's subscriptions and the notifier of degraded states, autostarted in the Plasma
# session. Its core is a static library, which the unit tests link.
add_library(pnv-updater-core STATIC store.cpp fetchclient.cpp explain.cpp parse.cpp)
target_compile_definitions(pnv-updater-core PRIVATE TRANSLATION_DOMAIN="plasma-nm-vpn" PNV_VERSION="${PNV_VERSION}"
    PUBLIC QT_NO_KEYWORDS)
target_include_directories(pnv-updater-core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(pnv-updater-core PUBLIC Qt6::Core Qt6::Network KF6::I18n pnv-profile)

add_executable(plasma-nm-vpn-updater main.cpp updater.cpp notifier.cpp)
target_compile_definitions(plasma-nm-vpn-updater PRIVATE TRANSLATION_DOMAIN="plasma-nm-vpn")
target_link_libraries(plasma-nm-vpn-updater PRIVATE pnv-updater-core Qt6::DBus KF6::Notifications KF6::NetworkManagerQt)
install(TARGETS plasma-nm-vpn-updater DESTINATION lib/plasma-nm-vpn)
install(FILES plasma-nm-vpn.notifyrc DESTINATION ${KDE_INSTALL_KNOTIFYRCDIR})
install(FILES plasma-nm-vpn-updater.desktop DESTINATION ${KDE_INSTALL_AUTOSTARTDIR})
