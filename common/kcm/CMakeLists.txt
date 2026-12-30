# The subscriptions in System Settings (9.20): a widget module talking to the updater on the session bus.
add_library(kcm_pnv_subscriptions MODULE kcm.cpp subscriptionskcm.cpp networkspage.cpp checkpage.cpp way.cpp)
target_compile_definitions(kcm_pnv_subscriptions PRIVATE TRANSLATION_DOMAIN="plasma-nm-vpn" PNV_VERSION="${PNV_VERSION}")
target_link_libraries(kcm_pnv_subscriptions PRIVATE Qt6::Widgets Qt6::DBus Qt6::Network KF6::KCMUtils KF6::I18n KF6::WidgetsAddons pnv-widgets)
set_target_properties(kcm_pnv_subscriptions PROPERTIES INSTALL_RPATH ${KDE_INSTALL_FULL_LIBDIR}/plasma-nm-vpn)
install(TARGETS kcm_pnv_subscriptions DESTINATION ${KDE_INSTALL_PLUGINDIR}/plasma/kcms/systemsettings_qwidgets)
