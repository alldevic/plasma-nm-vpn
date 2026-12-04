# Test build only: the integration cases' helpers, never in a package.
add_executable(pnv-banner-form banner-form.cpp)
target_link_libraries(pnv-banner-form PRIVATE pnv-widgets)
# Installed next to the packaged widget library, which it then uses.
set_target_properties(pnv-banner-form PROPERTIES INSTALL_RPATH ${KDE_INSTALL_FULL_LIBDIR}/plasma-nm-vpn)
install(TARGETS pnv-banner-form DESTINATION ${CMAKE_INSTALL_LIBDIR}/plasma-nm-vpn/test)

add_executable(pnv-editor-form editor-form.cpp)
target_link_libraries(pnv-editor-form PRIVATE pnv-editor-deps pnv-widgets)
# Installed next to the packaged widget library, which it then uses.
set_target_properties(pnv-editor-form PROPERTIES INSTALL_RPATH ${KDE_INSTALL_FULL_LIBDIR}/plasma-nm-vpn)
install(TARGETS pnv-editor-form DESTINATION ${CMAKE_INSTALL_LIBDIR}/plasma-nm-vpn/test)

add_executable(pnv-kcm-form kcm-form.cpp)
target_link_libraries(pnv-kcm-form PRIVATE Qt6::Widgets Qt6::DBus KF6::KCMUtils KF6::CoreAddons)
install(TARGETS pnv-kcm-form DESTINATION ${CMAKE_INSTALL_LIBDIR}/plasma-nm-vpn/test)

add_executable(pnv-notify-sink notify-sink.cpp)
target_link_libraries(pnv-notify-sink PRIVATE Qt6::DBus)
install(TARGETS pnv-notify-sink DESTINATION ${CMAKE_INSTALL_LIBDIR}/plasma-nm-vpn/test)
