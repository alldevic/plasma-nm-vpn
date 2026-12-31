# GLib, json-glib, libpsl (routing entries, 9.12) and libyaml (subscriptions, 9.17): the editors and the import parsers link it too (design.md, "plasma-nm user interface").
add_library(pnv-profile STATIC clash.c clientjson.c codes.c export.c extra.c import.c list.c schema.c subscription.c userlists.c validate.c vpnlink.c way.c)
set_target_properties(pnv-profile PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_include_directories(pnv-profile PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
pkg_check_modules(LIBPSL REQUIRED IMPORTED_TARGET libpsl)
# libyaml for Clash and Mihomo subscriptions (9.17), as 9.8 chose.
pkg_check_modules(LIBYAML REQUIRED IMPORTED_TARGET yaml-0.1)
target_link_libraries(pnv-profile PUBLIC PkgConfig::GLIB PkgConfig::JSONGLIB PkgConfig::LIBPSL PRIVATE PkgConfig::LIBYAML)
