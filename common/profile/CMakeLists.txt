# GLib, json-glib and libpsl (routing entries, 9.12): the editors and the import parsers link it too (design.md, "plasma-nm user interface").
add_library(pnv-profile STATIC clientjson.c codes.c export.c extra.c import.c list.c schema.c subscription.c validate.c vpnlink.c)
set_target_properties(pnv-profile PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_include_directories(pnv-profile PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
pkg_check_modules(LIBPSL REQUIRED IMPORTED_TARGET libpsl)
target_link_libraries(pnv-profile PUBLIC PkgConfig::GLIB PkgConfig::JSONGLIB PkgConfig::LIBPSL)
