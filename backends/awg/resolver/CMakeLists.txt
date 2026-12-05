# The session resolver of AmneziaWG's domain rules (10.14); its DNS handling is a library for the unit tests and
# the fuzz target.
add_library(pnv-dns STATIC dns.c ${PROJECT_SOURCE_DIR}/common/lists/names.c)
target_include_directories(pnv-dns PUBLIC ${CMAKE_CURRENT_SOURCE_DIR} ${PROJECT_SOURCE_DIR}/common/daemon
                           ${PROJECT_SOURCE_DIR}/common/lists)
target_link_libraries(pnv-dns PUBLIC PkgConfig::GLIB)

add_executable(plasma-nm-vpn-resolver main.c)
target_link_libraries(plasma-nm-vpn-resolver PRIVATE pnv-dns)
install(TARGETS plasma-nm-vpn-resolver DESTINATION lib/plasma-nm-vpn)
