pkg_check_modules(LIBCURL REQUIRED IMPORTED_TARGET libcurl)

# The compiled lists and their manifest, for the daemons too; the parsers and bounds need libpsl, the fetch libcurl.
add_library(pnv-lists-store STATIC compile.c names.c)
target_include_directories(pnv-lists-store PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(pnv-lists-store PUBLIC pnv-profile PkgConfig::GLIB PkgConfig::JSONGLIB)
add_library(pnv-lists STATIC parse.c check.c)
target_link_libraries(pnv-lists PUBLIC pnv-lists-store)
add_library(pnv-fetch STATIC fetch.c)
target_compile_definitions(pnv-fetch PRIVATE PNV_VERSION="${PNV_VERSION}")
target_link_libraries(pnv-fetch PUBLIC pnv-lists PkgConfig::LIBCURL)

add_executable(plasma-nm-vpn-lists main.c)
target_link_libraries(plasma-nm-vpn-lists PRIVATE pnv-lists pnv-fetch)
# The subscriptions' fetches (9.18), socket-activated.
add_executable(plasma-nm-vpn-fetch fetchd.c)
target_link_libraries(plasma-nm-vpn-fetch PRIVATE pnv-fetch)
install(TARGETS plasma-nm-vpn-lists plasma-nm-vpn-fetch DESTINATION lib/plasma-nm-vpn)
install(FILES ${PROJECT_SOURCE_DIR}/common/data/lists.conf DESTINATION ${PNV_SHARE})
install(FILES ${PROJECT_SOURCE_DIR}/common/data/plasma-nm-vpn-lists.service
              ${PROJECT_SOURCE_DIR}/common/data/plasma-nm-vpn-lists-fetch.service
              ${PROJECT_SOURCE_DIR}/common/data/plasma-nm-vpn-lists-check.service
              ${PROJECT_SOURCE_DIR}/common/data/plasma-nm-vpn-lists.timer
              ${PROJECT_SOURCE_DIR}/common/data/plasma-nm-vpn-fetch.socket
              ${PROJECT_SOURCE_DIR}/common/data/plasma-nm-vpn-fetch@.service
        DESTINATION lib/systemd/system)
