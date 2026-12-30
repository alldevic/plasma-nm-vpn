add_executable(nmvpn main.c)
target_link_libraries(nmvpn PRIVATE pnv-daemon)
install(TARGETS nmvpn DESTINATION bin)
