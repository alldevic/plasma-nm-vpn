/* SPDX-License-Identifier: MIT */
/* plasma-nm-vpn-tun-fd NAME VAR COMMAND...: attach to the existing persistent TUN NAME, put it on fd 3, set VAR=3,
 * drop every capability and exec COMMAND. The TUN has no owner, so attaching takes CAP_NET_ADMIN, which the unit
 * gives this helper only: xray given its TUN this way leaves the link alone and runs with none (0.4, 0.6, 8.10). */
#include <errno.h>
#include <fcntl.h>
#include <linux/if_tun.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <linux/capability.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    struct ifreq ifr = {.ifr_flags = IFF_TUN | IFF_NO_PI};
    int fd;

    if (argc < 4 || strlen(argv[1]) >= IFNAMSIZ) {
        fprintf(stderr, "usage: plasma-nm-vpn-tun-fd NAME VAR COMMAND...\n");
        return 2;
    }
    strcpy(ifr.ifr_name, argv[1]);
    fd = open("/dev/net/tun", O_RDWR);
    if (fd < 0 || ioctl(fd, TUNSETIFF, &ifr) != 0) {
        fprintf(stderr, "cannot attach to %s: %s\n", argv[1], strerror(errno));
        return 1;
    }
    if (fd != 3 && (dup2(fd, 3) != 3 || close(fd) != 0)) {
        fprintf(stderr, "cannot move the TUN to fd 3: %s\n", strerror(errno));
        return 1;
    }
    if (setenv(argv[2], "3", 1) != 0)
        return 1;
    /* Ambient first: with them gone and the other sets empty, the exec gives COMMAND nothing. */
    {
        struct __user_cap_header_struct header = {_LINUX_CAPABILITY_VERSION_3, 0};
        struct __user_cap_data_struct none[2] = {{0}};
        if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) != 0 || syscall(SYS_capset, &header, none) != 0) {
            fprintf(stderr, "cannot drop the capabilities: %s\n", strerror(errno));
            return 1;
        }
    }
    execv(argv[3], argv + 3);
    fprintf(stderr, "cannot run %s: %s\n", argv[3], strerror(errno));
    return 1;
}
