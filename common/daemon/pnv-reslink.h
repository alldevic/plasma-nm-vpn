/* SPDX-License-Identifier: MIT */
/* The link between AmneziaWG's session resolver and root (10.14, 10.15): a SOCK_SEQPACKET socket in the session's
 * run directory, bind-mounted into the resolver's namespace. For each answer with addresses the resolver sends one
 * fixed record, the name asked and the addresses with their clamped TTLs, and waits for one byte back before it
 * answers its client. Root parses no DNS: it decides from these fields alone. */
#ifndef PNV_RESLINK_H
#define PNV_RESLINK_H

#include <stdint.h>

#define PNV_RESLINK_VERSION 1
#define PNV_RESLINK_MAX_ADDRESSES 32
#define PNV_RESLINK_ACK 1
/* The TTLs the resolver's answers carry and root's elements live by, plus a minute (10.5). */
#define PNV_RESLINK_TTL_MIN 300
#define PNV_RESLINK_TTL_MAX 3600
/* The elements of each of a session's DNS-filled sets: reaching it takes the session to the full tunnel. */
#define PNV_DNS_SET_CAP 65536
/* Where the resolver finds the socket in its namespace. */
#define PNV_RESLINK_PATH "/run/plasma-nm-vpn-resolver/link"

typedef struct {
    uint8_t family; /* AF_INET or AF_INET6 */
    uint8_t reserved[3];
    uint32_t ttl;
    uint8_t address[16]; /* network byte order; IPv4 in the first 4 */
} PnvResAddress;

typedef struct {
    uint16_t version;
    uint8_t count;
    uint8_t name_length;
    char name[256]; /* the name asked: lowercase letters, digits, '-', '_' and dots, no final dot, not terminated */
    PnvResAddress addresses[PNV_RESLINK_MAX_ADDRESSES];
} PnvResRecord;

#endif
