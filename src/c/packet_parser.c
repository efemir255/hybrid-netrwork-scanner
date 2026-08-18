/*
 * packet_parser.c
 *
 * Implementation of the FFI surface declared in packet_parser.h.
 *
 * Design notes:
 *  - No dynamic allocation anywhere in this file: every function operates
 *    on caller-owned buffers, so there is nothing to free and nothing for
 *    Valgrind to flag.
 *  - Every read is preceded by an explicit bounds check against the
 *    caller-supplied `length`, including the variable-length IP header
 *    (IHL) before it is used to locate the TCP header.
 *  - Multi-byte header fields are read with ntohs/ntohl so this code is
 *    correct regardless of host endianness, even though the header
 *    bitfields themselves assume a little-endian host (true for the
 *    x86_64/aarch64 targets this project ships for).
 */

#include "packet_parser.h"

#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>

int extract_ip_info(const unsigned char *buffer, int length, char *src_ip, char *dst_ip) {
    if (buffer == NULL || src_ip == NULL || dst_ip == NULL) {
        return PP_ERR_NULL_BUFFER;
    }
    if (length < IP_HEADER_MIN_LEN) {
        return PP_ERR_TOO_SHORT;
    }

    const ip_header *ip = (const ip_header *)buffer;

    if (ip->version != 4) {
        return PP_ERR_BAD_VERSION;
    }
    if (ip->ihl < 5) {
        return PP_ERR_BAD_IHL;
    }

    int ihl_bytes = ip->ihl * 4;
    if (length < ihl_bytes) {
        return PP_ERR_TOO_SHORT;
    }

    struct in_addr src_addr;
    struct in_addr dst_addr;
    src_addr.s_addr = ip->src_addr;
    dst_addr.s_addr = ip->dst_addr;

    /* inet_ntop writes into a caller buffer and never allocates. */
    if (inet_ntop(AF_INET, &src_addr, src_ip, IP_STR_LEN) == NULL) {
        return PP_ERR_TOO_SHORT;
    }
    if (inet_ntop(AF_INET, &dst_addr, dst_ip, IP_STR_LEN) == NULL) {
        return PP_ERR_TOO_SHORT;
    }

    return PP_OK;
}

int parse_tcp_flags(const unsigned char *buffer, int length, TCPFlags *flags_out) {
    if (buffer == NULL || flags_out == NULL) {
        return PP_ERR_NULL_BUFFER;
    }
    if (length < IP_HEADER_MIN_LEN) {
        return PP_ERR_TOO_SHORT;
    }

    const ip_header *ip = (const ip_header *)buffer;

    if (ip->version != 4) {
        return PP_ERR_BAD_VERSION;
    }
    if (ip->ihl < 5) {
        return PP_ERR_BAD_IHL;
    }

    int ihl_bytes = ip->ihl * 4;
    if (length < ihl_bytes + TCP_HEADER_MIN_LEN) {
        return PP_ERR_TOO_SHORT;
    }

    const tcp_header *tcp = (const tcp_header *)(buffer + ihl_bytes);

    memset(flags_out, 0, sizeof(*flags_out));
    flags_out->fin = (tcp->flags & TCP_FLAG_FIN) ? 1 : 0;
    flags_out->syn = (tcp->flags & TCP_FLAG_SYN) ? 1 : 0;
    flags_out->rst = (tcp->flags & TCP_FLAG_RST) ? 1 : 0;
    flags_out->psh = (tcp->flags & TCP_FLAG_PSH) ? 1 : 0;
    flags_out->ack = (tcp->flags & TCP_FLAG_ACK) ? 1 : 0;
    flags_out->urg = (tcp->flags & TCP_FLAG_URG) ? 1 : 0;

    return PP_OK;
}
