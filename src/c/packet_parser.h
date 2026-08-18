/*
 * packet_parser.h
 *
 * Binary-aligned IPv4/TCP header definitions (RFC 791 / RFC 793) and
 * exported FFI entry points used by the Python ctypes bindings.
 *
 * All exported functions are bounds-checked against the supplied buffer
 * length and never allocate heap memory, so there is nothing for the
 * caller (or Valgrind) to leak on the C side.
 */

#ifndef PACKET_PARSER_H
#define PACKET_PARSER_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Return codes shared across the FFI surface. */
#define PP_OK                 0
#define PP_ERR_NULL_BUFFER   -1
#define PP_ERR_TOO_SHORT     -2
#define PP_ERR_BAD_VERSION   -3
#define PP_ERR_BAD_IHL       -4

/* Minimum sizes, in bytes, of a well-formed header. */
#define IP_HEADER_MIN_LEN     20
#define TCP_HEADER_MIN_LEN    20

/* Buffer size the caller must provide for dotted-quad IP strings,
 * e.g. "255.255.255.255\0". */
#define IP_STR_LEN             16

#pragma pack(push, 1)

/* IPv4 header, RFC 791 section 3.1. Bitfield order below is correct for
 * little-endian targets (x86/x86_64/aarch64), which is what this project
 * targets; network byte order fields are converted explicitly in the .c
 * file rather than relied upon here. */
typedef struct {
    uint8_t  ihl        : 4;   /* Internet Header Length, in 32-bit words */
    uint8_t  version    : 4;   /* IP version (4) */
    uint8_t  tos;              /* Type of service */
    uint16_t total_length;     /* Total packet length (network order) */
    uint16_t id;                /* Identification (network order) */
    uint16_t frag_offset;       /* Flags + fragment offset (network order) */
    uint8_t  ttl;               /* Time to live */
    uint8_t  protocol;          /* Encapsulated protocol (e.g. 6 = TCP) */
    uint16_t checksum;          /* Header checksum (network order) */
    uint32_t src_addr;          /* Source address (network order) */
    uint32_t dst_addr;          /* Destination address (network order) */
} ip_header;

/* TCP header, RFC 793 section 3.1. */
typedef struct {
    uint16_t src_port;          /* Source port (network order) */
    uint16_t dst_port;          /* Destination port (network order) */
    uint32_t seq_num;           /* Sequence number (network order) */
    uint32_t ack_num;           /* Acknowledgment number (network order) */
    uint8_t  reserved   : 4;    /* Reserved bits */
    uint8_t  data_offset: 4;    /* Data offset, in 32-bit words */
    uint8_t  flags;             /* CWR..FIN control bits, see masks below */
    uint16_t window;            /* Window size (network order) */
    uint16_t checksum;          /* Checksum (network order) */
    uint16_t urgent_ptr;        /* Urgent pointer (network order) */
} tcp_header;

#pragma pack(pop)

/* Individual TCP control bit masks within tcp_header.flags. */
#define TCP_FLAG_FIN  0x01
#define TCP_FLAG_SYN  0x02
#define TCP_FLAG_RST  0x04
#define TCP_FLAG_PSH  0x08
#define TCP_FLAG_ACK  0x10
#define TCP_FLAG_URG  0x20
#define TCP_FLAG_ECE  0x40
#define TCP_FLAG_CWR  0x80

/* Decoded TCP flags, exposed to Python via ctypes.Structure. */
typedef struct {
    int syn;
    int ack;
    int fin;
    int rst;
    int psh;
    int urg;
} TCPFlags;

/*
 * parse_tcp_flags
 *
 * Interprets `buffer` as an IPv4 packet, locates the TCP header that
 * follows the (variable-length) IP header, and decodes its control bits
 * into `flags_out`.
 *
 * `length` is the total number of valid bytes available at `buffer`.
 *
 * Returns PP_OK on success, or one of the PP_ERR_* codes above if the
 * buffer is NULL, too short to hold a complete IP+TCP header pair given
 * the IP header's own declared length, or reports an unsupported IP
 * version/IHL.
 */
int parse_tcp_flags(const unsigned char *buffer, int length, TCPFlags *flags_out);

/*
 * extract_ip_info
 *
 * Interprets `buffer` as an IPv4 packet and writes the dotted-quad
 * source and destination addresses into `src_ip` and `dst_ip`.
 *
 * Both output buffers must be at least IP_STR_LEN bytes. `length` is the
 * number of valid bytes available at `buffer`.
 *
 * Returns PP_OK on success, or one of the PP_ERR_* codes above.
 */
int extract_ip_info(const unsigned char *buffer, int length, char *src_ip, char *dst_ip);

#ifdef __cplusplus
}
#endif

#endif /* PACKET_PARSER_H */
