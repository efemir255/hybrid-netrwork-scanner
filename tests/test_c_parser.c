/*
 * test_c_parser.c
 *
 * Standalone C test harness for packet_parser.c. Links the source file
 * directly (see Makefile's test-c target) so it can be run under
 * Valgrind without the ctypes layer in the way.
 *
 * Builds a synthetic IPv4+TCP byte buffer by hand (no libpcap
 * dependency) and exercises both the happy path and the bounds/error
 * checks required by the spec.
 */

#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>
#include <assert.h>

#include "../src/c/packet_parser.h"

static int g_failures = 0;

#define CHECK(cond, msg) \
    do { \
        if (!(cond)) { \
            fprintf(stderr, "FAIL: %s (line %d)\n", (msg), __LINE__); \
            g_failures++; \
        } else { \
            printf("PASS: %s\n", (msg)); \
        } \
    } while (0)

/* Fills `buf` with a minimal IPv4 header (20 bytes, no options) followed
 * by a minimal TCP header (20 bytes, no options) with the given flags
 * byte set. Returns the total number of bytes written. */
static int build_packet(unsigned char *buf, int buf_size,
                         const char *src_ip, const char *dst_ip,
                         unsigned char tcp_flags) {
    assert(buf_size >= IP_HEADER_MIN_LEN + TCP_HEADER_MIN_LEN);
    memset(buf, 0, (size_t)buf_size);

    ip_header *ip = (ip_header *)buf;
    ip->version = 4;
    ip->ihl = 5; /* 5 * 4 = 20 bytes, no options */
    ip->tos = 0;
    ip->total_length = htons((uint16_t)(IP_HEADER_MIN_LEN + TCP_HEADER_MIN_LEN));
    ip->id = htons(0x1234);
    ip->frag_offset = 0;
    ip->ttl = 64;
    ip->protocol = 6; /* TCP */
    ip->checksum = 0;

    struct in_addr addr;
    inet_pton(AF_INET, src_ip, &addr);
    ip->src_addr = addr.s_addr;
    inet_pton(AF_INET, dst_ip, &addr);
    ip->dst_addr = addr.s_addr;

    tcp_header *tcp = (tcp_header *)(buf + IP_HEADER_MIN_LEN);
    tcp->src_port = htons(54321);
    tcp->dst_port = htons(80);
    tcp->seq_num = htonl(1000);
    tcp->ack_num = htonl(0);
    tcp->reserved = 0;
    tcp->data_offset = 5;
    tcp->flags = tcp_flags;
    tcp->window = htons(65535);
    tcp->checksum = 0;
    tcp->urgent_ptr = 0;

    return IP_HEADER_MIN_LEN + TCP_HEADER_MIN_LEN;
}

static void test_extract_ip_info_happy_path(void) {
    unsigned char buf[64];
    int len = build_packet(buf, sizeof(buf), "192.168.1.10", "10.0.0.1", TCP_FLAG_SYN);

    char src_ip[IP_STR_LEN];
    char dst_ip[IP_STR_LEN];
    int rc = extract_ip_info(buf, len, src_ip, dst_ip);

    CHECK(rc == PP_OK, "extract_ip_info returns PP_OK on valid packet");
    CHECK(strcmp(src_ip, "192.168.1.10") == 0, "extract_ip_info decodes source IP");
    CHECK(strcmp(dst_ip, "10.0.0.1") == 0, "extract_ip_info decodes destination IP");
}

static void test_extract_ip_info_bounds(void) {
    unsigned char buf[64];
    int len = build_packet(buf, sizeof(buf), "1.2.3.4", "5.6.7.8", 0);
    char src_ip[IP_STR_LEN];
    char dst_ip[IP_STR_LEN];

    CHECK(extract_ip_info(NULL, len, src_ip, dst_ip) == PP_ERR_NULL_BUFFER,
          "extract_ip_info rejects NULL buffer");
    CHECK(extract_ip_info(buf, 10, src_ip, dst_ip) == PP_ERR_TOO_SHORT,
          "extract_ip_info rejects truncated buffer");
    CHECK(extract_ip_info(buf, 0, src_ip, dst_ip) == PP_ERR_TOO_SHORT,
          "extract_ip_info rejects zero-length buffer");
}

static void test_extract_ip_info_bad_version(void) {
    unsigned char buf[64];
    int len = build_packet(buf, sizeof(buf), "1.2.3.4", "5.6.7.8", 0);
    ip_header *ip = (ip_header *)buf;
    ip->version = 6; /* corrupt: not IPv4 */

    char src_ip[IP_STR_LEN];
    char dst_ip[IP_STR_LEN];
    CHECK(extract_ip_info(buf, len, src_ip, dst_ip) == PP_ERR_BAD_VERSION,
          "extract_ip_info rejects non-IPv4 version field");
}

static void test_parse_tcp_flags_syn(void) {
    unsigned char buf[64];
    int len = build_packet(buf, sizeof(buf), "1.2.3.4", "5.6.7.8", TCP_FLAG_SYN);

    TCPFlags flags;
    int rc = parse_tcp_flags(buf, len, &flags);

    CHECK(rc == PP_OK, "parse_tcp_flags returns PP_OK on valid packet");
    CHECK(flags.syn == 1, "parse_tcp_flags detects SYN");
    CHECK(flags.ack == 0, "parse_tcp_flags: ACK unset when not present");
    CHECK(flags.fin == 0, "parse_tcp_flags: FIN unset when not present");
    CHECK(flags.rst == 0, "parse_tcp_flags: RST unset when not present");
    CHECK(flags.psh == 0, "parse_tcp_flags: PSH unset when not present");
    CHECK(flags.urg == 0, "parse_tcp_flags: URG unset when not present");
}

static void test_parse_tcp_flags_syn_ack(void) {
    unsigned char buf[64];
    int len = build_packet(buf, sizeof(buf), "1.2.3.4", "5.6.7.8",
                            TCP_FLAG_SYN | TCP_FLAG_ACK);

    TCPFlags flags;
    int rc = parse_tcp_flags(buf, len, &flags);

    CHECK(rc == PP_OK, "parse_tcp_flags returns PP_OK on SYN-ACK packet");
    CHECK(flags.syn == 1 && flags.ack == 1, "parse_tcp_flags detects SYN+ACK combo");
}

static void test_parse_tcp_flags_rst(void) {
    unsigned char buf[64];
    int len = build_packet(buf, sizeof(buf), "1.2.3.4", "5.6.7.8", TCP_FLAG_RST);

    TCPFlags flags;
    int rc = parse_tcp_flags(buf, len, &flags);

    CHECK(rc == PP_OK, "parse_tcp_flags returns PP_OK on RST packet");
    CHECK(flags.rst == 1, "parse_tcp_flags detects RST (closed port signal)");
}

static void test_parse_tcp_flags_bounds(void) {
    unsigned char buf[64];
    int len = build_packet(buf, sizeof(buf), "1.2.3.4", "5.6.7.8", TCP_FLAG_SYN);
    TCPFlags flags;

    CHECK(parse_tcp_flags(NULL, len, &flags) == PP_ERR_NULL_BUFFER,
          "parse_tcp_flags rejects NULL buffer");
    CHECK(parse_tcp_flags(buf, len, NULL) == PP_ERR_NULL_BUFFER,
          "parse_tcp_flags rejects NULL flags_out");
    /* IP header claims to be present but TCP header is truncated. */
    CHECK(parse_tcp_flags(buf, IP_HEADER_MIN_LEN + 5, &flags) == PP_ERR_TOO_SHORT,
          "parse_tcp_flags rejects buffer truncated mid-TCP-header");
    CHECK(parse_tcp_flags(buf, 5, &flags) == PP_ERR_TOO_SHORT,
          "parse_tcp_flags rejects buffer truncated mid-IP-header");
}

static void test_parse_tcp_flags_bad_ihl(void) {
    unsigned char buf[64];
    int len = build_packet(buf, sizeof(buf), "1.2.3.4", "5.6.7.8", TCP_FLAG_SYN);
    ip_header *ip = (ip_header *)buf;
    ip->ihl = 0; /* invalid: below minimum of 5 */

    TCPFlags flags;
    CHECK(parse_tcp_flags(buf, len, &flags) == PP_ERR_BAD_IHL,
          "parse_tcp_flags rejects IHL below minimum");
}

static void test_parse_tcp_flags_ip_options(void) {
    /* IP header with a 4-byte options block (IHL = 6 -> 24 bytes),
     * verifying the TCP header offset is computed from IHL rather than
     * assumed to be a fixed 20 bytes. */
    unsigned char buf[64];
    memset(buf, 0, sizeof(buf));

    ip_header *ip = (ip_header *)buf;
    ip->version = 4;
    ip->ihl = 6; /* 24-byte IP header */
    ip->protocol = 6;
    struct in_addr addr;
    inet_pton(AF_INET, "1.2.3.4", &addr);
    ip->src_addr = addr.s_addr;
    inet_pton(AF_INET, "5.6.7.8", &addr);
    ip->dst_addr = addr.s_addr;

    int ip_len = 24;
    tcp_header *tcp = (tcp_header *)(buf + ip_len);
    tcp->src_port = htons(1111);
    tcp->dst_port = htons(443);
    tcp->data_offset = 5;
    tcp->flags = TCP_FLAG_PSH | TCP_FLAG_ACK;

    int total_len = ip_len + TCP_HEADER_MIN_LEN;

    TCPFlags flags;
    int rc = parse_tcp_flags(buf, total_len, &flags);
    CHECK(rc == PP_OK, "parse_tcp_flags handles IP options via IHL offset");
    CHECK(flags.psh == 1 && flags.ack == 1,
          "parse_tcp_flags decodes flags correctly past IP options");
}

int main(void) {
    test_extract_ip_info_happy_path();
    test_extract_ip_info_bounds();
    test_extract_ip_info_bad_version();
    test_parse_tcp_flags_syn();
    test_parse_tcp_flags_syn_ack();
    test_parse_tcp_flags_rst();
    test_parse_tcp_flags_bounds();
    test_parse_tcp_flags_bad_ihl();
    test_parse_tcp_flags_ip_options();

    if (g_failures == 0) {
        printf("\nAll C tests passed.\n");
        return 0;
    }
    fprintf(stderr, "\n%d C test(s) failed.\n", g_failures);
    return 1;
}
