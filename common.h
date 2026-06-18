#ifndef COMMON_H
#define COMMON_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>
#include <stdbool.h>
#include <sys/stat.h>
#include <time.h>
#include <fcntl.h>
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <arpa/inet.h>

// Frame and packet sizes
#define MAX_FRAME_SIZE 1500
#define MAX_DATA_SIZE 1400
#define MAC_ADDR_LEN 18
#define IP_ADDR_LEN 16
#define MAX_CONNECTED_PORTS 8
#define MAX_MAC_TABLE_SIZE 16
#define MAX_ARP_TABLE_SIZE 32
#define MAX_ROUTING_TABLE_SIZE 32
#define BROADCAST_MAC "FF:FF:FF:FF:FF:FF"
#define BROADCAST_IP "255.255.255.255"
#define ACK_FRAME "ACK_FRAME"
#define TIMEOUT_SEC 3
#define DEVICE_ID_MAX 32
#define FILE_LOCK_RETRY 5
#define FILE_LOCK_WAIT_MS 50

// Protocol types
#define PROTO_IP 0x0800
#define PROTO_ARP 0x0806
#define PROTO_RIP 0x0520

// Transport layer
#define PROTO_ICMP 1
#define PROTO_TCP 6
#define PROTO_UDP 17
#define MAX_WINDOW_SIZE 4
#define MAX_SEQ_NUM 8
#define TCP_TIMEOUT_MS 1000

// Application ports
#define PORT_HTTP 80
#define PORT_DNS 53
#define PORT_RIP 520
#define EPHEMERAL_START 49152
#define EPHEMERAL_END 65535

// Frame types
typedef enum {
    FRAME_DATA,
    FRAME_ARP_REQ,
    FRAME_ARP_REP,
    FRAME_IP,
    FRAME_RIP
} FrameType;

// ARP entry
typedef struct {
    char ip_address[IP_ADDR_LEN];
    char mac_address[MAC_ADDR_LEN];
    time_t last_updated;
} ARPEntry;

// Routing table entry
typedef struct {
    char network[IP_ADDR_LEN];
    int prefix_len;
    char next_hop[IP_ADDR_LEN];
    char interface[DEVICE_ID_MAX];
    int metric;
    time_t last_updated;
} RouteEntry;

// IP header
typedef struct {
    uint8_t version_ihl;
    uint8_t tos;
    uint16_t total_length;
    uint16_t identification;
    uint16_t flags_fragment;
    uint8_t ttl;
    uint8_t protocol;
    uint16_t checksum;
    char source_ip[IP_ADDR_LEN];
    char dest_ip[IP_ADDR_LEN];
} IPHeader;

// TCP segment (simplified)
typedef struct {
    uint16_t source_port;
    uint16_t dest_port;
    uint32_t seq_num;
    uint32_t ack_num;
    uint8_t flags;
    uint16_t window_size;
    uint16_t checksum;
    char data[MAX_DATA_SIZE];
    int data_len;
} TCPSegment;

// UDP datagram
typedef struct {
    uint16_t source_port;
    uint16_t dest_port;
    uint16_t length;
    uint16_t checksum;
    char data[MAX_DATA_SIZE];
} UDPDatagram;

// ICMP-like message (used for ping)
typedef struct {
    uint8_t type;       // 8 = echo request, 0 = echo reply
    uint8_t code;
    uint16_t id;
    uint16_t seq;
    char data[64];
} ICMPMessage;

// Application layer messages
typedef struct {
    char method[16];  // GET, POST, etc
    char uri[256];
    char version[16];
    char body[1024];
} HTTPRequest;

typedef struct {
    int status_code;
    char status_text[64];
    char body[1024];
} HTTPResponse;

typedef struct {
    char query[256];
    char type[8];  // A, AAAA, etc
} DNSQuery;

typedef struct {
    char answer[256];
    char ip_address[IP_ADDR_LEN];
} DNSResponse;

// RIP message
typedef struct {
    uint8_t command;  // 1=request, 2=response
    uint8_t version;
    RouteEntry routes[MAX_ROUTING_TABLE_SIZE];
    int num_routes;
} RIPMessage;

// Frame structure (Layer 2)
typedef struct {
    char source_mac[MAC_ADDR_LEN];
    char dest_mac[MAC_ADDR_LEN];
    uint16_t ether_type;
    FrameType frame_type;
    union {
        struct {
            IPHeader ip_header;
            union {
                TCPSegment tcp;
                UDPDatagram udp;
                RIPMessage rip;
                ICMPMessage icmp;
            } transport;
        } ip_packet;
        struct {
            char source_ip[IP_ADDR_LEN];
            char target_ip[IP_ADDR_LEN];
            uint16_t operation;  // 1=request, 2=reply
        } arp;
        char raw_data[MAX_DATA_SIZE];
    } payload;
    unsigned int checksum;
    int size;
} Frame;

// Port connection
typedef struct {
    int port_num;
    char device_id[DEVICE_ID_MAX];
    char ip_address[IP_ADDR_LEN];
    int subnet_mask;
    char file_in[100];
    char file_out[100];
    bool connected;
} Port;

// MAC table entry for switches
typedef struct {
    char mac_address[MAC_ADDR_LEN];
    int port_num;
    time_t last_seen;
} MACTableEntry;

// TCP connection state
typedef struct {
    uint16_t local_port;
    uint16_t remote_port;
    char remote_ip[IP_ADDR_LEN];
    uint32_t send_base;
    uint32_t next_seq_num;
    uint32_t expected_seq_num;
    TCPSegment window[MAX_WINDOW_SIZE];
    bool ack_received[MAX_WINDOW_SIZE];
    time_t timers[MAX_WINDOW_SIZE];
    pthread_mutex_t lock;
} TCPConnection;

// Process/service registration
typedef struct {
    uint16_t port;
    char service_name[32];
    bool is_tcp;
    void (*handler)(void *data, int len, char *source_ip, uint16_t source_port);
} ServiceEntry;

// Helper functions

// Calculate checksum
unsigned int calculate_checksum(const char *data, int size) {
    unsigned int sum = 0;
    for (int i = 0; i < size; i++) {
        sum += (unsigned char)data[i];
    }
    return sum;
}

// Validate checksum
bool validate_checksum(const Frame *frame) {
    unsigned int calc_sum = calculate_checksum((char*)&frame->payload, frame->size);
    return (calc_sum == frame->checksum);
}

// Generate random MAC address
void generate_random_mac(char *mac) {
    sprintf(mac, "%02X:%02X:%02X:%02X:%02X:%02X", 
            rand() % 256, rand() % 256, rand() % 256, 
            rand() % 256, rand() % 256, rand() % 256);
}

// IP address utilities
// Build a network mask in network byte order, safe for prefix 0..32
static inline uint32_t prefix_to_mask(int prefix_len) {
    if (prefix_len <= 0) return 0;
    if (prefix_len >= 32) return htonl(0xFFFFFFFFU);
    return htonl(~((1U << (32 - prefix_len)) - 1));
}

bool is_same_network(const char *ip1, const char *ip2, int prefix_len) {
    struct in_addr addr1, addr2;
    if (inet_pton(AF_INET, ip1, &addr1) != 1) return false;
    if (inet_pton(AF_INET, ip2, &addr2) != 1) return false;

    uint32_t mask = prefix_to_mask(prefix_len);
    return (addr1.s_addr & mask) == (addr2.s_addr & mask);
}

void get_network_address(const char *ip, int prefix_len, char *network) {
    struct in_addr addr;
    if (inet_pton(AF_INET, ip, &addr) != 1) {
        strncpy(network, ip, IP_ADDR_LEN - 1);
        network[IP_ADDR_LEN - 1] = '\0';
        return;
    }

    addr.s_addr &= prefix_to_mask(prefix_len);
    inet_ntop(AF_INET, &addr, network, IP_ADDR_LEN);
}

// Convert a dotted-decimal netmask (e.g. 255.255.255.0) to a prefix length.
// Returns -1 if the string is not a valid contiguous mask.
static inline int netmask_to_prefix(const char *netmask) {
    struct in_addr addr;
    if (inet_pton(AF_INET, netmask, &addr) != 1) return -1;
    uint32_t m = ntohl(addr.s_addr);
    int prefix = 0;
    bool seen_zero = false;
    for (int i = 31; i >= 0; i--) {
        if (m & (1U << i)) {
            if (seen_zero) return -1;  // non-contiguous mask
            prefix++;
        } else {
            seen_zero = true;
        }
    }
    return prefix;
}

// Generate random port in ephemeral range
uint16_t get_ephemeral_port() {
    return EPHEMERAL_START + (rand() % (EPHEMERAL_END - EPHEMERAL_START + 1));
}

// Create frame
void create_frame(Frame *frame, const char *source_mac, const char *dest_mac, 
                  const void *data, int data_size, FrameType type) {
    memset(frame, 0, sizeof(Frame));
    strncpy(frame->source_mac, source_mac, MAC_ADDR_LEN);
    strncpy(frame->dest_mac, dest_mac, MAC_ADDR_LEN);
    frame->frame_type = type;
    
    if (type == FRAME_DATA) {
        memcpy(frame->payload.raw_data, data, data_size);
    }
    
    frame->size = data_size;
    frame->checksum = calculate_checksum((char*)&frame->payload, data_size);
}

// Create IP packet
void create_ip_packet(IPHeader *ip, const char *source_ip, const char *dest_ip, 
                      uint8_t protocol, int data_len) {
    ip->version_ihl = 0x45;  // IPv4, 5*4=20 bytes header
    ip->tos = 0;
    ip->total_length = htons(20 + data_len);
    ip->identification = htons(rand() % 65536);
    ip->flags_fragment = 0;
    ip->ttl = 64;
    ip->protocol = protocol;
    strncpy(ip->source_ip, source_ip, IP_ADDR_LEN);
    strncpy(ip->dest_ip, dest_ip, IP_ADDR_LEN);
    ip->checksum = 0;  // Simplified - no real checksum
}

// Print frame details
void print_frame(const Frame *frame, const char *prefix) {
    printf("%s Frame: SRC_MAC=%s, DST_MAC=%s, Type=%d, Size=%d\n", 
           prefix, frame->source_mac, frame->dest_mac, frame->frame_type, frame->size);
    
    if (frame->frame_type == FRAME_IP) {
        printf("  IP: SRC=%s, DST=%s, Proto=%d\n", 
               frame->payload.ip_packet.ip_header.source_ip,
               frame->payload.ip_packet.ip_header.dest_ip,
               frame->payload.ip_packet.ip_header.protocol);
    } else if (frame->frame_type == FRAME_ARP_REQ || frame->frame_type == FRAME_ARP_REP) {
        printf("  ARP: SRC_IP=%s, TARGET_IP=%s, Op=%d\n",
               frame->payload.arp.source_ip,
               frame->payload.arp.target_ip,
               frame->payload.arp.operation);
    }
}

// Directory and file management
bool ensure_tmp_directory() {
    struct stat st = {0};
    if (stat("./tmp", &st) == -1) {
        if (mkdir("./tmp", 0777) != 0) {
            printf("Failed to create tmp directory: %s\n", strerror(errno));
            return false;
        }
    }
    return true;
}

bool init_comm_file(const char *file_path) {
    if (!ensure_tmp_directory()) {
        return false;
    }
    
    FILE *file = fopen(file_path, "w");
    if (!file) {
        printf("Failed to create communication file %s: %s\n", file_path, strerror(errno));
        return false;
    }
    fclose(file);
    
    if (chmod(file_path, 0666) != 0) {
        printf("Failed to set permissions on %s: %s\n", file_path, strerror(errno));
        return false;
    }
    
    return true;
}

bool send_frame(const char *file_path, const Frame *frame) {
    int retries = 0;
    FILE *file = NULL;
    
    while (retries < FILE_LOCK_RETRY) {
        file = fopen(file_path, "w");
        if (file) break;
        
        retries++;
        usleep(FILE_LOCK_WAIT_MS * 1000);
    }
    
    if (!file) {
        return false;
    }
    
    size_t items_written = fwrite(frame, sizeof(Frame), 1, file);
    fclose(file);
    
    return (items_written == 1);
}

bool receive_frame(const char *file_path, Frame *frame) {
    struct stat st;
    if (stat(file_path, &st) == -1 || st.st_size == 0) {
        return false;
    }
    
    FILE *file = fopen(file_path, "r");
    if (!file) {
        return false;
    }
    
    size_t items_read = fread(frame, sizeof(Frame), 1, file);
    fclose(file);
    
    if (items_read == 1) {
        FILE *clear_file = fopen(file_path, "w");
        if (clear_file) {
            fclose(clear_file);
        }
        return true;
    }
    
    return false;
}

void get_file_paths(char *file_in, char *file_out, const char *source_id, 
                    const char *dest_id, int port_num) {
    sprintf(file_in, "./tmp/%s_to_%s_port%d.bin", dest_id, source_id, port_num);
    sprintf(file_out, "./tmp/%s_to_%s_port%d.bin", source_id, dest_id, port_num);
}

#endif
