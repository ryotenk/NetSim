#include "common.h"

// Device configuration
char my_mac[MAC_ADDR_LEN];
char my_ip[IP_ADDR_LEN];
int my_subnet_mask = 24;
char device_id[DEVICE_ID_MAX];
char conn_device[DEVICE_ID_MAX];
char gateway_ip[IP_ADDR_LEN] = "0.0.0.0";
int port_num;
char file_in[100];
char file_out[100];
bool running = true;

// ARP table
ARPEntry arp_table[MAX_ARP_TABLE_SIZE];
int arp_table_size = 0;
pthread_mutex_t arp_mutex = PTHREAD_MUTEX_INITIALIZER;

// TCP connections and Go-Back-N
TCPConnection tcp_connections[10];
int num_tcp_connections = 0;
pthread_mutex_t tcp_mutex = PTHREAD_MUTEX_INITIALIZER;

// Service registry
ServiceEntry services[10];
int num_services = 0;

// DNS cache
typedef struct {
    char domain[256];
    char ip[IP_ADDR_LEN];
} DNSCacheEntry;
DNSCacheEntry dns_cache[20];
int dns_cache_size = 0;

// Ping sequence counter
int ping_seq = 0;

// Signal handler
void handle_signal(int sig) {
    if (sig == SIGINT) {
        printf("\nShutting down end device...\n");
        running = false;
    }
}

// ARP functions
char* arp_lookup(const char *ip_address) {
    pthread_mutex_lock(&arp_mutex);

    for (int i = 0; i < arp_table_size; i++) {
        if (strcmp(arp_table[i].ip_address, ip_address) == 0) {
            pthread_mutex_unlock(&arp_mutex);
            return arp_table[i].mac_address;
        }
    }

    pthread_mutex_unlock(&arp_mutex);
    return NULL;
}

void update_arp_table(const char *ip_address, const char *mac_address) {
    // Never cache the unspecified address or our own bogus entries.
    if (strcmp(ip_address, "0.0.0.0") == 0) return;

    pthread_mutex_lock(&arp_mutex);

    for (int i = 0; i < arp_table_size; i++) {
        if (strcmp(arp_table[i].ip_address, ip_address) == 0) {
            strncpy(arp_table[i].mac_address, mac_address, MAC_ADDR_LEN - 1);
            arp_table[i].last_updated = time(NULL);
            pthread_mutex_unlock(&arp_mutex);
            return;
        }
    }

    if (arp_table_size < MAX_ARP_TABLE_SIZE) {
        strncpy(arp_table[arp_table_size].ip_address, ip_address, IP_ADDR_LEN - 1);
        strncpy(arp_table[arp_table_size].mac_address, mac_address, MAC_ADDR_LEN - 1);
        arp_table[arp_table_size].last_updated = time(NULL);
        arp_table_size++;
        printf("ARP: Added %s -> %s\n", ip_address, mac_address);
    }

    pthread_mutex_unlock(&arp_mutex);
}

// Send ARP request
void send_arp_request(const char *target_ip) {
    Frame arp_frame;
    memset(&arp_frame, 0, sizeof(Frame));

    strncpy(arp_frame.source_mac, my_mac, MAC_ADDR_LEN - 1);
    strncpy(arp_frame.dest_mac, BROADCAST_MAC, MAC_ADDR_LEN);
    arp_frame.frame_type = FRAME_ARP_REQ;
    arp_frame.ether_type = PROTO_ARP;

    strncpy(arp_frame.payload.arp.source_ip, my_ip, IP_ADDR_LEN - 1);
    strncpy(arp_frame.payload.arp.target_ip, target_ip, IP_ADDR_LEN - 1);
    arp_frame.payload.arp.operation = 1;

    arp_frame.size = sizeof(arp_frame.payload.arp);
    arp_frame.checksum = calculate_checksum((char*)&arp_frame.payload, arp_frame.size);

    send_frame(file_out, &arp_frame);
    printf("ARP Request sent for %s\n", target_ip);
}

// Resolve the next-hop MAC for a destination IP.
// Returns the MAC string, or NULL if an ARP request was issued and the
// caller should retry once the reply arrives.
char* resolve_dest_mac(const char *dest_ip) {
    char *mac = arp_lookup(dest_ip);
    if (mac) return mac;

    if (is_same_network(dest_ip, my_ip, my_subnet_mask)) {
        send_arp_request(dest_ip);
        return NULL;
    }

    // Off-subnet: forward via the default gateway.
    if (strcmp(gateway_ip, "0.0.0.0") == 0) {
        printf("No gateway configured; cannot reach %s\n", dest_ip);
        return NULL;
    }

    mac = arp_lookup(gateway_ip);
    if (mac) return mac;

    send_arp_request(gateway_ip);
    return NULL;
}

// TCP Go-Back-N functions
TCPConnection* find_tcp_connection(uint16_t local_port, uint16_t remote_port, const char *remote_ip) {
    pthread_mutex_lock(&tcp_mutex);

    for (int i = 0; i < num_tcp_connections; i++) {
        if (tcp_connections[i].local_port == local_port &&
            tcp_connections[i].remote_port == remote_port &&
            strcmp(tcp_connections[i].remote_ip, remote_ip) == 0) {
            pthread_mutex_unlock(&tcp_mutex);
            return &tcp_connections[i];
        }
    }

    pthread_mutex_unlock(&tcp_mutex);
    return NULL;
}

TCPConnection* create_tcp_connection(uint16_t local_port, uint16_t remote_port, const char *remote_ip) {
    pthread_mutex_lock(&tcp_mutex);

    if (num_tcp_connections >= 10) {
        pthread_mutex_unlock(&tcp_mutex);
        return NULL;
    }

    TCPConnection *conn = &tcp_connections[num_tcp_connections++];
    memset(conn, 0, sizeof(*conn));
    conn->local_port = local_port;
    conn->remote_port = remote_port;
    strncpy(conn->remote_ip, remote_ip, IP_ADDR_LEN - 1);
    conn->send_base = 0;
    conn->next_seq_num = 0;
    conn->expected_seq_num = 0;
    pthread_mutex_init(&conn->lock, NULL);

    pthread_mutex_unlock(&tcp_mutex);
    return conn;
}

// Send a TCP segment. This is a simplified, best-effort transport: the
// sliding-window bookkeeping is kept for "show connections", but segments
// are delivered immediately rather than gated on ACKs (the file-based link
// has a single-slot mailbox, so blocking would deadlock the demo).
void send_tcp_segment(const char *dest_ip, uint16_t src_port, uint16_t dst_port,
                      const char *data, int data_len, uint8_t flags) {
    TCPConnection *conn = find_tcp_connection(src_port, dst_port, dest_ip);
    if (!conn) {
        conn = create_tcp_connection(src_port, dst_port, dest_ip);
    }

    if (data_len > MAX_DATA_SIZE) data_len = MAX_DATA_SIZE;

    TCPSegment tcp;
    memset(&tcp, 0, sizeof(tcp));
    tcp.source_port = htons(src_port);
    tcp.dest_port = htons(dst_port);
    tcp.flags = flags;
    tcp.window_size = htons(MAX_WINDOW_SIZE);

    if (conn) {
        pthread_mutex_lock(&conn->lock);
        tcp.seq_num = htonl(conn->next_seq_num);
        tcp.ack_num = htonl(conn->expected_seq_num);

        if (data && data_len > 0) {
            memcpy(tcp.data, data, data_len);
            tcp.data_len = data_len;

            int idx = conn->next_seq_num % MAX_WINDOW_SIZE;
            memcpy(&conn->window[idx], &tcp, sizeof(TCPSegment));
            conn->ack_received[idx] = true;   // best-effort: assume delivered
            conn->timers[idx] = time(NULL);
            conn->next_seq_num = (conn->next_seq_num + 1) % MAX_SEQ_NUM;
            conn->send_base = conn->next_seq_num;
        }
        pthread_mutex_unlock(&conn->lock);
    } else if (data && data_len > 0) {
        memcpy(tcp.data, data, data_len);
        tcp.data_len = data_len;
    }

    tcp.checksum = calculate_checksum((char*)&tcp, sizeof(TCPSegment));

    // Build the IP packet
    Frame frame;
    memset(&frame, 0, sizeof(Frame));
    frame.frame_type = FRAME_IP;
    frame.ether_type = PROTO_IP;

    create_ip_packet(&frame.payload.ip_packet.ip_header, my_ip, dest_ip,
                     PROTO_TCP, sizeof(TCPSegment));
    memcpy(&frame.payload.ip_packet.transport.tcp, &tcp, sizeof(TCPSegment));

    char *dest_mac = resolve_dest_mac(dest_ip);
    if (!dest_mac) {
        return;  // ARP pending; caller can retry
    }

    strncpy(frame.source_mac, my_mac, MAC_ADDR_LEN - 1);
    strncpy(frame.dest_mac, dest_mac, MAC_ADDR_LEN - 1);
    frame.size = sizeof(IPHeader) + sizeof(TCPSegment);
    frame.checksum = calculate_checksum((char*)&frame.payload, frame.size);

    send_frame(file_out, &frame);
    printf("TCP segment sent: %s:%d -> %s:%d (seq=%u, flags=0x%02X)\n",
           my_ip, src_port, dest_ip, dst_port, ntohl(tcp.seq_num), flags);
}

// Process TCP ACK for Go-Back-N
void process_tcp_ack(TCPSegment *tcp, const char *source_ip) {
    TCPConnection *conn = find_tcp_connection(ntohs(tcp->dest_port),
                                             ntohs(tcp->source_port), source_ip);
    if (!conn) return;

    pthread_mutex_lock(&conn->lock);

    uint32_t ack_num = ntohl(tcp->ack_num);

    if (ack_num > conn->send_base) {
        printf("TCP: Received cumulative ACK for %u\n", ack_num);
        conn->send_base = ack_num;

        for (int i = 0; i < MAX_WINDOW_SIZE; i++) {
            if (ntohl(conn->window[i].seq_num) < ack_num) {
                conn->ack_received[i] = true;
            }
        }
    }

    pthread_mutex_unlock(&conn->lock);
}

// Retransmit monitor for Go-Back-N. In this best-effort build every sent
// segment is marked delivered, so this stays idle unless a real unacked
// segment lingers.
void *retransmit_thread(void *arg) {
    (void)arg;
    while (running) {
        pthread_mutex_lock(&tcp_mutex);

        for (int i = 0; i < num_tcp_connections; i++) {
            TCPConnection *conn = &tcp_connections[i];
            pthread_mutex_lock(&conn->lock);

            time_t now = time(NULL);
            for (uint32_t j = conn->send_base; j < conn->next_seq_num; j++) {
                int idx = j % MAX_WINDOW_SIZE;
                if (!conn->ack_received[idx] && (now - conn->timers[idx]) > 2) {
                    printf("TCP timeout: giving up on seq %u (best-effort)\n", j);
                    conn->ack_received[idx] = true;  // don't retry forever
                }
            }

            pthread_mutex_unlock(&conn->lock);
        }

        pthread_mutex_unlock(&tcp_mutex);
        sleep(1);
    }

    return NULL;
}

// Send an ICMP-like echo request (ping)
void send_ping(const char *dest_ip) {
    Frame frame;
    memset(&frame, 0, sizeof(Frame));
    frame.frame_type = FRAME_IP;
    frame.ether_type = PROTO_IP;

    create_ip_packet(&frame.payload.ip_packet.ip_header, my_ip, dest_ip,
                     PROTO_ICMP, sizeof(ICMPMessage));

    ICMPMessage *icmp = &frame.payload.ip_packet.transport.icmp;
    icmp->type = 8;  // echo request
    icmp->code = 0;
    icmp->id = (uint16_t)(getpid() & 0xFFFF);
    icmp->seq = (uint16_t)(++ping_seq);
    strncpy(icmp->data, "PING", sizeof(icmp->data) - 1);

    char *dest_mac = resolve_dest_mac(dest_ip);
    if (!dest_mac) {
        printf("Resolving %s (ARP). Run ping again once resolved.\n", dest_ip);
        return;
    }

    strncpy(frame.source_mac, my_mac, MAC_ADDR_LEN - 1);
    strncpy(frame.dest_mac, dest_mac, MAC_ADDR_LEN - 1);
    frame.size = sizeof(IPHeader) + sizeof(ICMPMessage);
    frame.checksum = calculate_checksum((char*)&frame.payload, frame.size);

    send_frame(file_out, &frame);
    printf("PING %s: icmp_seq=%d sent\n", dest_ip, icmp->seq);
}

// HTTP server handler
void http_server_handler(void *data, int len, char *source_ip, uint16_t source_port) {
    (void)len;
    HTTPRequest *req = (HTTPRequest *)data;
    printf("HTTP Server: Received %s request for %s\n", req->method, req->uri);

    HTTPResponse resp;
    memset(&resp, 0, sizeof(resp));
    resp.status_code = 200;
    strcpy(resp.status_text, "OK");

    if (strcmp(req->uri, "/") == 0) {
        snprintf(resp.body, sizeof(resp.body),
                 "<html><body><h1>Welcome to %s</h1>"
                 "<p>Device IP: %s</p></body></html>", device_id, my_ip);
    } else if (strcmp(req->uri, "/status") == 0) {
        snprintf(resp.body, sizeof(resp.body),
                 "<html><body><h1>Device Status</h1>"
                 "<p>MAC: %s</p><p>IP: %s/%d</p></body></html>",
                 my_mac, my_ip, my_subnet_mask);
    } else {
        resp.status_code = 404;
        strcpy(resp.status_text, "Not Found");
        strcpy(resp.body, "<html><body><h1>404 Not Found</h1></body></html>");
    }

    // Send HTTP response (PSH+ACK)
    send_tcp_segment(source_ip, PORT_HTTP, source_port,
                     (char*)&resp, sizeof(resp), 0x18);
}

// DNS server handler
void dns_server_handler(void *data, int len, char *source_ip, uint16_t source_port) {
    (void)len;
    DNSQuery *query = (DNSQuery *)data;
    printf("DNS Server: Query for %s\n", query->query);

    DNSResponse resp;
    memset(&resp, 0, sizeof(resp));
    strncpy(resp.answer, query->query, sizeof(resp.answer) - 1);

    // Simple static DNS zone
    if (strcmp(query->query, "router.local") == 0) {
        strncpy(resp.ip_address, gateway_ip, IP_ADDR_LEN - 1);
    } else if (strcmp(query->query, device_id) == 0 ||
               strcmp(query->query, "localhost") == 0) {
        strncpy(resp.ip_address, my_ip, IP_ADDR_LEN - 1);
    } else {
        // Resolve everything else to this server's own IP for demo purposes
        strncpy(resp.ip_address, my_ip, IP_ADDR_LEN - 1);
    }

    // Send DNS response via UDP
    Frame frame;
    memset(&frame, 0, sizeof(Frame));
    frame.frame_type = FRAME_IP;
    frame.ether_type = PROTO_IP;

    create_ip_packet(&frame.payload.ip_packet.ip_header, my_ip, source_ip,
                     PROTO_UDP, sizeof(UDPDatagram));

    UDPDatagram *udp = &frame.payload.ip_packet.transport.udp;
    udp->source_port = htons(PORT_DNS);
    udp->dest_port = htons(source_port);
    udp->length = htons(sizeof(DNSResponse) + 8);
    memcpy(udp->data, &resp, sizeof(DNSResponse));

    char *dest_mac = resolve_dest_mac(source_ip);
    if (!dest_mac) {
        printf("DNS reply deferred: resolving %s\n", source_ip);
        return;
    }

    strncpy(frame.source_mac, my_mac, MAC_ADDR_LEN - 1);
    strncpy(frame.dest_mac, dest_mac, MAC_ADDR_LEN - 1);
    frame.size = sizeof(IPHeader) + sizeof(UDPDatagram);
    frame.checksum = calculate_checksum((char*)&frame.payload, frame.size);
    send_frame(file_out, &frame);
    printf("DNS response sent: %s -> %s\n", resp.answer, resp.ip_address);
}

// Register a service
void register_service(uint16_t port, const char *name, bool is_tcp,
                      void (*handler)(void*, int, char*, uint16_t)) {
    if (num_services >= 10) return;

    services[num_services].port = port;
    strncpy(services[num_services].service_name, name, 31);
    services[num_services].is_tcp = is_tcp;
    services[num_services].handler = handler;
    num_services++;

    printf("Service registered: %s on port %d (%s)\n",
           name, port, is_tcp ? "TCP" : "UDP");
}

// DNS client function
void dns_query(const char *server_ip, const char *domain) {
    // Check cache first
    for (int i = 0; i < dns_cache_size; i++) {
        if (strcmp(dns_cache[i].domain, domain) == 0) {
            printf("DNS cached: %s -> %s\n", domain, dns_cache[i].ip);
            return;
        }
    }

    DNSQuery query;
    memset(&query, 0, sizeof(query));
    strncpy(query.query, domain, sizeof(query.query) - 1);
    strcpy(query.type, "A");

    Frame frame;
    memset(&frame, 0, sizeof(Frame));
    frame.frame_type = FRAME_IP;
    frame.ether_type = PROTO_IP;

    create_ip_packet(&frame.payload.ip_packet.ip_header, my_ip, server_ip,
                     PROTO_UDP, sizeof(UDPDatagram));

    UDPDatagram *udp = &frame.payload.ip_packet.transport.udp;
    udp->source_port = htons(get_ephemeral_port());
    udp->dest_port = htons(PORT_DNS);
    udp->length = htons(sizeof(DNSQuery) + 8);
    memcpy(udp->data, &query, sizeof(DNSQuery));

    char *dest_mac = resolve_dest_mac(server_ip);
    if (!dest_mac) {
        printf("Resolving %s (ARP). Run dns again once resolved.\n", server_ip);
        return;
    }

    strncpy(frame.source_mac, my_mac, MAC_ADDR_LEN - 1);
    strncpy(frame.dest_mac, dest_mac, MAC_ADDR_LEN - 1);
    frame.size = sizeof(IPHeader) + sizeof(UDPDatagram);
    frame.checksum = calculate_checksum((char*)&frame.payload, frame.size);
    send_frame(file_out, &frame);
    printf("DNS query for %s sent to %s\n", domain, server_ip);
}

// HTTP client function
void http_get(const char *dest_ip, const char *uri) {
    HTTPRequest req;
    memset(&req, 0, sizeof(req));
    strcpy(req.method, "GET");
    strncpy(req.uri, uri, sizeof(req.uri) - 1);
    strcpy(req.version, "HTTP/1.0");

    uint16_t src_port = get_ephemeral_port();

    // 3-way handshake (SYN), then the request (PSH+ACK)
    send_tcp_segment(dest_ip, src_port, PORT_HTTP, NULL, 0, 0x02);
    usleep(150000);
    send_tcp_segment(dest_ip, src_port, PORT_HTTP,
                     (char*)&req, sizeof(req), 0x18);

    printf("HTTP GET request sent to %s%s\n", dest_ip, uri);
}

// Print active TCP connections
void print_connections() {
    pthread_mutex_lock(&tcp_mutex);

    printf("\n--- TCP Connections ---\n");
    printf("Local Port | Remote IP       | Remote Port | NextSeq | State\n");
    printf("--------------------------------------------------------------\n");

    for (int i = 0; i < num_tcp_connections; i++) {
        printf("%10u | %-15s | %11u | %7u | %s\n",
               tcp_connections[i].local_port,
               tcp_connections[i].remote_ip,
               tcp_connections[i].remote_port,
               tcp_connections[i].next_seq_num,
               "ESTABLISHED");
    }

    if (num_tcp_connections == 0) {
        printf("(No active connections)\n");
    }

    pthread_mutex_unlock(&tcp_mutex);
}

// Receiver thread
void *receiver_thread(void *arg) {
    (void)arg;
    while (running) {
        Frame frame;

        if (receive_frame(file_in, &frame)) {
            if (frame.frame_type == FRAME_ARP_REQ || frame.frame_type == FRAME_ARP_REP) {
                if (frame.frame_type == FRAME_ARP_REQ) {
                    // Learn the requester, then answer if it's asking for us
                    update_arp_table(frame.payload.arp.source_ip, frame.source_mac);

                    if (strcmp(frame.payload.arp.target_ip, my_ip) == 0) {
                        Frame reply;
                        memset(&reply, 0, sizeof(Frame));
                        strncpy(reply.source_mac, my_mac, MAC_ADDR_LEN - 1);
                        strncpy(reply.dest_mac, frame.source_mac, MAC_ADDR_LEN - 1);
                        reply.frame_type = FRAME_ARP_REP;
                        reply.ether_type = PROTO_ARP;
                        reply.payload.arp.operation = 2;
                        strncpy(reply.payload.arp.source_ip, my_ip, IP_ADDR_LEN - 1);
                        strncpy(reply.payload.arp.target_ip, frame.payload.arp.source_ip, IP_ADDR_LEN - 1);
                        reply.size = sizeof(reply.payload.arp);
                        reply.checksum = calculate_checksum((char*)&reply.payload, reply.size);

                        send_frame(file_out, &reply);
                        printf("ARP reply sent: %s is at %s\n", my_ip, my_mac);
                    }
                } else {
                    // ARP reply
                    update_arp_table(frame.payload.arp.source_ip, frame.source_mac);
                }

            } else if (frame.frame_type == FRAME_IP) {
                IPHeader *ip = &frame.payload.ip_packet.ip_header;

                // Passively learn the previous hop's L2/L3 binding so replies
                // (including routed ones) can be sent without a fresh ARP.
                update_arp_table(ip->source_ip, frame.source_mac);

                if (strcmp(ip->dest_ip, my_ip) == 0) {
                    if (ip->protocol == PROTO_ICMP) {
                        ICMPMessage *icmp = &frame.payload.ip_packet.transport.icmp;
                        if (icmp->type == 8) {
                            // Echo request -> send echo reply
                            Frame reply;
                            memset(&reply, 0, sizeof(Frame));
                            reply.frame_type = FRAME_IP;
                            reply.ether_type = PROTO_IP;
                            create_ip_packet(&reply.payload.ip_packet.ip_header,
                                             my_ip, ip->source_ip, PROTO_ICMP,
                                             sizeof(ICMPMessage));
                            ICMPMessage *r = &reply.payload.ip_packet.transport.icmp;
                            r->type = 0;  // echo reply
                            r->code = 0;
                            r->id = icmp->id;
                            r->seq = icmp->seq;
                            strncpy(r->data, icmp->data, sizeof(r->data) - 1);

                            char *dm = resolve_dest_mac(ip->source_ip);
                            if (dm) {
                                strncpy(reply.source_mac, my_mac, MAC_ADDR_LEN - 1);
                                strncpy(reply.dest_mac, dm, MAC_ADDR_LEN - 1);
                                reply.size = sizeof(IPHeader) + sizeof(ICMPMessage);
                                reply.checksum = calculate_checksum((char*)&reply.payload, reply.size);
                                send_frame(file_out, &reply);
                                printf("ICMP echo request from %s, reply sent\n", ip->source_ip);
                            }
                        } else if (icmp->type == 0) {
                            printf("Reply from %s: icmp_seq=%d\n", ip->source_ip, icmp->seq);
                        }

                    } else if (ip->protocol == PROTO_TCP) {
                        TCPSegment *tcp = &frame.payload.ip_packet.transport.tcp;
                        uint16_t dst_port = ntohs(tcp->dest_port);

                        if (tcp->flags & 0x10) {  // ACK flag
                            process_tcp_ack(tcp, ip->source_ip);
                        }

                        // Client side: an HTTP response arrives from port 80
                        if (ntohs(tcp->source_port) == PORT_HTTP && tcp->data_len > 0) {
                            HTTPResponse *resp = (HTTPResponse *)tcp->data;
                            printf("\n--- HTTP Response from %s ---\n", ip->source_ip);
                            printf("Status: %d %s\n%s\n", resp->status_code,
                                   resp->status_text, resp->body);
                        }

                        // Server side: dispatch to a registered TCP service
                        for (int i = 0; i < num_services; i++) {
                            if (services[i].port == dst_port && services[i].is_tcp) {
                                if (tcp->data_len > 0) {
                                    services[i].handler(tcp->data, tcp->data_len,
                                                      ip->source_ip, ntohs(tcp->source_port));
                                } else {
                                    // Control segment (e.g. SYN): reply with a bare ACK
                                    send_tcp_segment(ip->source_ip, dst_port,
                                                   ntohs(tcp->source_port), NULL, 0, 0x10);
                                }
                                break;
                            }
                        }

                    } else if (ip->protocol == PROTO_UDP) {
                        UDPDatagram *udp = &frame.payload.ip_packet.transport.udp;
                        uint16_t dst_port = ntohs(udp->dest_port);

                        // Client side: a DNS response arrives from port 53
                        if (ntohs(udp->source_port) == PORT_DNS) {
                            DNSResponse *resp = (DNSResponse *)udp->data;
                            printf("DNS response: %s -> %s\n", resp->answer, resp->ip_address);

                            if (dns_cache_size < 20) {
                                strncpy(dns_cache[dns_cache_size].domain, resp->answer,
                                        sizeof(dns_cache[0].domain) - 1);
                                strncpy(dns_cache[dns_cache_size].ip, resp->ip_address,
                                        IP_ADDR_LEN - 1);
                                dns_cache_size++;
                            }
                        }

                        // Server side: dispatch to a registered UDP service
                        for (int i = 0; i < num_services; i++) {
                            if (services[i].port == dst_port && !services[i].is_tcp) {
                                services[i].handler(udp->data,
                                                  ntohs(udp->length) - 8,
                                                  ip->source_ip,
                                                  ntohs(udp->source_port));
                                break;
                            }
                        }
                    }

                    print_frame(&frame, "Received");
                }
            }
        }

        usleep(100000);
    }

    return NULL;
}

// Command thread
void *command_thread(void *arg) {
    (void)arg;
    char cmd[512];

    while (running) {
        printf("\nDevice> ");
        fflush(stdout);

        if (!fgets(cmd, sizeof(cmd), stdin)) break;
        cmd[strcspn(cmd, "\n")] = 0;

        if (strncmp(cmd, "ping ", 5) == 0) {
            char dest_ip[IP_ADDR_LEN];
            if (sscanf(cmd + 5, "%15s", dest_ip) == 1) {
                send_ping(dest_ip);
            } else {
                printf("Usage: ping <ip>\n");
            }

        } else if (strncmp(cmd, "arp ", 4) == 0) {
            char target_ip[IP_ADDR_LEN];
            if (sscanf(cmd + 4, "%15s", target_ip) == 1) {
                send_arp_request(target_ip);
            } else {
                printf("Usage: arp <ip>\n");
            }

        } else if (strncmp(cmd, "http ", 5) == 0) {
            char dest_ip[IP_ADDR_LEN], uri[256];
            strcpy(uri, "/");
            int n = sscanf(cmd + 5, "%15s %255s", dest_ip, uri);
            if (n >= 1) {
                http_get(dest_ip, uri);
            } else {
                printf("Usage: http <ip> [uri]\n");
            }

        } else if (strncmp(cmd, "dns ", 4) == 0) {
            char server_ip[IP_ADDR_LEN], domain[256];
            if (sscanf(cmd + 4, "%15s %255s", server_ip, domain) == 2) {
                dns_query(server_ip, domain);
            } else {
                printf("Usage: dns <server_ip> <domain>\n");
            }

        } else if (strcmp(cmd, "show arp") == 0) {
            printf("\n--- ARP Table ---\n");
            printf("IP Address      | MAC Address\n");
            printf("--------------------------------\n");
            for (int i = 0; i < arp_table_size; i++) {
                printf("%-15s | %s\n", arp_table[i].ip_address, arp_table[i].mac_address);
            }
            if (arp_table_size == 0) printf("(No entries)\n");

        } else if (strcmp(cmd, "show connections") == 0) {
            print_connections();

        } else if (strcmp(cmd, "show services") == 0) {
            printf("\n--- Active Services ---\n");
            printf("Port | Protocol | Service\n");
            printf("------------------------------\n");
            for (int i = 0; i < num_services; i++) {
                printf("%4d | %-8s | %s\n", services[i].port,
                       services[i].is_tcp ? "TCP" : "UDP",
                       services[i].service_name);
            }

        } else if (strcmp(cmd, "help") == 0) {
            printf("Commands:\n");
            printf("  ping <ip>                 - ICMP echo to a host\n");
            printf("  arp <ip>                  - Resolve a host's MAC\n");
            printf("  http <ip> [uri]           - HTTP GET request (default uri '/')\n");
            printf("  dns <server_ip> <domain>  - DNS query\n");
            printf("  show arp                  - Show ARP table\n");
            printf("  show connections          - Show TCP connections\n");
            printf("  show services             - Show running services\n");
            printf("  help                      - Show this help\n");
            printf("  exit                      - Exit device\n");

        } else if (strcmp(cmd, "exit") == 0) {
            running = false;
            break;
        } else if (strlen(cmd) > 0) {
            printf("Unknown command. Type 'help' for available commands.\n");
        }
    }

    return NULL;
}

int main(int argc, char *argv[]) {
    if (argc != 6) {
        printf("Usage: %s <device_id> <ip/prefix> <gateway_ip> <conn_device> <port_num>\n", argv[0]);
        printf("Example: %s pc1 192.168.1.10/24 192.168.1.1 switch1 1\n", argv[0]);
        printf("  (use gateway 0.0.0.0 for a device with no router)\n");
        return 1;
    }

    strncpy(device_id, argv[1], DEVICE_ID_MAX - 1);

    // Parse IP and prefix
    if (sscanf(argv[2], "%15[^/]/%d", my_ip, &my_subnet_mask) != 2 ||
        my_subnet_mask < 0 || my_subnet_mask > 32) {
        printf("Invalid IP format: %s (expected a.b.c.d/prefix)\n", argv[2]);
        return 1;
    }

    strncpy(gateway_ip, argv[3], IP_ADDR_LEN - 1);
    strncpy(conn_device, argv[4], DEVICE_ID_MAX - 1);
    port_num = atoi(argv[5]);

    signal(SIGINT, handle_signal);
    srand(time(NULL) ^ (getpid() << 16));

    generate_random_mac(my_mac);
    printf("Device %s initialized:\n", device_id);
    printf("  MAC: %s\n", my_mac);
    printf("  IP: %s/%d\n", my_ip, my_subnet_mask);
    printf("  Gateway: %s\n", gateway_ip);

    // Create communication files (device <-> conn_device, port N)
    get_file_paths(file_in, file_out, device_id, conn_device, port_num);
    printf("  Link: in=%s out=%s\n", file_in, file_out);

    if (!init_comm_file(file_in) || !init_comm_file(file_out)) {
        printf("Failed to initialize communication files\n");
        return 1;
    }

    // Register services
    register_service(PORT_HTTP, "HTTP Server", true, http_server_handler);
    register_service(PORT_DNS, "DNS Server", false, dns_server_handler);

    // Start threads
    pthread_t receiver_tid, cmd_tid, retrans_tid;
    pthread_create(&receiver_tid, NULL, receiver_thread, NULL);
    pthread_create(&cmd_tid, NULL, command_thread, NULL);
    pthread_create(&retrans_tid, NULL, retransmit_thread, NULL);

    // Proactively resolve the gateway so the first routed command works.
    if (strcmp(gateway_ip, "0.0.0.0") != 0 && strcmp(gateway_ip, my_ip) != 0) {
        usleep(200000);
        send_arp_request(gateway_ip);
    }

    printf("\nDevice started. Type 'help' for commands.\n");

    // Wait for threads
    pthread_join(cmd_tid, NULL);
    running = false;
    pthread_join(receiver_tid, NULL);
    pthread_join(retrans_tid, NULL);

    pthread_mutex_destroy(&arp_mutex);
    pthread_mutex_destroy(&tcp_mutex);

    printf("Device shut down\n");
    return 0;
}
