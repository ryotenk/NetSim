#include "common.h"

Port ports[MAX_CONNECTED_PORTS];
int num_ports = 0;
RouteEntry routing_table[MAX_ROUTING_TABLE_SIZE];
int routing_table_size = 0;
ARPEntry arp_table[MAX_ARP_TABLE_SIZE];
int arp_table_size = 0;
bool running = true;
char router_id[DEVICE_ID_MAX];
pthread_mutex_t routing_mutex = PTHREAD_MUTEX_INITIALIZER;
pthread_mutex_t arp_mutex = PTHREAD_MUTEX_INITIALIZER;
bool rip_enabled = false;

// Signal handler
void handle_signal(int sig) {
    if (sig == SIGINT) {
        printf("\nShutting down router...\n");
        running = false;
    }
}

// Add (or update) a route. The interface is the connected peer's device id.
void add_route(const char *network, int prefix_len, const char *next_hop,
               const char *interface, int metric) {
    pthread_mutex_lock(&routing_mutex);

    // Check if route already exists
    for (int i = 0; i < routing_table_size; i++) {
        if (strcmp(routing_table[i].network, network) == 0 &&
            routing_table[i].prefix_len == prefix_len) {
            // Update existing route only if the new metric is not worse
            if (metric <= routing_table[i].metric) {
                strncpy(routing_table[i].next_hop, next_hop, IP_ADDR_LEN - 1);
                strncpy(routing_table[i].interface, interface, DEVICE_ID_MAX - 1);
                routing_table[i].metric = metric;
                routing_table[i].last_updated = time(NULL);
            }
            pthread_mutex_unlock(&routing_mutex);
            return;
        }
    }

    // Add new route
    if (routing_table_size < MAX_ROUTING_TABLE_SIZE) {
        strncpy(routing_table[routing_table_size].network, network, IP_ADDR_LEN - 1);
        routing_table[routing_table_size].prefix_len = prefix_len;
        strncpy(routing_table[routing_table_size].next_hop, next_hop, IP_ADDR_LEN - 1);
        strncpy(routing_table[routing_table_size].interface, interface, DEVICE_ID_MAX - 1);
        routing_table[routing_table_size].metric = metric;
        routing_table[routing_table_size].last_updated = time(NULL);
        routing_table_size++;

        printf("Route added: %s/%d via %s metric %d\n", network, prefix_len,
               strcmp(next_hop, "0.0.0.0") == 0 ? "directly connected" : next_hop, metric);
    } else {
        printf("Routing table full, cannot add %s/%d\n", network, prefix_len);
    }

    pthread_mutex_unlock(&routing_mutex);
}

// Find the egress interface (connected peer) whose subnet contains an IP.
// Returns the peer device id, or NULL if the IP is not directly reachable.
const char *find_egress_interface(const char *ip) {
    for (int i = 0; i < num_ports; i++) {
        if (ports[i].connected &&
            is_same_network(ip, ports[i].ip_address, ports[i].subnet_mask)) {
            return ports[i].device_id;
        }
    }
    return NULL;
}

// Add interface to router
bool add_interface(const char *device_id, int port_num, const char *ip_addr, int prefix_len) {
    if (num_ports >= MAX_CONNECTED_PORTS) {
        printf("Maximum number of interfaces reached\n");
        return false;
    }

    char file_in[100], file_out[100];
    get_file_paths(file_in, file_out, router_id, device_id, port_num);

    if (!init_comm_file(file_in) || !init_comm_file(file_out)) {
        printf("Failed to initialize communication files\n");
        return false;
    }

    ports[num_ports].port_num = port_num;
    strncpy(ports[num_ports].device_id, device_id, DEVICE_ID_MAX - 1);
    strncpy(ports[num_ports].ip_address, ip_addr, IP_ADDR_LEN - 1);
    ports[num_ports].subnet_mask = prefix_len;
    strncpy(ports[num_ports].file_in, file_in, sizeof(ports[num_ports].file_in) - 1);
    strncpy(ports[num_ports].file_out, file_out, sizeof(ports[num_ports].file_out) - 1);
    ports[num_ports].connected = true;

    // Add directly connected network to routing table
    char network[IP_ADDR_LEN];
    get_network_address(ip_addr, prefix_len, network);
    add_route(network, prefix_len, "0.0.0.0", device_id, 0);

    printf("Interface %d added: IP=%s/%d, peer=%s\n",
           port_num, ip_addr, prefix_len, device_id);

    num_ports++;
    return true;
}

// Find route for destination IP using longest prefix match
RouteEntry* find_route(const char *dest_ip) {
    pthread_mutex_lock(&routing_mutex);

    RouteEntry *best_route = NULL;
    int longest_prefix = -1;

    for (int i = 0; i < routing_table_size; i++) {
        if (is_same_network(dest_ip, routing_table[i].network, routing_table[i].prefix_len)) {
            if (routing_table[i].prefix_len > longest_prefix) {
                longest_prefix = routing_table[i].prefix_len;
                best_route = &routing_table[i];
            }
        }
    }

    pthread_mutex_unlock(&routing_mutex);
    return best_route;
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
    // Never store the "unspecified" address.
    if (strcmp(ip_address, "0.0.0.0") == 0) return;

    pthread_mutex_lock(&arp_mutex);

    // Check if entry exists
    for (int i = 0; i < arp_table_size; i++) {
        if (strcmp(arp_table[i].ip_address, ip_address) == 0) {
            strncpy(arp_table[i].mac_address, mac_address, MAC_ADDR_LEN - 1);
            arp_table[i].last_updated = time(NULL);
            pthread_mutex_unlock(&arp_mutex);
            return;
        }
    }

    // Add new entry
    if (arp_table_size < MAX_ARP_TABLE_SIZE) {
        strncpy(arp_table[arp_table_size].ip_address, ip_address, IP_ADDR_LEN - 1);
        strncpy(arp_table[arp_table_size].mac_address, mac_address, MAC_ADDR_LEN - 1);
        arp_table[arp_table_size].last_updated = time(NULL);
        arp_table_size++;
        printf("ARP: Added %s -> %s\n", ip_address, mac_address);
    }

    pthread_mutex_unlock(&arp_mutex);
}

// Send ARP request out a specific interface
void send_arp_request(int port_idx, const char *target_ip) {
    Frame arp_frame;
    memset(&arp_frame, 0, sizeof(Frame));

    strncpy(arp_frame.source_mac, router_id, MAC_ADDR_LEN - 1);
    strncpy(arp_frame.dest_mac, BROADCAST_MAC, MAC_ADDR_LEN);
    arp_frame.frame_type = FRAME_ARP_REQ;
    arp_frame.ether_type = PROTO_ARP;

    strncpy(arp_frame.payload.arp.source_ip, ports[port_idx].ip_address, IP_ADDR_LEN - 1);
    strncpy(arp_frame.payload.arp.target_ip, target_ip, IP_ADDR_LEN - 1);
    arp_frame.payload.arp.operation = 1;  // Request

    arp_frame.size = sizeof(arp_frame.payload.arp);
    arp_frame.checksum = calculate_checksum((char*)&arp_frame.payload, arp_frame.size);

    send_frame(ports[port_idx].file_out, &arp_frame);
    printf("ARP Request sent for %s on interface %d (peer %s)\n",
           target_ip, ports[port_idx].port_num, ports[port_idx].device_id);
}

// Send RIP update (split horizon: don't advertise a route back out the
// interface it was learned on)
void send_rip_update() {
    if (!rip_enabled) return;

    pthread_mutex_lock(&routing_mutex);

    for (int i = 0; i < num_ports; i++) {
        if (!ports[i].connected) continue;

        Frame rip_frame;
        memset(&rip_frame, 0, sizeof(Frame));

        strncpy(rip_frame.source_mac, router_id, MAC_ADDR_LEN - 1);
        strncpy(rip_frame.dest_mac, BROADCAST_MAC, MAC_ADDR_LEN);
        rip_frame.frame_type = FRAME_RIP;
        rip_frame.ether_type = PROTO_IP;

        // Create IP header for RIP
        create_ip_packet(&rip_frame.payload.ip_packet.ip_header,
                        ports[i].ip_address, BROADCAST_IP, PROTO_UDP,
                        sizeof(RIPMessage));

        // Create RIP message
        RIPMessage *rip = &rip_frame.payload.ip_packet.transport.rip;
        rip->command = 2;  // Response
        rip->version = 2;
        rip->num_routes = 0;

        // Add all routes except ones learned from this interface (split horizon)
        for (int j = 0; j < routing_table_size && rip->num_routes < MAX_ROUTING_TABLE_SIZE; j++) {
            if (strcmp(routing_table[j].interface, ports[i].device_id) != 0) {
                memcpy(&rip->routes[rip->num_routes], &routing_table[j], sizeof(RouteEntry));
                rip->routes[rip->num_routes].metric++;  // advertise cost + 1
                rip->num_routes++;
            }
        }

        rip_frame.size = sizeof(IPHeader) + sizeof(RIPMessage);
        rip_frame.checksum = calculate_checksum((char*)&rip_frame.payload, rip_frame.size);

        send_frame(ports[i].file_out, &rip_frame);
    }

    pthread_mutex_unlock(&routing_mutex);
    printf("RIP: Sent routing updates to all interfaces\n");
}

// Process RIP update
void process_rip_update(Frame *frame, int port_idx) {
    if (!rip_enabled) return;

    RIPMessage *rip = &frame->payload.ip_packet.transport.rip;
    const char *neighbor_ip = frame->payload.ip_packet.ip_header.source_ip;

    printf("RIP: Received update with %d routes from %s\n",
           rip->num_routes, neighbor_ip);

    for (int i = 0; i < rip->num_routes; i++) {
        RouteEntry *route = &rip->routes[i];

        if (route->metric >= 16) continue;  // RIP infinity, unreachable

        // add_route() keeps the better metric, so our own directly-connected
        // networks (metric 0) are never replaced by a learned route.
        add_route(route->network, route->prefix_len, neighbor_ip,
                 ports[port_idx].device_id, route->metric);
    }
}

// Forward IP packet
void forward_packet(Frame *frame) {
    IPHeader *ip = &frame->payload.ip_packet.ip_header;

    // Decrement TTL
    if (ip->ttl <= 1) {
        printf("Packet dropped: TTL expired (%s -> %s)\n", ip->source_ip, ip->dest_ip);
        return;
    }
    ip->ttl--;

    // Find route
    RouteEntry *route = find_route(ip->dest_ip);
    if (!route) {
        printf("No route to %s\n", ip->dest_ip);
        return;
    }

    // Find output interface (matched by connected peer id)
    int out_port = -1;
    for (int i = 0; i < num_ports; i++) {
        if (strcmp(ports[i].device_id, route->interface) == 0) {
            out_port = i;
            break;
        }
    }

    if (out_port == -1) {
        printf("Output interface '%s' not found for %s\n", route->interface, ip->dest_ip);
        return;
    }

    // Determine next hop MAC
    char *next_mac = NULL;
    if (strcmp(route->next_hop, "0.0.0.0") == 0) {
        // Direct delivery - resolve the destination itself
        next_mac = arp_lookup(ip->dest_ip);
        if (!next_mac) {
            send_arp_request(out_port, ip->dest_ip);
            printf("Buffered: resolving %s before forwarding\n", ip->dest_ip);
            return;
        }
    } else {
        // Resolve the next-hop router
        next_mac = arp_lookup(route->next_hop);
        if (!next_mac) {
            send_arp_request(out_port, route->next_hop);
            printf("Buffered: resolving next hop %s before forwarding\n", route->next_hop);
            return;
        }
    }

    // Update frame MAC addresses (router is the new L2 source)
    strncpy(frame->source_mac, router_id, MAC_ADDR_LEN - 1);
    frame->source_mac[MAC_ADDR_LEN - 1] = '\0';
    strncpy(frame->dest_mac, next_mac, MAC_ADDR_LEN - 1);
    frame->dest_mac[MAC_ADDR_LEN - 1] = '\0';

    // Recalculate checksum after TTL/MAC rewrite
    frame->checksum = calculate_checksum((char*)&frame->payload, frame->size);

    // Forward frame
    send_frame(ports[out_port].file_out, frame);
    printf("Forwarded packet: %s -> %s via interface %d (peer %s)\n",
           ip->source_ip, ip->dest_ip, ports[out_port].port_num, ports[out_port].device_id);
}

// Process incoming frames
void process_frames() {
    for (int i = 0; i < num_ports; i++) {
        if (!ports[i].connected) continue;

        Frame frame;
        if (receive_frame(ports[i].file_in, &frame)) {
            printf("\nReceived frame on interface %d (peer %s)\n",
                   ports[i].port_num, ports[i].device_id);
            print_frame(&frame, "Router");

            if (frame.frame_type == FRAME_ARP_REQ || frame.frame_type == FRAME_ARP_REP) {
                if (frame.frame_type == FRAME_ARP_REQ) {
                    // Check if request is for this interface's IP
                    if (strcmp(frame.payload.arp.target_ip, ports[i].ip_address) == 0) {
                        Frame reply;
                        memset(&reply, 0, sizeof(Frame));
                        strncpy(reply.source_mac, router_id, MAC_ADDR_LEN - 1);
                        strncpy(reply.dest_mac, frame.source_mac, MAC_ADDR_LEN - 1);
                        reply.frame_type = FRAME_ARP_REP;
                        reply.ether_type = PROTO_ARP;
                        reply.payload.arp.operation = 2;
                        strncpy(reply.payload.arp.source_ip, ports[i].ip_address, IP_ADDR_LEN - 1);
                        strncpy(reply.payload.arp.target_ip, frame.payload.arp.source_ip, IP_ADDR_LEN - 1);
                        reply.size = sizeof(reply.payload.arp);
                        reply.checksum = calculate_checksum((char*)&reply.payload, reply.size);

                        send_frame(ports[i].file_out, &reply);
                        printf("Sent ARP reply: %s is at %s\n", ports[i].ip_address, router_id);
                    }
                }

                // Learn the sender either way
                update_arp_table(frame.payload.arp.source_ip, frame.source_mac);

            } else if (frame.frame_type == FRAME_IP) {
                IPHeader *ip = &frame.payload.ip_packet.ip_header;

                // Passively learn the previous hop's L2/L3 binding
                update_arp_table(ip->source_ip, frame.source_mac);

                // Check if packet is destined to one of our interfaces
                bool for_us = false;
                for (int j = 0; j < num_ports; j++) {
                    if (strcmp(ip->dest_ip, ports[j].ip_address) == 0) {
                        for_us = true;
                        break;
                    }
                }

                if (for_us) {
                    if (ip->protocol == PROTO_UDP) {
                        UDPDatagram *udp = &frame.payload.ip_packet.transport.udp;
                        if (ntohs(udp->dest_port) == PORT_RIP) {
                            process_rip_update(&frame, i);
                        }
                    } else if (ip->protocol == PROTO_ICMP) {
                        printf("Router received ICMP for %s (local)\n", ip->dest_ip);
                    }
                } else {
                    forward_packet(&frame);
                }

            } else if (frame.frame_type == FRAME_RIP) {
                update_arp_table(frame.payload.ip_packet.ip_header.source_ip, frame.source_mac);
                process_rip_update(&frame, i);
            }
        }
    }
}

// Print routing table
void print_routing_table() {
    pthread_mutex_lock(&routing_mutex);

    printf("\n--- Routing Table ---\n");
    printf("Network         | Prefix | Next Hop       | Interface     | Metric | Type\n");
    printf("------------------------------------------------------------------------------\n");

    for (int i = 0; i < routing_table_size; i++) {
        printf("%-15s | %-6d | %-14s | %-13s | %6d | %s\n",
               routing_table[i].network,
               routing_table[i].prefix_len,
               strcmp(routing_table[i].next_hop, "0.0.0.0") == 0 ? "Direct" : routing_table[i].next_hop,
               routing_table[i].interface,
               routing_table[i].metric,
               routing_table[i].metric == 0 ? "Connected" : "Remote");
    }

    if (routing_table_size == 0) {
        printf("(No routes)\n");
    }

    pthread_mutex_unlock(&routing_mutex);
}

// Print ARP table
void print_arp_table() {
    pthread_mutex_lock(&arp_mutex);

    printf("\n--- ARP Table ---\n");
    printf("IP Address      | MAC Address\n");
    printf("--------------------------------\n");

    for (int i = 0; i < arp_table_size; i++) {
        printf("%-15s | %s\n", arp_table[i].ip_address, arp_table[i].mac_address);
    }

    if (arp_table_size == 0) {
        printf("(No entries)\n");
    }

    pthread_mutex_unlock(&arp_mutex);
}

// Print interface/port status
void print_port_status() {
    printf("\n--- Router Interfaces ---\n");
    printf("Port | Peer Device     | IP Address      | Prefix | Status\n");
    printf("------------------------------------------------------------\n");

    for (int i = 0; i < num_ports; i++) {
        printf("%4d | %-15s | %-15s | %6d | %s\n",
               ports[i].port_num,
               ports[i].device_id,
               ports[i].ip_address,
               ports[i].subnet_mask,
               ports[i].connected ? "Up" : "Down");
    }

    if (num_ports == 0) {
        printf("(No interfaces)\n");
    }
}

// RIP thread - sends periodic updates while enabled, but stays responsive
// to enable/disable and shutdown.
void *rip_thread(void *arg) {
    (void)arg;
    while (running) {
        for (int s = 0; s < 30 && running; s++) {
            sleep(1);
        }
        if (running && rip_enabled) {
            send_rip_update();
        }
    }
    return NULL;
}

// Handle a "route add" command. Accepts:
//   route add <network> <netmask|/prefix> <next_hop> [interface]
static void handle_route_add(const char *args) {
    char net[IP_ADDR_LEN], mask[IP_ADDR_LEN], nh[IP_ADDR_LEN], iface[DEVICE_ID_MAX];
    iface[0] = '\0';

    int prefix = -1;
    int n;

    // First try "<network>/<prefix> <next_hop> [iface]"
    if (sscanf(args, "%15[^/]/%d %15s %31s", net, &prefix, nh, iface) >= 3) {
        // prefix already parsed
    } else if ((n = sscanf(args, "%15s %15s %15s %31s", net, mask, nh, iface)) >= 3) {
        prefix = netmask_to_prefix(mask);
        if (prefix < 0) {
            printf("Invalid netmask: %s\n", mask);
            return;
        }
    } else {
        printf("Usage: route add <network> <netmask|/prefix> <next_hop> [interface]\n");
        printf("Example: route add 192.168.3.0 255.255.255.0 192.168.2.2\n");
        return;
    }

    // Determine egress interface: prefer an explicit peer that we know,
    // otherwise derive it from the next hop's subnet.
    const char *egress = NULL;
    if (iface[0] != '\0') {
        for (int i = 0; i < num_ports; i++) {
            if (strcmp(ports[i].device_id, iface) == 0) {
                egress = ports[i].device_id;
                break;
            }
        }
    }
    if (!egress) {
        egress = find_egress_interface(nh);
    }
    if (!egress) {
        printf("Cannot add route: next hop %s is not on any connected subnet\n", nh);
        return;
    }

    char network[IP_ADDR_LEN];
    get_network_address(net, prefix, network);
    add_route(network, prefix, nh, egress, 1);
}

// Command thread
void *command_thread(void *arg) {
    (void)arg;
    char cmd[256];

    while (running) {
        printf("\nRouter> ");
        fflush(stdout);

        if (!fgets(cmd, sizeof(cmd), stdin)) break;
        cmd[strcspn(cmd, "\n")] = 0;

        if (strcmp(cmd, "show routes") == 0) {
            print_routing_table();
        } else if (strcmp(cmd, "show arp") == 0) {
            print_arp_table();
        } else if (strcmp(cmd, "show ports") == 0) {
            print_port_status();
        } else if (strncmp(cmd, "route add ", 10) == 0) {
            handle_route_add(cmd + 10);
        } else if (strncmp(cmd, "add route ", 10) == 0) {  // legacy alias
            handle_route_add(cmd + 10);
        } else if (strcmp(cmd, "rip enable") == 0) {
            rip_enabled = true;
            printf("RIP enabled\n");
            send_rip_update();  // trigger an immediate advertisement
        } else if (strcmp(cmd, "rip disable") == 0) {
            rip_enabled = false;
            printf("RIP disabled\n");
        } else if (strcmp(cmd, "help") == 0) {
            printf("Commands:\n");
            printf("  show routes                                    - Display routing table\n");
            printf("  show arp                                       - Display ARP table\n");
            printf("  show ports                                     - Display interfaces\n");
            printf("  route add <net> <netmask|/prefix> <next_hop>   - Add static route\n");
            printf("  rip enable                                     - Enable RIP routing\n");
            printf("  rip disable                                    - Disable RIP routing\n");
            printf("  help                                           - Show this help\n");
            printf("  exit                                           - Exit router\n");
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
    if (argc < 5 || (argc - 2) % 3 != 0) {
        printf("Usage: %s <router_id> <peer1> <ip1/prefix> <port1> [<peer2> <ip2/prefix> <port2>] ...\n", argv[0]);
        printf("Example: %s router1 switch1 192.168.1.1/24 3 switch2 192.168.2.1/24 2\n", argv[0]);
        printf("  (each interface is the device/switch it connects to, plus the shared port number)\n");
        return 1;
    }

    strncpy(router_id, argv[1], DEVICE_ID_MAX - 1);
    signal(SIGINT, handle_signal);
    ensure_tmp_directory();
    srand(time(NULL) ^ (getpid() << 16));

    printf("Initializing router %s...\n", router_id);

    // Add interfaces: <peer> <ip/prefix> <port>
    for (int i = 2; i < argc; i += 3) {
        char ip[IP_ADDR_LEN];
        int prefix_len;
        if (sscanf(argv[i + 1], "%15[^/]/%d", ip, &prefix_len) != 2 ||
            prefix_len < 0 || prefix_len > 32) {
            printf("Invalid IP/prefix format: %s (expected a.b.c.d/prefix)\n", argv[i + 1]);
            return 1;
        }

        int port = atoi(argv[i + 2]);
        if (!add_interface(argv[i], port, ip, prefix_len)) {
            printf("Failed to add interface\n");
            return 1;
        }
    }

    printf("\nRouter started with %d interfaces\n", num_ports);
    printf("Type 'help' for commands\n");

    pthread_t cmd_tid, rip_tid;
    pthread_create(&cmd_tid, NULL, command_thread, NULL);
    pthread_create(&rip_tid, NULL, rip_thread, NULL);

    while (running) {
        process_frames();
        usleep(100000);
    }

    pthread_join(cmd_tid, NULL);
    pthread_join(rip_tid, NULL);

    pthread_mutex_destroy(&routing_mutex);
    pthread_mutex_destroy(&arp_mutex);

    printf("Router shut down\n");
    return 0;
}
