# NetSim — Enhanced Network Simulator

A multi-process network simulator written in C. It transforms a basic Layer‑2
frame‑forwarding system into a full network stack spanning **OSI Layers 2–7**:
Ethernet framing, IPv4 + ARP, static and dynamic (RIP) routing, TCP/UDP
transport, and HTTP/DNS application services.

Every device — router, end device, switch, hub — is an independent process.
They talk to each other over small file‑based "mailboxes" under `./tmp/`, so
you can build arbitrary topologies just by launching processes in separate
terminals.

## Features

- **IPv4 with CIDR** addressing and longest‑prefix‑match routing
- **ARP** request/reply with a dynamic cache and passive learning
- **Router** with multiple interfaces, TTL handling, static routes, and **RIP**
  dynamic routing (periodic updates, split horizon, metric‑16 infinity)
- **Transport layer**: best‑effort TCP (3‑way handshake + connection table) and UDP
- **Application services**: HTTP server (port 80) and DNS server (port 53)
- **ICMP‑style `ping`** with echo replies
- **Layer‑2 devices**: learning switch (MAC table + flooding) and hub (single
  collision domain)
- Interactive command prompt on every device

## Repository layout

| File | Description |
| ---- | ---- |
| `common.h` | Shared network stack: frames, IP/TCP/UDP/ICMP/ARP/RIP structures, file IPC helpers |
| `router.c` | Layer‑3 router (routing table, ARP, static + RIP routing) |
| `end_device.c` | Host with full L2–L7 stack and HTTP/DNS services |
| `switch.c` | Layer‑2 learning switch |
| `hub.c` | Layer‑1 hub (broadcasts to all ports) |
| `Makefile` | Builds all four binaries |
| `ExhibitA/` | The original Layer‑2‑only baseline, kept for reference |

## Building

```bash
make            # builds router, end_device, switch, hub
make clean      # removes the binaries
make run-clean  # clears the ./tmp inter-process mailboxes between runs
```

Requires `gcc` and POSIX threads (Linux/macOS). No external dependencies.

## Quick start

Run each command in its own terminal, **all from the project directory**
(the processes share the `./tmp/` mailboxes). This builds the simplest routed
network — two hosts on different subnets, one router:

```bash
# Terminal 1 — Router (interface to deviceA on port 1, to deviceB on port 2)
./router router1 deviceA 192.168.1.1/24 1 deviceB 192.168.2.1/24 2

# Terminal 2 — Device A
./end_device deviceA 192.168.1.100/24 192.168.1.1 router1 1

# Terminal 3 — Device B
./end_device deviceB 192.168.2.100/24 192.168.2.1 router1 2
```

Then, at `deviceA`'s prompt:

```text
Device> ping 192.168.2.100          # ICMP echo across the router
Device> dns 192.168.2.100 example.com
Device> http 192.168.2.100          # GET / from deviceB's web server
```

> **First‑packet note:** the very first packet to an unresolved host is dropped
> while ARP resolves the next hop (normal behaviour). Re‑issue the command and
> it will succeed.

## How addressing and links work

Because a link between two processes is a pair of files named after the two
endpoints, a router/switch/hub identifies each interface by the **peer device
it connects to** plus a **port number** — not by an abstract name like `eth0`.
The two ends of a link must agree on both the peer id and the port number.

```
┌─────────────────────────────────────┐
│   Application Layer (HTTP, DNS)      │
├─────────────────────────────────────┤
│   Transport Layer  (TCP, UDP)        │
├─────────────────────────────────────┤
│   Network Layer    (IPv4, ARP, RIP)  │
├─────────────────────────────────────┤
│   Data Link Layer  (Ethernet frames) │
├─────────────────────────────────────┤
│   Physical Layer   (file-based IPC)  │
└─────────────────────────────────────┘
```

## Device reference

### Router

```bash
./router <router_id> <peer1> <ip1/prefix> <port1> [<peer2> <ip2/prefix> <port2>] ...

# Example: router1, one interface toward switch1 (switch port 3),
# one toward router2 (shared port 1):
./router router1 switch1 192.168.1.1/24 3 router2 192.168.10.1/24 1
```

Each interface is the **peer** it connects to, the router's own IP in CIDR
notation, and the **port number** that peer uses for the link. A directly
connected route is installed automatically for every interface's subnet.

| Command | Purpose |
| ---- | ---- |
| `show routes` | Display the routing table |
| `show arp` | Display the ARP cache |
| `show ports` | Display interfaces and their IPs |
| `route add <network> <netmask\|/prefix> <next_hop> [interface]` | Add a static route |
| `rip enable` / `rip disable` | Start/stop RIP dynamic routing |
| `help` / `exit` | Help / graceful shutdown |

`route add` accepts a dotted netmask (`255.255.255.0`) or a CIDR prefix
(`/24`). The egress interface is derived automatically from the next hop's
subnet, so it is optional:

```text
Router> route add 192.168.3.0 255.255.255.0 192.168.2.2
```

Sample `show routes` output:

```text
--- Routing Table ---
Network         | Prefix | Next Hop       | Interface     | Metric | Type
------------------------------------------------------------------------------
192.168.1.0     | 24     | Direct         | deviceA       |      0 | Connected
192.168.2.0     | 24     | Direct         | router2       |      0 | Connected
192.168.3.0     | 24     | 192.168.2.2    | router2       |      1 | Remote
```

### End device

```bash
./end_device <device_id> <ip/prefix> <gateway_ip> <conn_device> <port_num>

# Host 192.168.1.100/24, gateway 192.168.1.1, plugged into switch1 port 1:
./end_device device1 192.168.1.100/24 192.168.1.1 switch1 1
```

Use gateway `0.0.0.0` for a host with no router (a single LAN). `<conn_device>`
is the switch, hub, or router the host plugs into, and `<port_num>` is the port
that device assigns to this host. Every host runs an HTTP server (port 80) and a
DNS server (port 53).

| Command | Purpose |
| ---- | ---- |
| `ping <ip>` | ICMP‑style echo to a host |
| `arp <ip>` | Resolve a host's MAC address |
| `http <ip> [uri]` | HTTP GET (default uri `/`; try `/status`) |
| `dns <server_ip> <domain>` | DNS query to a server |
| `show arp` | Local ARP table |
| `show connections` | Active TCP connections |
| `show services` | Running application services |
| `help` / `exit` | Help / graceful shutdown |

Sample output:

```text
--- Active Services ---
Port | Protocol | Service
------------------------------
  80 | TCP      | HTTP Server
  53 | UDP      | DNS Server

--- TCP Connections ---
Local Port | Remote IP       | Remote Port | NextSeq | State
--------------------------------------------------------------
     64178 | 192.168.2.100   |          80 |       1 | ESTABLISHED
```

### Switch (Layer 2)

Learns source MACs into a MAC table, forwards by destination MAC, and floods
unknown/broadcast frames to every port except the source.

```bash
./switch <switch_id> <device1_id> [device2_id] ... [deviceN_id]
./switch switch1 deviceA deviceB router1   # router1 lands on switch port 3
```

Commands: `show mac`, `show ports`, `help`, `exit`.

### Hub (Layer 1)

Repeats every received frame to all other ports — a single collision domain
with no MAC learning.

```bash
./hub <hub_id> <device1_id> [device2_id] ... [deviceN_id]
./hub hub1 deviceC deviceD router2
```

Commands: `show ports`, `help`, `exit`.

## Protocol workflows

### ARP resolution

```
Device A (192.168.1.100) wants to reach Device B (192.168.1.200)

1. A broadcasts: "Who has 192.168.1.200? Tell 192.168.1.100"  (dest FF:FF:FF:FF:FF:FF)
2. Switch/Hub floods the broadcast to all ports
3. B replies: "192.168.1.200 is at BB:BB:BB:BB:BB:BB"
4. A caches B's MAC and can now send directly
```

### Static vs. dynamic routing

```
Static:   Router1> route add 192.168.3.0 255.255.255.0 192.168.2.2
          -> network 192.168.3.0/24, next hop 192.168.2.2,
             egress interface derived from the next hop's subnet, metric 1

Dynamic:  Router1> rip enable
          -> advertises its table to all interfaces (immediately, then every 30s)
          -> learns neighbour routes, keeps the lower metric, applies split horizon
```

### TCP / HTTP

```
Device A> http 192.168.2.100
1. A -> B:80  SYN
2. B -> A     ACK            (connection established)
3. A -> B:80  PSH+ACK  "GET / HTTP/1.0"
4. B -> A     PSH+ACK  "HTTP 200 OK" + HTML body
```

> TCP here is **best‑effort**: the 3‑way handshake and a per‑connection
> sliding‑window table are modelled (and shown by `show connections`), but
> segments are delivered immediately rather than gated on cumulative ACKs — the
> single‑slot file mailbox makes strict Go‑Back‑N impractical.

### DNS

```
Device A> dns 192.168.2.100 example.com
1. A -> server:53   UDP query (ephemeral source port)
2. server           resolves the name (demo zone) and replies from port 53
3. A                prints and caches the answer
```

## Example topologies

### Two routers — static routing

```bash
./router router1 deviceA 192.168.1.1/24 1 router2 192.168.10.1/24 2
./router router2 router1 192.168.10.2/24 2 deviceC 192.168.2.1/24 1
./end_device deviceA 192.168.1.100/24 192.168.1.1 router1 1
./end_device deviceC 192.168.2.100/24 192.168.2.1 router2 1

# On router1:  route add 192.168.2.0 255.255.255.0 192.168.10.2
# On router2:  route add 192.168.1.0 255.255.255.0 192.168.10.1
# Then on deviceA:  ping 192.168.2.100
```

Swap the two `route add` lines for `rip enable` on both routers to let RIP build
the routes automatically.

### Complex mixed network

```bash
# router1 <-> switch1 (switch port 3) and router1 <-> router2 (shared port 1)
# router2 <-> router1 (shared port 1) and router2 <-> hub1 (hub port 3)
# switch1 lists deviceA, deviceB, router1  -> router1 is switch port 3
# hub1 lists deviceC, deviceD, router2      -> router2 is hub port 3

./router router1 switch1 192.168.1.1/24 3 router2 192.168.10.1/24 1
./switch switch1 deviceA deviceB router1
./router router2 router1 192.168.10.2/24 1 hub1 192.168.2.1/24 3
./hub    hub1 deviceC deviceD router2

./end_device deviceA 192.168.1.100/24 192.168.1.1 switch1 1
./end_device deviceB 192.168.1.200/24 192.168.1.1 switch1 2
./end_device deviceC 192.168.2.100/24 192.168.2.1 hub1 1
./end_device deviceD 192.168.2.200/24 192.168.2.1 hub1 2

# Static routes (or run "rip enable" on both routers):
#   router1>  route add 192.168.2.0 255.255.255.0 192.168.10.2
#   router2>  route add 192.168.1.0 255.255.255.0 192.168.10.1
#
# Try:  deviceA> ping 192.168.2.100   |   deviceB> http 192.168.2.200
#       deviceC> dns 192.168.1.100 example.com
```

## Implementation notes

- **Inter‑process communication** uses one file per direction per link under
  `./tmp/` (`<src>_to_<dst>_port<N>.bin`); a frame is written, read, and the
  mailbox cleared.
- **Concurrency** — each device runs a receiver/processing loop plus an
  interactive command thread (and a RIP/retransmit timer where relevant). Shared
  tables (ARP, routing, MAC, TCP) are protected by mutexes.
- **Ports** — well‑known 0–1023 (HTTP 80, DNS 53, RIP 520); ephemeral
  49152–65535 for client connections.

## Possible extensions

OSPF, VLANs, QoS, DHCP, IPv6, wireless models, IPSec/TLS, SNMP, or a graphical
topology view.
