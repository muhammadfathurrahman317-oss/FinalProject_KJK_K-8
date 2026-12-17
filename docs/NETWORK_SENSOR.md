# Network Flow Watch - Network & Sensor

## Author

- Kelompok: 8
- Engineer: Mahrinza
- Role: Network & Sensor Engineer

## Technology Stack

- Azure VM Ubuntu 24.04 LTS
- Linux Network Namespace
- Virtual Ethernet and Linux Bridge
- nftables Firewall
- TC Mirred Port Mirroring
- Zeek Network Security Monitor
- Docker Compose
- dnsmasq
- Python HTTP Server
- systemd

## Network Topology

| Zone | Subnet | Gateway |
|---|---|---|
| Internet Simulation | 10.10.0.0/24 | 10.10.0.1 |
| DMZ | 10.20.0.0/24 | 10.20.0.1 |
| Data Zone | 10.30.0.0/24 | 10.30.0.1 |
| Office LAN | 10.40.0.0/24 | 10.40.0.1 |
| Management (planned integration) | 10.50.0.0/24 | TBD |

## Network Assets

| Namespace | IP Address | Role |
|---|---|---|
| nfw-ext | 10.10.0.10 | External Client |
| nfw-c2 | 10.10.0.66 | Simulated C2 |
| nfw-exfil | 10.10.0.77 | Dummy Upload Server |
| nfw-web | 10.20.0.10 | DMZ Web |
| nfw-dns | 10.20.0.53 | DNS Server |
| nfw-data | 10.30.0.10 | One-shot PostgreSQL SSLRequest simulator |
| nfw-pc01 | 10.40.0.10 | Office PC01 |
| nfw-pc02 | 10.40.0.11 | Office PC02 |
| nfw-rogue | 10.40.0.99 | Unregistered Device |

Router namespace: nfw-rtr
Sensor capture interface: nfw-cap

## Requirements

- Linux host with sudo access
- Docker Engine and Docker Compose
- iproute2
- nftables
- tcpdump
- ethtool
- dnsmasq-base
- dnsutils
- curl
- jq
- python3
- Bash 4+ and runuser (util-linux)

## Start Laboratory

From a clean environment:

    ./start-lab.sh

Do not execute this command while the lab is running.

## Generate Traffic

    ./generate-traffic.sh normal
    ./generate-traffic.sh malicious_ip
    ./generate-traffic.sh night_upload
    ./generate-traffic.sh beaconing
    ./generate-traffic.sh dns_smuggling
    ./generate-traffic.sh new_device
    ./generate-traffic.sh all

All scenarios use isolated lab endpoints and dummy data.

### Four-Zone Traffic Simulation

The normal traffic generator covers all four network zones.

| Source | Destination | Protocol | Port |
|---|---|---|---|
| Office LAN | DMZ Web | HTTP | 80 |
| Internet Simulation | DMZ Web | HTTP | 80 |
| Office LAN | DMZ DNS | DNS | 53 |
| Office LAN | Data Zone | PostgreSQL SSLRequest | 5432 |

### Data Zone Simulation

    ./network/test-data-zone.sh

The script creates a temporary TCP listener inside nfw-data.
PC01 sends an 8-byte PostgreSQL SSLRequest to 10.30.0.10:5432.
The listener responds with one byte and exits automatically.

No database authentication or SQL transaction is performed.

Expected Zeek results:

- service = postgresql
- orig_bytes = 8
- resp_bytes = 1
- conn_state = SF
- missed_bytes = 0

### Beaconing Test Isolation

POL-01 uses PC02 (10.40.0.11).
POL-03 uses PC01 (10.40.0.10).

Separate source hosts prevent unrelated connections from
affecting the periodic interval calculation.

Run the complete simulation once per fresh 30-minute detection
window, allowing at least two minutes before the next boundary.

## Zeek Output

Shared host directory:

    /logs/zeek/

Main output:

- conn.log
- dns.log

Additional output:

- http.log
- files.log
- packet_filter.log

All logs use JSON Lines format.

## Testing Results

| Test | Result |
|---|---|
| Inter-zone routing | PASS |
| Firewall ICMP policy | PASS |
| Allowed HTTP and DNS | PASS |
| Data Zone TCP/5432 simulation | PASS |
| Four-zone traffic visibility in Grafana | PASS |
| Zeek raw logs in Loki | PASS |
| Flow Collector PostgreSQL ingestion | PASS |
| POL-03 beaconing detection | PASS |
| POL-03 Threat Intelligence correlation | PASS |
| Port mirroring | PASS |
| Zeek JSON logging | PASS |
| Malicious IP traffic | PASS |
| Dummy upload 5 MiB | PASS |
| Periodic HTTP traffic | PASS |
| Synthetic DNS queries | PASS |
| Unregistered device blocking | PASS |

## Capture Optimization

Network offloading was disabled on lab interfaces
using ethtool.

| Metric | Before | After |
|---|---:|---:|
| Upload payload | 5242880 | 5242880 |
| Zeek orig_bytes | 5243047 | 5243047 |
| Zeek missed_bytes | 5192584 | 0 |
| Origin packets | 170 | 3686 |
| HTTP status | 200 | 200 |

## Stop Laboratory

Coordinate with other team members before stopping.

    ./stop-lab.sh

The script stops the sensor and lab services,
then removes the virtual network namespaces.

## Integration Notes

- Flow Collector reads conn.log and dns.log.
- Mount /logs/zeek into collector containers.
- DNS and connection records may share the same UID.
- Some Zeek fields may be absent.
- Night upload detection must account for Asia/Jakarta timezone.
- 10.10.0.66 is a custom laboratory IOC.
- 10.40.0.99 represents an unregistered device.

## Limitations and Pending Validation

- Management Zone integration is pending.
- Data Zone simulates PostgreSQL protocol negotiation only.
- Night-time alert detection has not been validated.
- POL-04 may produce separate alerts from both detection modules.
- Start/stop scripts require a coordinated full-cycle test.
- start-lab.sh archives existing logs under /logs/zeek-archive/.
- Router firewall does not enforce all same-subnet traffic.
- Unregistered device filtering currently uses source IP.
