#!/usr/bin/env bash
set -euo pipefail

# Network Flow Watch - Kelompok 8
# Start all lab services

BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

start_service() {
    local unit="$1"
    local ns="$2"
    shift 2

    if sudo systemctl is-active --quiet "$unit"; then
        echo "$unit already running"
        return
    fi

    sudo ip -n "$ns" link show eth0 >/dev/null

    sudo systemd-run \
        --unit="$unit" \
        --collect \
        --service-type=exec \
        --property=NetworkNamespacePath="/run/netns/$ns" \
        "$@"
}

# DMZ DNS
start_service nfw-lab-dns nfw-dns \
    /usr/sbin/dnsmasq \
    --conf-file="$BASE_DIR/services/dnsmasq.conf" \
    --pid-file=/run/nfw-lab-dns.pid \
    --keep-in-foreground

# DMZ Web
start_service nfw-lab-web nfw-web \
    --property=User=azureuser \
    --property=AmbientCapabilities=CAP_NET_BIND_SERVICE \
    --property=CapabilityBoundingSet=CAP_NET_BIND_SERVICE \
    /usr/bin/python3 \
    -m http.server 80 \
    --bind 10.20.0.10 \
    --directory "$BASE_DIR/services/www"

# Simulated C2
start_service nfw-lab-c2 nfw-c2 \
    --property=User=azureuser \
    --property=AmbientCapabilities=CAP_NET_BIND_SERVICE \
    --property=CapabilityBoundingSet=CAP_NET_BIND_SERVICE \
    /usr/bin/python3 \
    -m http.server 80 \
    --bind 10.10.0.66 \
    --directory "$BASE_DIR/services/c2-www"

# Dummy upload server
start_service nfw-lab-exfil nfw-exfil \
    --property=User=azureuser \
    --property=AmbientCapabilities=CAP_NET_BIND_SERVICE \
    --property=CapabilityBoundingSet=CAP_NET_BIND_SERVICE \
    /usr/bin/python3 \
    "$BASE_DIR/services/upload-server.py"

echo ""
echo "All Network Flow Watch services:"
sudo systemctl is-active \
    nfw-lab-dns \
    nfw-lab-web \
    nfw-lab-c2 \
    nfw-lab-exfil
