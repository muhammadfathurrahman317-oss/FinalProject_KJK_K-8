#!/usr/bin/env bash
set -euo pipefail

# Network Flow Watch - Kelompok 8
# Stop network and sensor laboratory

BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$BASE_DIR"

sudo -n true

echo "Stopping Zeek Sensor..."

sudo docker compose \
    -p nfw-sensor \
    -f sensor/compose.yaml stop

echo "Stopping lab services..."

for unit in \
    nfw-lab-dns \
    nfw-lab-web \
    nfw-lab-c2 \
    nfw-lab-exfil
do
    if sudo systemctl is-active --quiet "$unit"; then
        sudo systemctl stop "$unit"
    fi
done

NAMESPACES=(
    nfw-rogue
    nfw-exfil
    nfw-c2
    nfw-pc02
    nfw-pc01
    nfw-data
    nfw-dns
    nfw-web
    nfw-ext
    nfw-rtr
)

# Ensure no remaining process uses the namespaces
for ns in "${NAMESPACES[@]}"; do
    if sudo ip netns list | awk '{print $1}' | grep -Fxq "$ns"; then
        if [[ -n "$(sudo ip netns pids "$ns")" ]]; then
            echo "Namespace $ns still contains processes."
            echo "Cleanup stopped for safety."
            exit 1
        fi
    fi
done

echo "Removing lab namespaces..."

for ns in "${NAMESPACES[@]}"; do
    if sudo ip netns list | awk '{print $1}' | grep -Fxq "$ns"; then
        sudo ip netns del "$ns"
        echo "Removed: $ns"
    fi
done

if ip link show nfw-cap >/dev/null 2>&1; then
    sudo ip link del nfw-cap
fi

echo ""
echo "Network Flow Watch - Lab Stopped"
echo "Zeek logs preserved in /logs/zeek/"
