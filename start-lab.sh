#!/usr/bin/env bash
set -euo pipefail

# Network Flow Watch - Kelompok 8
# Start complete network and sensor laboratory

BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$BASE_DIR"

sudo -n true

# Prevent overwriting existing topology
if sudo ip netns list | grep -q '^nfw-'; then
    echo "NFW namespaces already exist."
    echo "Setup skipped to protect the running lab."
    exit 1
fi

if ip link show nfw-cap >/dev/null 2>&1; then
    echo "Capture interface already exists."
    exit 1
fi

echo "[1/7] Creating network topology..."
sudo ./network/setup-lab.sh

echo "[2/7] Applying firewall..."
sudo ip netns exec nfw-rtr nft -f \
    network/firewall.nft

echo "[3/7] Setting up port mirroring..."
sudo ./network/setup-mirror.sh

echo "[4/7] Creating scenario hosts..."
sudo ./network/add-scenario-hosts.sh

echo "[5/7] Optimizing packet capture..."
./network/optimize-capture.sh

echo "[6/7] Starting lab services..."
./network/start-services.sh

echo "[7/7] Starting Zeek Sensor..."
sudo install -d -m 0755 /logs/zeek

# Preserve previous Zeek logs
if sudo find /logs/zeek -maxdepth 1 -type f -name '*.log' -print -quit | grep -q .; then
    sudo mkdir -p /logs/zeek-archive
    archive=$(sudo mktemp -d /logs/zeek-archive/start-XXXXXXXX)
    sudo find /logs/zeek -maxdepth 1 -type f -name '*.log' -exec mv -t "$archive" -- {} +
    echo "Previous logs archived: $archive"
fi

sudo docker compose \
    -p nfw-sensor \
    -f sensor/compose.yaml up -d

echo ""
echo "===================================="
echo "NETWORK FLOW WATCH - LAB READY"
echo "===================================="

sudo ip netns list

sudo systemctl is-active \
    nfw-lab-dns \
    nfw-lab-web \
    nfw-lab-c2 \
    nfw-lab-exfil

sudo docker ps --filter name=nfw-zeek
