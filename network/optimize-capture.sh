#!/usr/bin/env bash
set -euo pipefail

# Network Flow Watch - Kelompok 8
# Optimize virtual network packet capture

HOSTS=(
    nfw-ext
    nfw-web
    nfw-dns
    nfw-data
    nfw-pc01
    nfw-pc02
    nfw-c2
    nfw-exfil
    nfw-rogue
)

PORTS=(
    p-ext
    p-web
    p-dns
    p-data
    p-pc01
    p-pc02
    p-c2
    p-exfil
    p-rogue
    nfw-mirror
)

echo "Optimizing virtual host interfaces..."

for ns in "${HOSTS[@]}"; do
    sudo ip netns exec "$ns" ethtool -K eth0 \
        gro off gso off tso off
    echo "Optimized: $ns/eth0"
done

echo "Optimizing router interfaces..."

for port in "${PORTS[@]}"; do
    sudo ip netns exec nfw-rtr ethtool -K "$port" \
        gro off gso off tso off
    echo "Optimized: nfw-rtr/$port"
done

echo "Optimizing sensor capture interface..."

sudo ethtool -K nfw-cap gro off gso off tso off

echo ""
echo "Network Flow Watch - Capture Optimization Complete"
