#!/usr/bin/env bash
set -euo pipefail

# Network Flow Watch - Kelompok 8
# Additional simulated hosts
# Network & Sensor Engineer: Mahrinza

ROUTER="nfw-rtr"
MIRROR="nfw-mirror"

if [[ $EUID -ne 0 ]]; then
    echo "Jalankan menggunakan sudo."
    exit 1
fi

# Check existing topology
ip -n "$ROUTER" link show "$MIRROR" >/dev/null
ip -n "$ROUTER" link show br-int >/dev/null
ip -n "$ROUTER" link show br-lan >/dev/null

# Prevent duplicate namespaces
for ns in nfw-c2 nfw-exfil nfw-rogue; do
    if ip netns list | awk '{print $1}' | grep -Fxq "$ns"; then
        echo "Namespace $ns sudah ada."
        exit 1
    fi
done

created=()

rollback() {
    rc=$?
    if (( rc != 0 )); then
        echo "Setup gagal. Melakukan rollback..."
        for ns in "${created[@]}"; do
            ip netns del "$ns" || true
        done
    fi
}

trap rollback EXIT

add_host() {
    local ns="$1"
    local port="$2"
    local bridge="$3"
    local address="$4"
    local gateway="$5"

    ip netns add "$ns"
    created+=("$ns")

    ip -n "$ns" link set lo up

    ip link add "$port" netns "$ROUTER" \
        type veth peer name eth0 netns "$ns"

    ip -n "$ROUTER" link set "$port" master "$bridge"
    ip -n "$ROUTER" link set "$port" up

    ip -n "$ns" addr add "$address" dev eth0
    ip -n "$ns" link set eth0 up
    ip -n "$ns" route add default via "$gateway"

    # Enable port mirroring for the new host
    ip netns exec "$ROUTER" tc qdisc add \
        dev "$port" clsact

    ip netns exec "$ROUTER" tc filter add \
        dev "$port" ingress protocol all \
        pref 100 matchall \
        action mirred egress mirror dev "$MIRROR"

    echo "Host ready: $ns ($address)"
    echo "Mirroring enabled: $port"
}

add_host nfw-c2 p-c2 br-int 10.10.0.66/24 10.10.0.1
add_host nfw-exfil p-exfil br-int 10.10.0.77/24 10.10.0.1
add_host nfw-rogue p-rogue br-lan 10.40.0.99/24 10.40.0.1

echo ""
echo "========================================"
echo "Network Flow Watch - Scenario Hosts Ready"
echo "========================================"

ip netns list
