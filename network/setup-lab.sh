#!/usr/bin/env bash
set -euo pipefail

# Network Flow Watch - Kelompok 8
# Network & Sensor Engineer: Mahrinza

ROUTER="nfw-rtr"

NAMESPACES=(
    nfw-rtr
    nfw-ext
    nfw-web
    nfw-dns
    nfw-data
    nfw-pc01
    nfw-pc02
)

# Pastikan script dijalankan sebagai root
if [[ $EUID -ne 0 ]]; then
    echo "Jalankan menggunakan sudo."
    exit 1
fi

# Hindari menimpa namespace yang sudah ada
for ns in "${NAMESPACES[@]}"; do
    if ip netns list | awk '{print $1}' | grep -Fxq "$ns"; then
        echo "Namespace $ns sudah ada. Setup dihentikan."
        exit 1
    fi
done

# Bersihkan namespace yang baru dibuat jika setup gagal
created=()

rollback() {
    rc=$?
    if (( rc != 0 )); then
        echo "Setup gagal. Membersihkan namespace baru..."
        for ns in "${created[@]}"; do
            ip netns del "$ns" || true
        done
    fi
}

trap rollback EXIT

# Membuat namespace
for ns in "${NAMESPACES[@]}"; do
    ip netns add "$ns"
    created+=("$ns")
    ip -n "$ns" link set lo up
done

# Membuat bridge di dalam namespace router
create_bridge() {
    local bridge="$1"
    local gateway="$2"

    ip -n "$ROUTER" link add "$bridge" type bridge
    ip -n "$ROUTER" addr add "$gateway" dev "$bridge"
    ip -n "$ROUTER" link set "$bridge" up
}

create_bridge br-int  10.10.0.1/24
create_bridge br-dmz  10.20.0.1/24
create_bridge br-data 10.30.0.1/24
create_bridge br-lan  10.40.0.1/24

# Menghubungkan host virtual ke bridge
connect_host() {
    local ns="$1"
    local port="$2"
    local bridge="$3"
    local address="$4"
    local gateway="$5"

    ip link add "$port" netns "$ROUTER" \
        type veth peer name eth0 netns "$ns"

    ip -n "$ROUTER" link set "$port" master "$bridge"
    ip -n "$ROUTER" link set "$port" up

    ip -n "$ns" addr add "$address" dev eth0
    ip -n "$ns" link set eth0 up
    ip -n "$ns" route add default via "$gateway"
}

connect_host nfw-ext  p-ext  br-int  10.10.0.10/24 10.10.0.1
connect_host nfw-web  p-web  br-dmz  10.20.0.10/24 10.20.0.1
connect_host nfw-dns  p-dns  br-dmz  10.20.0.53/24 10.20.0.1
connect_host nfw-data p-data br-data 10.30.0.10/24 10.30.0.1
connect_host nfw-pc01 p-pc01 br-lan  10.40.0.10/24 10.40.0.1
connect_host nfw-pc02 p-pc02 br-lan  10.40.0.11/24 10.40.0.1

# Aktifkan routing hanya di namespace router
ip netns exec "$ROUTER" sysctl -w net.ipv4.ip_forward=1

echo ""
echo "========================================"
echo "Network Flow Watch - Lab Topology Ready"
echo "========================================"

ip netns list

echo ""
echo "Router interfaces:"
ip -n "$ROUTER" -br addr

echo ""
echo "Router routing table:"
ip -n "$ROUTER" route
