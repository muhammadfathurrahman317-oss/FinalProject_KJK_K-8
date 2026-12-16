#!/usr/bin/env bash
set -euo pipefail

# Network Flow Watch - Kelompok 8
# Virtual SPAN / Port Mirroring
# Network & Sensor Engineer: Mahrinza

ROUTER="nfw-rtr"
MIRROR="nfw-mirror"
CAPTURE="nfw-cap"

PORTS=(
    p-ext
    p-web
    p-dns
    p-data
    p-pc01
    p-pc02
)

if [[ $EUID -ne 0 ]]; then
    echo "Jalankan menggunakan sudo."
    exit 1
fi

# Periksa interface sumber
for port in "${PORTS[@]}"; do
    ip -n "$ROUTER" link show "$port" >/dev/null
done

# Hindari duplikasi interface
if ip link show "$CAPTURE" &>/dev/null ||
   ip -n "$ROUTER" link show "$MIRROR" &>/dev/null; then
    echo "Mirror interface sudah ada."
    exit 1
fi

created_qdiscs=()
created_pair=0

rollback() {
    rc=$?
    if (( rc != 0 )); then
        echo "Setup mirror gagal. Melakukan rollback..."
        for port in "${created_qdiscs[@]}"; do
            ip netns exec "$ROUTER" tc qdisc del \
                dev "$port" clsact || true
        done
        if (( created_pair == 1 )); then
            ip link del "$CAPTURE" || true
        fi
    fi
}

trap rollback EXIT

# Buat pasangan interface untuk capture
ip link add "$CAPTURE" type veth \
    peer name "$MIRROR" netns "$ROUTER"

created_pair=1

# Aktifkan kedua interface
ip link set "$CAPTURE" up
ip link set "$CAPTURE" promisc on
ip -n "$ROUTER" link set "$MIRROR" up

# Mirror traffic ingress setiap host virtual
for port in "${PORTS[@]}"; do
    ip netns exec "$ROUTER" tc qdisc add \
        dev "$port" clsact

    created_qdiscs+=("$port")

    ip netns exec "$ROUTER" tc filter add \
        dev "$port" ingress protocol all \
        pref 100 matchall \
        action mirred egress mirror dev "$MIRROR"

    echo "Mirroring enabled: $port -> $MIRROR"
done

echo ""
echo "========================================"
echo "Network Flow Watch - Port Mirror Ready"
echo "========================================"

ip -br link show "$CAPTURE"
ip -n "$ROUTER" -br link show "$MIRROR"
