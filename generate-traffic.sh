#!/usr/bin/env bash
set -euo pipefail

# Network Flow Watch - Kelompok 8
# Lab Traffic Generator
# Network & Sensor Engineer: Mahrinza

normal() {
    echo "[NORMAL] Generating HTTP and DNS traffic..."

    sudo ip netns exec nfw-pc01 curl \
        --noproxy '*' -fsS --max-time 5 \
        http://10.20.0.10/ >/dev/null

    sudo ip netns exec nfw-ext curl \
        --noproxy '*' -fsS --max-time 5 \
        http://10.20.0.10/ >/dev/null

    sudo ip netns exec nfw-pc01 dig \
        @10.20.0.53 web.nfw.test +short

    sudo ip netns exec nfw-pc02 dig \
        @10.20.0.53 db.nfw.test +short

    echo "[NORMAL] Generating Data Zone traffic..."
    "$(dirname "${BASH_SOURCE[0]}")/network/test-data-zone.sh"
}

malicious_ip() {
    echo "[POL-01] Simulated IOC contact..."

    sudo ip netns exec nfw-pc02 curl \
        --noproxy '*' -fsS --max-time 5 \
        http://10.10.0.66/
}

night_upload() {
    echo "[POL-02] Dummy upload test..."
    echo "Local time: $(TZ=Asia/Jakarta date)"
    echo "Night-time alert depends on detector policy."

    head -c 5242880 /dev/zero | \
    sudo ip netns exec nfw-pc01 curl \
        --noproxy '*' -fsS --max-time 30 \
        -H "Content-Type: application/octet-stream" \
        --data-binary @- \
        http://10.10.0.77/upload
}

beaconing() {
    echo "[POL-03] Periodic lab HTTP requests..."

    for i in $(seq 1 10); do
        echo "Heartbeat $i - $(date '+%H:%M:%S')"

        sudo ip netns exec nfw-pc01 curl \
            --noproxy '*' -fsS --max-time 3 \
            http://10.10.0.66/

        if [[ "$i" -lt 10 ]]; then
            sleep 5
        fi
    done
}

dns_smuggling() {
    echo "[POL-04] Synthetic DNS query test..."

    sudo ip netns exec nfw-pc01 dig \
        @10.20.0.53 \
        a9b3c7d2e8f4g6h1j5k9m2n8p4q7r3s6t1u5v9w2x8y4z7.nfw.test \
        A +time=2 +tries=1

    sudo ip netns exec nfw-pc02 dig \
        @10.20.0.53 \
        test-long-dns-label-for-anomaly-detection-validation.nfw.test \
        A +time=2 +tries=1
}

new_device() {
    echo "[POL-05] Unregistered device test..."

    local rc=0

    sudo ip netns exec nfw-rogue curl \
        --noproxy '*' --max-time 5 \
        http://10.20.0.10/ || rc=$?

    if [[ "$rc" -eq 28 ]]; then
        echo "Expected timeout: connection blocked."
    else
        echo "Unexpected curl result: $rc"
        return 1
    fi
}

sudo -n true

case "${1:-normal}" in
    normal)
        normal
        ;;
    malicious_ip)
        malicious_ip
        ;;
    night_upload)
        night_upload
        ;;
    beaconing)
        beaconing
        ;;
    dns_smuggling)
        dns_smuggling
        ;;
    new_device)
        new_device
        ;;
    all)
        normal
        malicious_ip
        night_upload
        beaconing
        dns_smuggling
        new_device
        ;;
    *)
        echo "Usage: $0 {normal|malicious_ip|night_upload|beaconing|dns_smuggling|new_device|all}"
        exit 1
        ;;
esac

echo ""
echo "Traffic generation completed."
