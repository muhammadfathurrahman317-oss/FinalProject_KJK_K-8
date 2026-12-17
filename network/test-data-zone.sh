#!/usr/bin/env bash
set -euo pipefail

# Network Flow Watch - Kelompok 8
# Data Zone PostgreSQL protocol simulation

coproc DATA {
    sudo -n ip netns exec nfw-data runuser -u nobody -- python3 -I - <<'PY'
import socket, struct

with socket.create_server(("10.30.0.10", 5432)) as server:
    server.settimeout(10)
    print("READY", flush=True)

    conn, peer = server.accept()

    with conn:
        conn.settimeout(3)

        with conn.makefile("rb") as stream:
            if stream.read(8) != struct.pack("!II", 8, 80877103):
                raise SystemExit("Invalid SSLRequest")

        conn.sendall(b"N")
PY
}

pid=$DATA_PID

read -r ready <&"${DATA[0]}"
[[ "$ready" == READY ]]

sudo -n ip netns exec nfw-pc01 runuser -u nobody -- python3 -I - <<'PY'
import socket, struct

with socket.create_connection(("10.30.0.10", 5432), timeout=3) as conn:
    conn.sendall(struct.pack("!II", 8, 80877103))

    if conn.recv(1) != b"N":
        raise SystemExit("Unexpected response")
PY

wait "$pid"

echo "OK - PC01 -> Data Zone TCP/5432 (simulasi SSLRequest)"
