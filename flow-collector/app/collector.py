import os
import queue
import threading
import time
from typing import Any, Callable, Dict, List, Optional

from app.config import (
    BATCH_SIZE,
    FLUSH_INTERVAL_SEC,
    READ_FROM_BEGINNING,
    ZEEK_CONN_LOG,
    ZEEK_DNS_LOG,
)
from app.db import upsert_flows, wait_for_db
from app.parser import parse_zeek_conn_line, parse_zeek_dns_line


def _tail_worker(
    filepath: str,
    parser_fn: Callable[[str], Optional[Dict[str, Any]]],
    out_queue: queue.Queue,
    label: str,
) -> None:
    """Thread pembaca log Zeek real-time dengan deteksi log rotation & truncate."""
    print(f"[{label}] Menunggu file log di: {filepath} ...")
    while not os.path.exists(filepath):
        time.sleep(1.5)

    print(f"[{label}] Memantau log aktif: {filepath}")
    with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
        if not READ_FROM_BEGINNING:
            f.seek(0, os.SEEK_END)
        current_inode = os.fstat(f.fileno()).st_ino

        while True:
            line = f.readline()
            if line:
                parsed = parser_fn(line)
                if parsed:
                    out_queue.put(parsed)
            else:
                try:
                    st = os.stat(filepath)
                    if st.st_ino != current_inode or st.st_size < f.tell():
                        print(f"[{label}] Log rotation/truncate terdeteksi, membuka ulang...")
                        f.close()
                        f = open(filepath, "r", encoding="utf-8", errors="ignore")
                        current_inode = os.fstat(f.fileno()).st_ino
                except FileNotFoundError:
                    pass
                time.sleep(0.2)


def main() -> None:
    wait_for_db()
    print("[Flow Collector] Terhubung ke PostgreSQL.")

    event_queue: queue.Queue = queue.Queue(maxsize=20000)

    threads = [
        threading.Thread(
            target=_tail_worker,
            args=(ZEEK_CONN_LOG, parse_zeek_conn_line, event_queue, "Zeek-Conn"),
            daemon=True,
        ),
        threading.Thread(
            target=_tail_worker,
            args=(ZEEK_DNS_LOG, parse_zeek_dns_line, event_queue, "Zeek-DNS"),
            daemon=True,
        ),
    ]

    for t in threads:
        t.start()

    buffer: List[Dict[str, Any]] = []
    last_flush = time.time()

    while True:
        try:
            item = event_queue.get(timeout=0.5)
            buffer.append(item)
        except queue.Empty:
            pass

        now = time.time()
        if len(buffer) >= BATCH_SIZE or (buffer and (now - last_flush) >= FLUSH_INTERVAL_SEC):
            try:
                saved = upsert_flows(buffer)
                sample = buffer[-1]
                print(
                    f"[DB] Upsert {saved} flows | "
                    f"{sample['src_ip']} ({sample['src_zone']}) -> "
                    f"{sample['dst_ip']} ({sample['dst_zone']}) "
                    f"[{sample['proto']}/{sample.get('service') or '-'}] "
                    f"{sample['total_bytes']} B"
                )
                buffer.clear()
                last_flush = now
            except Exception as exc:
                print(f"[DB Error] Gagal menyimpan batch, mencoba ulang: {exc}")
                time.sleep(1.0)


if __name__ == "__main__":
    main()