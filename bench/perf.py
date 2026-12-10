"""Measure throughput and memory on a synthetic capture.

    python bench/perf.py --packets 100000

The capture is written to a temporary file, then read and analyzed. The script
reports read time, analysis time, MB/s and the peak Python allocation.
"""

from __future__ import annotations

import argparse
import os
import sys
import tempfile
import time
import tracemalloc

from oddnet.capture import read_packets
from oddnet.detectors import Settings, analyze
from oddnet.samples import dns_query, frame, ipv4, pcap_bytes, tcp, udp

HOSTS = ["10.0.%d.%d" % (index // 200, index % 200 + 1) for index in range(2000)]


def build_records(count: int):
    records = []
    start = 1700000000.0
    for index in range(count):
        moment = start + index * 0.001
        host = HOSTS[index % len(HOSTS)]
        peer = "198.51.100.%d" % (index % 200 + 1)
        choice = index % 10
        if choice < 4:
            payload = frame(ipv4(host, peer, 6, tcp(40000 + index % 1000, 443, 0x02)))
        elif choice < 7:
            name = "host%d.example.com" % (index % 500)
            payload = frame(ipv4(host, "10.0.0.53", 17, udp(50000 + index % 1000, 53, dns_query(name))))
        elif choice < 9:
            payload = frame(
                ipv4(host, peer, 6, tcp(40000 + index % 1000, 80, 0x18, b"GET / HTTP/1.1\r\n\r\n"))
            )
        else:
            payload = frame(ipv4(host, peer, 6, tcp(40000 + index % 1000, 80, 0x18, b"x" * 1200)))
        records.append((moment, payload))
    return records


def main() -> int:
    parser = argparse.ArgumentParser(description="Measure oddnet throughput and memory.")
    parser.add_argument("--packets", type=int, default=100_000, help="packets to generate")
    parser.add_argument("--keep", metavar="PATH", help="write the capture here and keep it")
    args = parser.parse_args()

    records = build_records(max(1, args.packets))
    blob = pcap_bytes(records)
    if args.keep:
        with open(args.keep, "wb") as handle:
            handle.write(blob)
        path = args.keep
        temporary = None
    else:
        handle = tempfile.NamedTemporaryFile(suffix=".pcap", delete=False)
        handle.write(blob)
        handle.close()
        path = handle.name
        temporary = handle.name

    size = os.path.getsize(path)
    try:
        read_start = time.perf_counter()
        packets = list(read_packets(path))
        read_seconds = time.perf_counter() - read_start

        tracemalloc.start()
        analyze_start = time.perf_counter()
        result = analyze(packets, Settings())
        analyze_seconds = time.perf_counter() - analyze_start
        _current, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
    finally:
        if temporary:
            os.unlink(temporary)

    total = read_seconds + analyze_seconds
    mb = size / (1024 * 1024)
    print("capture:        %.1f MB, %d packets, %d flows" % (mb, len(packets), len(result.flows)))
    print("read:           %.2f s" % read_seconds)
    print("analyze:        %.2f s" % analyze_seconds)
    print("throughput:     %.1f MB/s" % (mb / total if total else 0.0))
    print("peak memory:    %.1f MB (python allocations)" % (peak / (1024 * 1024)))
    print("findings:       %d" % len(result.findings))
    return 0


if __name__ == "__main__":
    sys.exit(main())
