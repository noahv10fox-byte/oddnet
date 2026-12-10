"""Generate a large pcapng and measure streaming memory.

    python bench/large.py generate /c/tmp/large.pcapng
    python bench/large.py measure /c/tmp/large.pcapng

The generated file holds many short TCP flows with 1400-byte payloads, so the
analyzer sees more flows than the LRU budget and must evict.
"""

from __future__ import annotations

import argparse
import os
import struct
import sys
import tempfile
import time
import tracemalloc

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from oddnet.capture import read_packets  # noqa: E402
from oddnet.detectors import Settings  # noqa: E402
from oddnet.engine import StreamingAnalyzer  # noqa: E402
from oddnet.samples import frame, ipv4, tcp  # noqa: E402

PAYLOAD = b"GET /" + b"a" * 1392 + b" HTTP/1.1\r\n"
FLOWS = 700_000
BUDGET_MB = 64


def _block(block_type: int, body: bytes) -> bytes:
    padding = b"\x00" * (-len(body) % 4)
    total = 12 + len(body) + len(padding)
    return struct.pack("<II", block_type, total) + body + padding + struct.pack("<I", total)


def generate(path: str, flows: int = FLOWS) -> int:
    with open(path, "wb") as handle:
        handle.write(_block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)))
        handle.write(_block(0x00000001, struct.pack("<HHI", 1, 0, 65535)))
        written = 0
        base = 1_700_000_000.0
        for index in range(flows):
            src = "10.%d.%d.%d" % (8 + index // 65536 % 8, index // 256 % 256, index % 256)
            sport = 40000 + index % 20000
            seq = 1000
            packets = [
                (0.000, tcp(sport, 80, 0x02, b"", seq=seq - 1)),
                (0.010, tcp(sport, 80, 0x18, PAYLOAD, seq=seq)),
                (0.020, tcp(sport, 80, 0x11, b"", seq=seq + len(PAYLOAD))),
            ]
            for offset, body in packets:
                raw = frame(ipv4(src, "198.51.100.7", 6, body))
                stamp = int((base + index * 0.1 + offset) * 1_000_000)
                body_block = (
                    struct.pack("<IIIII", 0, stamp >> 32, stamp & 0xFFFFFFFF, len(raw), len(raw)) + raw
                )
                block = _block(0x00000006, body_block)
                handle.write(block)
                written += len(block)
    return written


def measure(path: str, max_flows: int = 500) -> None:
    size = os.path.getsize(path)
    tracemalloc.start()
    start = time.perf_counter()
    analyzer = StreamingAnalyzer(Settings(), max_flows=max_flows)
    packets = 0
    for packet in read_packets(path):
        analyzer.feed(packet)
        packets += 1
    findings = analyzer.finish()
    elapsed = time.perf_counter() - start
    _current, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    peak_mb = peak / 1024 / 1024
    print(
        "file_bytes=%d packets=%d flows=%d evicted=%d findings=%d"
        % (size, packets, analyzer.flow_count, analyzer.evicted, len(findings))
    )
    print(
        "seconds=%.1f rate_mb_s=%.1f peak_mb=%.1f budget_mb=%d"
        % (elapsed, size / 1024 / 1024 / elapsed, peak_mb, BUDGET_MB)
    )
    if peak_mb > BUDGET_MB:
        raise SystemExit("memory budget exceeded: %.1f MB > %d MB" % (peak_mb, BUDGET_MB))


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["generate", "measure"])
    parser.add_argument("path", nargs="?")
    parser.add_argument("--flows", type=int, default=FLOWS)
    args = parser.parse_args()
    path = args.path or os.path.join(tempfile.gettempdir(), "oddnet-large.pcapng")
    if args.action == "generate":
        started = time.perf_counter()
        total = generate(path, args.flows)
        print("wrote %s: %.2f GB in %.1f s" % (path, total / 1024**3, time.perf_counter() - started))
    else:
        measure(path)


if __name__ == "__main__":
    main()
