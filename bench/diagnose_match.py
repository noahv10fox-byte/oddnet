#!/usr/bin/env python
"""Compare the first labeled flows of CTU23 with the flows the pcap reader builds.

This script is the ground-truth check for the 5-tuple matching claim. It prints
two side-by-side columns (first 20 labeled flows, first 20 pcap flows) and then
counts matches under four strategies for the full label set:

a) strict 5-tuple: proto, src ip, src port, dst ip, dst port
b) host pair only: proto, src ip, dst ip (ports ignored)
c) dst ip + dst port inside a 60s window of the labeled start time
d) src ip + dst port, protocol ignored

It uses only the oddnet reader in the repo (read_packets + build_flows), so no
external pcap tool is required.

Run:
    PYTHONPATH=src python bench/diagnose_match.py
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Dict, List, Sequence, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from oddnet.capture import Packet, read_packets
from oddnet.eval import read_labels
from oddnet.flows import build_flows


def flow_5tuple(flow: Tuple) -> Tuple[str, str, int, str, int]:
    proto, src, sport, dst, dport = flow
    return (proto, src, sport, dst, dport)


def host_pair(flow: Tuple) -> Tuple[str, str, str]:
    proto, src, sport, dst, dport = flow
    return (proto, src, dst)


def first_labeled(label_rows: List, n: int = 20) -> List:
    rows = [r for r in label_rows if (r.label or "").lower().find("botnet") >= 0]
    return rows[:n]


def pcap_flows_first(packets: Sequence[Packet], n: int = 20) -> List[Tuple]:
    flows = build_flows(packets)
    # deterministic order: sort by first_seen, then by 5-tuple key text
    ordered = sorted(flows.items(), key=lambda kv: (kv[1].first_seen, str(kv[0])))
    return [k for k, _ in ordered[:n]]


def count_strict(label_rows: List, flows: Dict[Tuple, object]) -> int:
    matching = 0
    for r in label_rows:
        if not (r.label or "").lower().find("botnet") >= 0:
            continue
        key = (r.proto, r.src, r.sport, r.dst, r.dport)
        if key in flows:
            matching += 1
    return matching


def count_host_pair(label_rows: List, flows: Dict[Tuple, object]) -> int:
    flow_pairs = {host_pair(k) for k in flows}
    matching = 0
    for r in label_rows:
        if not (r.label or "").lower().find("botnet") >= 0:
            continue
        pair = (r.proto, r.src, r.dst)
        if pair in flow_pairs:
            matching += 1
    return matching


def count_dst_window(label_rows: List, packets: Sequence[Packet], window: float = 60.0) -> int:
    flows = build_flows(packets)
    # index flows by (dst, dport) and first_seen
    dst_index: Dict[Tuple[str, int], List[Tuple[float, Tuple]]] = {}
    for key, flow in flows.items():
        if flow.proto != "tcp":
            continue
        dst_index.setdefault((flow.dst, flow.dport), []).append((flow.first_seen, key))
    for v in dst_index.values():
        v.sort(key=lambda x: x[0])

    def has_flow_in_window(dst: str, dport: int, ts: float) -> bool:
        for fs, _ in dst_index.get((dst, dport), []):
            if abs(fs - ts) <= window:
                return True
        return False

    matching = 0
    for r in label_rows:
        if not (r.label or "").lower().find("botnet") >= 0:
            continue
        try:
            ts = float(r.ts or 0) if hasattr(r, "ts") else float("inf")
        except (ValueError, TypeError):
            ts = float("inf")
        if ts == float("inf"):
            continue
        if has_flow_in_window(r.dst, r.dport, ts):
            matching += 1
    return matching


def count_src_dst_port(label_rows: List, flows: Dict[Tuple, object]) -> int:
    flow_keys = {(k[1], k[4]) for k in flows if k[0] == "tcp"}
    matching = 0
    for r in label_rows:
        if not (r.label or "").lower().find("botnet") >= 0:
            continue
        if (r.src, r.dport) in flow_keys:
            matching += 1
    return matching


def main() -> int:
    label_path = Path("C:/tmp/oddnet-corpus/labels/ctu23.netflow")
    pcap_path = Path("C:/tmp/oddnet-corpus/ctu23.pcap")

    print("label_path = %s" % label_path)
    print("pcap_path  = %s" % pcap_path)
    print()

    label_rows = read_labels(label_path)
    packets = list(read_packets(str(pcap_path)))
    flows = build_flows(packets)

    print("label rows total        = %d" % len(label_rows))
    print(
        "botnet label rows       = %d"
        % sum(1 for r in label_rows if (r.label or "").lower().find("botnet") >= 0)
    )
    print("pcap packets            = %d" % len(packets))
    print("pcap flows              = %d" % len(flows))
    print()

    print("=== first 20 botnet label rows (proto, src, sport, dst, dport) ===")
    labels = first_labeled(label_rows, 20)
    for i, r in enumerate(labels, 1):
        print(
            "%2d %-6s %-16s %6d -> %-16s %6d  %s"
            % (i, r.proto, r.src, r.sport, r.dst, r.dport, (r.label or "")[:40])
        )
    print()

    print("=== first 20 pcap flows (proto, src, sport, dst, dport) ===")
    pcap_flows = pcap_flows_first(packets, 20)
    for i, key in enumerate(pcap_flows, 1):
        proto, src, sport, dst, dport = key
        print("%2d %-6s %-16s %6s -> %-16s %6s" % (i, proto, src, str(sport), dst, str(dport)))
    print()

    total_botnet = sum(1 for r in label_rows if (r.label or "").lower().find("botnet") >= 0)
    print("total botnet label rows = %d" % total_botnet)
    print()

    print("=== match counts over all botnet labels ===")
    print("a) strict 5-tuple            : %d" % count_strict(label_rows, flows))
    print("b) host pair only            : %d" % count_host_pair(label_rows, flows))
    print("c) dst ip+port, 60s window  : %d" % count_dst_window(label_rows, packets, window=60.0))
    print("d) src ip+dst port (no proto): %d" % count_src_dst_port(label_rows, flows))
    print()

    # show one concrete pair that differs most: first botnet label vs first pcap flow
    if labels and pcap_flows:
        r = labels[0]
        proto, src, sport, dst, dport = pcap_flows[0]
        print("=== concrete pair for visual check ===")
        print(
            "LABEL row: proto=%-6s src=%-16s sport=%-6s dst=%-16s dport=%-6s  label=%s"
            % (r.proto, r.src, str(r.sport), r.dst, str(r.dport), (r.label or "")[:40])
        )
        print(
            "PCAP flow: proto=%-6s src=%-16s sport=%-6s dst=%-16s dport=%-6s"
            % (str(proto), str(src), str(sport), str(dst), str(dport))
        )
        print()
        print("field-by-field diff:")
        fields = [
            ("proto", str(r.proto), str(proto)),
            ("src", r.src, src),
            ("sport", r.sport, sport),
            ("dst", r.dst, dst),
            ("dport", r.dport, dport),
        ]
        for name, lv, pv in fields:
            same = lv == pv
            print("  %-7s label=%r pcap=%r %s" % (name, lv, pv, "OK" if same else "DIFFER"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
