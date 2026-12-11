#!/usr/bin/env python3
"""
Per-label FN breakdown for the CTU corpus used by oddnet.

Corpus path is hardcoded to the local copy used during development:
    C:/tmp/oddnet-corpus

Run from the repository root:
    PYTHONPATH=src python bench/fn_by_label.py
"""

from pathlib import Path
from collections import Counter
import sys
sys.path.insert(0, "src")

import csv
from oddnet.eval import read_labels, is_botnet, flow_key
from oddnet.flows import build_flows
from oddnet.capture import read_packets
from oddnet.detectors import Settings, analyze, _tcp_estab_repeat


CORPUS = Path("C:/tmp/oddnet-corpus")


def normalize_label(label):
    """Normalize label typos so reports don't shuffle between runs.

    The corpus contains a literal label ``flow=From-Botnet-V1-UDP-Establishedd``
    with a trailing ``d``. This normalizer folds that back into the canonical
    form so the two surface forms count as the same label.
    """
    text = label
    if hasattr(label, "label"):
        text = label.label
    if text.endswith("UDP-Establishedd"):
        return text[:-1]
    return text


def per_capture(pcap_name: str, packets=None, flows=None, settings=None):
    labels_path = CORPUS / "labels" / (pcap_name + ".netflow")
    if not labels_path.exists():
        return {}
    labels = read_labels(labels_path)
    positives = [l for l in labels if is_botnet(l.label)]
    exact = {flow_key(l.proto, l.src, l.sport, l.dst, l.dport) for l in positives}

    if packets is None:
        pcap_path = CORPUS / (pcap_name + ".pcap")
        if not pcap_path.exists():
            return {}
        packets = list(read_packets(str(pcap_path)))
        flows = build_flows(packets)
        settings = settings or Settings()

    analysis = analyze(packets, settings)
    for finding in _tcp_estab_repeat(packets, flows, settings):
        analysis.findings.append(finding)

    flagged = {
        (finding.src, finding.dst, finding.dport): finding
        for finding in analysis.findings
    }

    pcap_keys = {flow_key(f.proto, f.src, f.sport, f.dst, f.dport) for f in flows.values()}
    present_exact = exact & pcap_keys

    by_label_fn: Counter = Counter()
    by_label_tp: Counter = Counter()
    for fk in present_exact:
        label = next(
            l for l in positives
            if flow_key(l.proto, l.src, l.sport, l.dst, l.dport) == fk
        )
        f = next(
            f for f in flows.values()
            if flow_key(f.proto, f.src, f.sport, f.dst, f.dport) == fk
        )
        hit = (
            (f.src, f.dst, f.dport) in flagged
            or (f.dst, f.src, f.sport) in flagged
        )
        if hit:
            by_label_tp[normalize_label(label)] += 1
        else:
            by_label_fn[normalize_label(label)] += 1

    return by_label_fn, by_label_tp, flagged


def main():
    caps = ["ctu2", "ctu9", "ctu14", "ctu22", "ctu23"]
    fn_total: Counter = Counter()
    tp_total: Counter = Counter()
    fp_total: Counter = Counter()
    fp_per_detector_total: Counter = Counter()
    for cap in caps:
        pcap_path = CORPUS / (cap + ".pcap")
        if not pcap_path.exists():
            continue
        packets = list(read_packets(str(pcap_path)))
        flows = build_flows(packets)
        settings = Settings()
        fn, tp, flagged = per_capture(cap, packets, flows, settings)
        fn_total.update(fn)
        tp_total.update(tp)

        labels = read_labels(CORPUS / "labels" / (cap + ".netflow"))
        positives = [l for l in labels if is_botnet(l.label)]
        exact = {flow_key(l.proto, l.src, l.sport, l.dst, l.dport) for l in positives}
        for finding in flagged.values():
            k = (finding.src, finding.dst, finding.sport, finding.dport, finding.proto)
            revk = (finding.dst, finding.src, finding.dport, finding.sport, finding.proto)
            if k in exact or revk in exact:
                continue
            if finding.proto not in ("tcp", "udp"):
                continue
            if finding.sport == 0 or finding.dport == 0:
                continue
            if finding.src == finding.dst:
                continue
            fp_per_detector_total[finding.detector] += 1
            fp_total[finding.detector] += 1

    total_present = sum(fn_total.values()) + sum(tp_total.values())

    print("Per-label FN / TP (CTU corpus, with tcp-estab-repeat enabled)")
    print("=" * 80)
    print(f"{'Label':45s} {'FN':>8s} {'TP':>8s} {'Present':>8s}")
    print("-" * 80)
    for label in sorted(fn_total | tp_total):
        fn = fn_total.get(label, 0)
        tp = tp_total.get(label, 0)
        present = fn + tp
        print(f"{label:45s} {fn:8d} {tp:8d} {present:8d}")
    print("-" * 80)
    print(f"{'TOTAL':45s} {sum(fn_total.values()):8d} {sum(tp_total.values()):8d} {total_present:8d}")
    print()
    print("FP by detector (CTU corpus)")
    print("=" * 80)
    print(f"{'Detector':35s} {'FP':>8s}")
    print("-" * 80)
    for det, fp in fp_per_detector_total.most_common():
        print(f"{det:35s} {fp:8d}")
    print("-" * 80)
    print(f"{'TOTAL FP':35s} {sum(fp_per_detector_total.values()):8d}")
    print()
    print("Total FN:", sum(fn_total.values()))
    print("Total TP:", sum(tp_total.values()))
    print("Total FP:", sum(fp_total.values()))
    print()
    tp_denom = sum(tp_total.values()) + sum(fn_total.values())
    if tp_denom > 0:
        recall = sum(tp_total.values()) / tp_denom
        precision = sum(tp_total.values()) / (sum(tp_total.values()) + sum(fp_total.values()))
        print(f"Recall (TP / (TP+FN)): {recall:.4f}")
        print(f"Precision (TP / (TP+FP)): {precision:.4f}")
    else:
        print("Recall: n/a (TP+FN = 0)")
        print("Precision: n/a (TP+FP = 0)")


if __name__ == "__main__":
    main()
