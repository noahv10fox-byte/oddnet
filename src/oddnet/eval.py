"""Flow-level evaluation against a labeled corpus.

A corpus is a directory with a manifest and its captures:

    {
      "captures": [
        {"name": "ctu2", "family": "Neris",
         "pcap": "ctu2.pcap", "labels": "labels/ctu2.netflow"}
      ]
    }

The label files are CTU Argus exports (``.netflow`` tab-separated or
``.binetflow`` comma-separated). A flow counts as malicious when its Label
column contains "botnet".
"""

from __future__ import annotations

import csv
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from .capture import Packet, read_packets
from .config import settings_for
from .detectors import Settings, analyze, beacon_candidates
from .flows import build_flows

# Detectors that can claim a labeled flow in the recall measurement.
RECALL_DETECTORS = ("beacon", "tcp-estab-repeat", "tcp-attempt-repeat")


@dataclass
class LabelFlow:
    proto: str
    src: str
    sport: int
    dst: str
    dport: int
    label: str
    packets: int = 0
    bytes: int = 0


def _split(line: str) -> List[str]:
    return next(csv.reader([line], delimiter="," if "," in line else "\t"))


def read_labels(path: Path) -> List[LabelFlow]:
    rows: List[LabelFlow] = []
    header: Optional[List[str]] = None
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not raw.strip():
            continue
        fields = [field.strip() for field in _split(raw)]
        if header is None:
            header = fields
            continue
        if len(fields) < len(header):
            continue
        record = dict(zip(header, fields))
        try:
            proto = str(record.get("Proto", ""))
            src = str(record.get("SrcAddr", ""))
            sport = int(float(record.get("Sport") or 0))
            dst = str(record.get("DstAddr", ""))
            dport = int(float(record.get("Dport") or 0))
            label = str(record.get("Label", ""))
            packets = int(float(record.get("TotPkts") or 0))
            bytes_ = int(float(record.get("TotBytes") or 0))
            rows.append(
                LabelFlow(
                    proto=proto.strip().lower(),
                    src=src.strip(),
                    sport=sport,
                    dst=dst.strip(),
                    dport=dport,
                    label=normalize_label(label),
                    packets=packets,
                    bytes=bytes_,
                )
            )
        except (ValueError, TypeError):
            continue
    return rows


def normalize_label(label: str) -> str:
    """Fold known label typos to one canonical text.

    The CTU export contains ``flow=From-Botnet-V1-UDP-Establishedd`` with a
    stray trailing ``d``. Both forms name the same label, so reports must
    count them together.
    """
    text = label.strip()
    if text.endswith("UDP-Establishedd"):
        return text[:-1]
    return text


def is_botnet(label: str) -> bool:
    return "botnet" in label.lower()


def flow_key(
    proto: str, src: str, sport: int, dst: str, dport: int
) -> Tuple[str, Tuple[str, int], Tuple[str, int]]:
    """Direction-free key, so a label and a capture flow always compare."""
    left = (src, sport)
    right = (dst, dport)
    if right < left:
        left, right = right, left
    return (proto.lower(), left, right)


def beacon_group(
    proto: str, src: str, sport: int, dst: str, dport: int
) -> Tuple[str, Tuple[str, int], Tuple[str, int]]:
    return flow_key(proto, src, sport, dst, dport)


def _capture_metrics(packets: Sequence[Packet], labels: Sequence[LabelFlow], settings: Settings) -> dict:
    flows = build_flows(packets)
    analysis = analyze(packets, settings)
    positives = [label for label in labels if is_botnet(label.label)]
    exact = {flow_key(label.proto, label.src, label.sport, label.dst, label.dport) for label in positives}
    present: Dict[tuple, LabelFlow] = {}
    for key, flow in flows.items():
        fk = flow_key(flow.proto, flow.src, flow.sport, flow.dst, flow.dport)
        if fk in exact:
            present[key] = next(
                label
                for label in positives
                if flow_key(label.proto, label.src, label.sport, label.dst, label.dport) == fk
            )
    use_pairs = not present and bool(exact)
    if use_pairs:
        pairs = {frozenset((label.src, label.dst)) for label in positives}
        for key, flow in flows.items():
            if key in present:
                continue
            if frozenset((flow.src, flow.dst)) in pairs:
                present[key] = LabelFlow(flow.proto, flow.src, flow.sport, flow.dst, flow.dport, "botnet")

    candidates = beacon_candidates(packets, settings)
    by_group = {(item["src"], item["dst"], item["dport"]): item for item in candidates}
    flagged = {
        (finding.src, finding.dst, finding.dport): finding
        for finding in analysis.findings
        if finding.detector in RECALL_DETECTORS
    }

    counts: Dict[tuple, int] = {}
    for label in positives:
        group = (label.src, label.dst, label.dport)
        counts[group] = counts.get(group, 0) + 1
    c2_groups = {group for group, count in counts.items() if count >= 10}
    c2_pairs = {frozenset((group[0], group[1])) for group in c2_groups}

    label_groups = {(label.src, label.dst, label.dport) for label in positives}

    rows = []
    true_positive = 0
    positive_flows = 0
    c2_flows = 0
    c2_hits = 0
    labeled_verifiable = 0
    unverifiable_groups = 0
    hit_groups = set()
    by_label: Dict[str, dict] = {}
    unique_seen: Dict[tuple, bool] = {}
    unique_present = 0
    unique_tp = 0
    for key, label in present.items():
        flow = flows[key]
        if flow.proto != "tcp":
            continue
        positive_flows += 1
        group = (flow.src, flow.dst, flow.dport)
        reverse = (flow.dst, flow.src, flow.sport)
        hit = group in flagged or reverse in flagged
        fk = flow_key(flow.proto, flow.src, flow.sport, flow.dst, flow.dport)
        previous = unique_seen.get(fk)
        if previous is None:
            unique_present += 1
            unique_seen[fk] = hit
            if hit:
                unique_tp += 1
        elif hit and not previous:
            unique_seen[fk] = True
            unique_tp += 1
        stats = by_label.setdefault(label.label, {"present": 0, "tp": 0, "fn": 0})
        stats["present"] += 1
        if hit:
            true_positive += 1
            hit_groups.add(group if group in flagged else reverse)
            stats["tp"] += 1
        else:
            stats["fn"] += 1
        is_c2 = frozenset((flow.src, flow.dst)) in c2_pairs
        if is_c2:
            c2_flows += 1
            c2_hits += int(hit)
        candidate = by_group.get(group) or by_group.get(reverse) or {}
        rows.append(
            {
                "src": flow.src,
                "dst": flow.dst,
                "sport": flow.sport,
                "dport": flow.dport,
                "proto": flow.proto,
                "c2": is_c2,
                "connections": candidate.get("connections", 0),
                "mean_interval": round(candidate.get("mean_interval", 0.0), 1),
                "cv": round(candidate.get("cv", 0.0), 2),
                "duration": round(flow.last_seen - flow.first_seen, 1),
                "bytes": flow.bytes,
                "flagged": hit,
                "reasons": candidate.get("reasons", ["no_syn"]),
            }
        )

    # Only labeled flows whose group matches a label group are verifiable.
    # A group can be verifiable from more than one label row; count groups, not rows.
    present_groups = {
        (flows[k].src, flows[k].dst, flows[k].dport) for k in present if flows[k].proto == "tcp"
    }
    unverifiable_groups = len(present_groups - label_groups)
    group_tp = len(hit_groups)
    flow_keys_present = {flow_key(f.proto, f.src, f.sport, f.dst, f.dport) for f in flows.values()}
    matched_by = "flow" if flow_keys_present & exact else ("host_pair" if use_pairs else "none")
    # Recall is computed in the unit of present labeled flows:
    # a TP is a present labeled flow that the detector flags, and the denominator
    # is the number of present labeled flows. This keeps recall between 0 and 1.
    labeled_verifiable = positive_flows
    return {
        "packets": len(packets),
        "labeled_present": positive_flows,
        "labeled_total": len(positives),
        "labeled_verifiable": labeled_verifiable,
        "unverifiable_groups": unverifiable_groups,
        "matched_by": matched_by,
        "tp": true_positive,
        "c2_present": c2_flows,
        "c2_tp": c2_hits,
        "fp": len(flagged) - group_tp,
        "flagged": len(flagged),
        "unique_present": unique_present,
        "unique_tp": unique_tp,
        "unique_fn": unique_present - unique_tp,
        "by_label": by_label,
        "rows": rows,
        "recall_present": bool(flagged),
        "dns_tunnel": any(f.detector == "dns-tunnel" for f in analysis.findings),
        "findings": analysis,
    }


def _ratio(top: int, bottom: int) -> float:
    return top / bottom if bottom else 0.0


def evaluate_corpus(corpus: Path, profile: str) -> dict:
    manifest_path = corpus / "manifest.json"
    if manifest_path.exists():
        entries = json.loads(manifest_path.read_text(encoding="utf-8"))["captures"]
    else:
        entries = [{"name": path.stem, "pcap": path.name} for path in sorted(corpus.glob("*.pcap"))]
    settings = settings_for(profile)
    results = []
    for entry in entries:
        pcap = corpus / entry["pcap"]
        if not pcap.exists():
            continue
        labels: List[LabelFlow] = []
        if entry.get("labels"):
            label_path = corpus / entry["labels"]
            if label_path.exists():
                labels = read_labels(label_path)
        metrics = _capture_metrics(list(read_packets(str(pcap))), labels, settings)
        metrics.update(name=entry["name"], family=entry.get("family", ""), kind=entry.get("kind", ""))
        results.append(metrics)

        totals = {
            "tp": sum(item["tp"] for item in results),
            "fp": sum(item["fp"] for item in results),
            "labeled_present": sum(item["labeled_present"] for item in results),
            "labeled_total": sum(item["labeled_total"] for item in results),
            "unverifiable_groups": sum(item.get("unverifiable_groups", 0) for item in results),
            "labeled_verifiable": sum(item.get("labeled_verifiable", 0) for item in results),
        }
    totals["fn"] = totals["labeled_present"] - totals["tp"]
    totals["labeled_verifiable"] = totals["labeled_present"]
    totals["recall"] = _ratio(totals["tp"], totals["labeled_verifiable"])
    by_label: Dict[str, dict] = {}
    for item in results:
        for label, stats in item.get("by_label", {}).items():
            merged = by_label.setdefault(label, {"present": 0, "tp": 0, "fn": 0})
            for field in ("present", "tp", "fn"):
                merged[field] += stats.get(field, 0)
    totals["by_label"] = by_label
    totals["unique_present"] = sum(item["unique_present"] for item in results)
    totals["unique_tp"] = sum(item["unique_tp"] for item in results)
    totals["unique_fn"] = totals["unique_present"] - totals["unique_tp"]
    totals["unique_recall"] = _ratio(totals["unique_tp"], totals["unique_present"])
    totals["c2_present"] = sum(item["c2_present"] for item in results)
    totals["c2_tp"] = sum(item["c2_tp"] for item in results)
    totals["c2_recall"] = _ratio(totals["c2_tp"], totals["c2_present"])
    totals["precision"] = _ratio(totals["tp"], totals["tp"] + totals["fp"])
    dns = [item for item in results if item["kind"] == "dns-tunnel"]
    dns_hits = sum(1 for item in dns if item["dns_tunnel"])
    return {
        "profile": profile,
        "captures": results,
        "totals": totals,
        "dns_tunnel": {"hits": dns_hits, "total": len(dns)},
    }


def _score_row(item: dict) -> dict:
    return {
        "src": item["src"],
        "dst": item["dst"],
        "dport": item["dport"],
        "connections": item["connections"],
        "mean_interval": item["mean_interval"],
        "cv": item["cv"],
        "duration": item["duration"],
        "bytes": item["bytes"],
        "flagged": item["flagged"],
        "reasons": item["reasons"],
    }


def tune_thresholds(corpus: Path, profile: str = "balanced") -> List[dict]:
    """Sweep event and CV thresholds and report flow-level recall and FP.

    Metrics are computed once per capture; only the pass/fail test depends on
    the thresholds, so the sweep is cheap even with large pcaps.
    """
    base = settings_for(profile)
    prepared: List[dict] = []
    entries = json.loads((corpus / "manifest.json").read_text(encoding="utf-8"))["captures"]
    for entry in entries:
        pcap = corpus / entry["pcap"]
        if not pcap.exists():
            continue
        packets = list(read_packets(str(pcap)))
        labels = read_labels(corpus / entry["labels"]) if entry.get("labels") else []
        flows = build_flows(packets)
        positives = [label for label in labels if is_botnet(label.label)]
        counts: Dict[tuple, int] = {}
        for label in positives:
            group = (label.src, label.dst, label.dport)
            counts[group] = counts.get(group, 0) + 1
        c2_pairs = {frozenset((group[0], group[1])) for group, count in counts.items() if count >= 10}
        positive_groups = set()
        for key, flow in flows.items():
            if flow.proto != "tcp":
                continue
            if frozenset((flow.src, flow.dst)) in c2_pairs:
                positive_groups.add((flow.src, flow.dst, flow.dport))
        candidates = {
            (item["src"], item["dst"], item["dport"]): item for item in beacon_candidates(packets, base)
        }
        prepared.append({"positives": positive_groups, "candidates": candidates})

    rows = []
    for events in (3, 4, 5, 6, 8, 10, 12):
        for cv in (0.1, 0.2, 0.3, 0.5, 0.8):
            for interval in (0.5, 1.0, 2.0, 5.0):
                tp = fp = present = 0
                for item in prepared:
                    present += len(item["positives"])
                    passing = {
                        group
                        for group, candidate in item["candidates"].items()
                        if candidate["connections"] >= events
                        and candidate["mean_interval"] >= interval
                        and candidate["cv"] <= cv
                    }
                    tp += len(passing & item["positives"])
                    fp += len(passing - item["positives"])
                recall = _ratio(tp, present)
                precision = _ratio(tp, tp + fp)
                f1 = 2 * recall * precision / (recall + precision) if recall + precision else 0.0
                rows.append(
                    {
                        "events": events,
                        "cv": cv,
                        "interval": interval,
                        "tp": tp,
                        "fp": fp,
                        "fn": present - tp,
                        "recall": recall,
                        "precision": precision,
                        "f1": f1,
                    }
                )
    return rows


def format_eval(result: dict) -> str:
    totals = result["totals"]
    lines = [
        "profile: %s" % result["profile"],
        "%-14s %4s %4s %4s %8s %8s %9s" % ("detector", "tp", "fp", "fn", "recall", "c2rec", "precision"),
        "%-14s %4d %4d %4d %7.0f%% %7.0f%% %8.0f%%"
        % (
            "combined",
            totals["tp"],
            totals["fp"],
            totals["fn"],
            100 * totals["recall"],
            100 * totals["c2_recall"],
            100 * totals["precision"],
        ),
    ]
    if result["dns_tunnel"]["total"]:
        hit = result["dns_tunnel"]["hits"]
        total = result["dns_tunnel"]["total"]
        lines.append(
            "%-14s %4d %4s %4d %7.0f%% %8s" % ("dns-tunnel", hit, "-", total - hit, 100 * hit / total, "-")
        )
    lines.append("")
    lines.append(
        "%-12s %-10s %6s %6s %6s %5s %5s %6s"
        % ("capture", "family", "labeled", "tp", "fp", "rec", "prec", "recall")
    )
    for item in result["captures"]:
        lines.append(
            "%-12s %-10s %6d %6d %6d %5.0f%% %5.0f%% %6s"
            % (
                item["name"],
                item["family"] or "-",
                item["labeled_present"],
                item["tp"],
                item["fp"],
                100 * _ratio(item["tp"], item["labeled_verifiable"]),
                100 * _ratio(item["tp"], item["tp"] + item["fp"]),
                "yes" if item["recall_present"] else "no",
            )
        )
    lines.append("")
    lines.append("5-tuple unit (both directions of a connection counted once)")
    lines.append("%-12s %6s %6s %6s %5s" % ("capture", "present", "tp", "fn", "rec"))
    for item in result["captures"]:
        lines.append(
            "%-12s %6d %6d %6d %4.0f%%"
            % (
                item["name"],
                item["unique_present"],
                item["unique_tp"],
                item["unique_fn"],
                100 * _ratio(item["unique_tp"], item["unique_present"]),
            )
        )
    lines.append(
        "%-12s %6d %6d %6d %4.0f%%"
        % (
            "total",
            totals["unique_present"],
            totals["unique_tp"],
            totals["unique_fn"],
            100 * totals["unique_recall"],
        )
    )
    by_label = totals.get("by_label") or {}
    if by_label:
        lines.append("")
        lines.append("%-50s %6s %6s %6s" % ("label", "present", "tp", "fn"))
        for label in sorted(by_label, key=lambda name: (-by_label[name]["present"], name)):
            stats = by_label[label]
            lines.append("%-50s %6d %6d %6d" % (label, stats["present"], stats["tp"], stats["fn"]))
        lines.append("%-50s %6d %6d %6d" % ("total", totals["labeled_present"], totals["tp"], totals["fn"]))
    return "\n".join(lines)


def format_tuning(rows: Iterable[dict]) -> str:
    lines = ["  events   cv  min_s   tp   fp   fn  recall  precision     f1"]
    for row in rows:
        lines.append(
            "%7d %4.1f %6.1f %4d %4d %4d %6.0f%% %9.0f%% %5.2f"
            % (
                row["events"],
                row["cv"],
                row["interval"],
                row["tp"],
                row["fp"],
                row["fn"],
                100 * row["recall"],
                100 * row["precision"],
                row["f1"],
            )
        )
    return "\n".join(lines)
