"""Console, JSON and Markdown reports."""

from __future__ import annotations

import html
import ipaddress
import json
from collections import Counter
from datetime import datetime, timezone
from typing import Any, List, Optional

from . import __version__
from .detectors import Analysis, Finding
from .flows import Flow, is_internal


def _utc(ts: float) -> str:
    if not ts:
        return "-"
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")


def summary_line(analysis: Analysis) -> str:
    counts = {"high": 0, "medium": 0, "low": 0}
    for finding in analysis.findings:
        counts[finding.confidence] += 1
    text = (
        "packets: %d  flows: %d  data: %.1f KB  window: %s -> %s\n"
        "findings: %d (high %d, medium %d, low %d)"
        % (
            len(analysis.packets),
            analysis.n_flows,
            analysis.total_bytes / 1024.0,
            _utc(analysis.first_seen),
            _utc(analysis.last_seen),
            len(analysis.findings),
            counts["high"],
            counts["medium"],
            counts["low"],
        )
    )
    if analysis.baseline_hosts:
        text += "\nbaseline: %d hosts" % analysis.baseline_hosts
    return text


def _evidence(finding: Finding, limit: int = 64) -> str:
    parts = []
    for key, value in finding.evidence.items():
        if isinstance(value, (list, tuple)):
            text = "/".join(str(item) for item in value)
        else:
            text = str(value)
        parts.append("%s=%s" % (key, text))
        if len(parts) == 3:
            break
    text = ", ".join(parts)
    return text if len(text) <= limit else text[: limit - 3] + "..."


def format_table(analysis: Analysis, top: Optional[int] = None) -> str:
    findings = analysis.findings[:top] if top else analysis.findings
    if not findings:
        return "No findings above the score threshold."
    headers = ["SCORE", "CONF", "DETECTOR", "FLOW", "EVIDENCE"]
    rows: List[List[str]] = []
    for finding in findings:
        flow = "%s -> %s" % (finding.src, finding.dst)
        if finding.dport:
            flow += ":%d" % finding.dport
        rows.append(
            [
                str(finding.score),
                finding.confidence,
                finding.detector,
                flow,
                _evidence(finding),
            ]
        )
    widths = [len(header) for header in headers]
    for row in rows:
        for index, cell in enumerate(row):
            widths[index] = max(widths[index], len(cell))
    widths[3] = min(widths[3], 46)
    lines = ["  ".join(headers[index].ljust(widths[index]) for index in range(len(headers)))]
    lines.append("  ".join("-" * width for width in widths))
    for row in rows:
        cells = [row[index][: widths[index]] for index in range(len(headers))]
        lines.append("  ".join(cells[index].ljust(widths[index]) for index in range(len(headers))))
    if top and len(analysis.findings) > top:
        lines.append("")
        lines.append("showing %d of %d findings" % (top, len(analysis.findings)))
    return "\n".join(lines)


def is_valid_address(address: object) -> bool:
    """Return True when *address* is a valid IP address."""
    if not isinstance(address, str) or not address:
        return False
    try:
        ipaddress.ip_address(address)
    except ValueError:
        return False
    return True


def is_valid_port(port: object) -> bool:
    """Return True when *port* is an integer in the valid TCP/UDP range."""
    if isinstance(port, bool) or not isinstance(port, int):
        return False
    return 0 <= port <= 65535


def _record_value(record: object, keys: tuple[str, ...], default: object = None) -> object:
    if isinstance(record, dict):
        for key in keys:
            if key in record and record[key] is not None:
                return record[key]
        return default
    if isinstance(record, (list, tuple)):
        # Positional: (host, port, proto, bytes, packets, flows)
        position = {
            "host": 0,
            "address": 0,
            "ip": 0,
            "destination": 0,
            "dst": 0,
            "port": 1,
            "proto": 2,
            "protocol": 2,
            "bytes": 3,
            "size": 3,
            "length": 3,
            "packets": 4,
            "count": 4,
            "flows": 5,
        }
        for key in keys:
            if key in position:
                idx = position[key]
                if idx < len(record):
                    return record[idx]
    return default


def summarize_ports(records: object) -> list[dict]:
    """Normalize and aggregate port records.

    Each record may be a mapping with ``host``/``address``/``ip``,
    ``port``, ``proto``/``protocol``, ``bytes``, ``packets`` and ``flows``
    keys, or a tuple ``(host, port)`` / ``(host, port, proto)`` /
    ``(host, port, proto, bytes, packets, flows)``.  Empty captures, a single
    packet, malformed addresses and out-of-range ports are handled: invalid
    records are skipped.
    """
    buckets: dict[tuple[str, int, str], dict] = {}
    if records is None:
        records = []
    if isinstance(records, (str, int, float, bool, dict, tuple, list)):
        if not isinstance(records, list):
            records = [records]
    if not isinstance(records, list):
        return []
    for record in records:
        host = _record_value(record, ("host", "address", "ip", "destination", "dst"), "")
        port = _record_value(record, ("port",), None)
        proto = _record_value(record, ("proto", "protocol"), "")
        byte_count = _record_value(record, ("bytes", "size", "length"), 0)
        packet_count = _record_value(record, ("packets", "count"), 1)
        flow_count = _record_value(record, ("flows",), 0)

        if host not in ("", None) and not is_valid_address(host):
            continue
        if not is_valid_port(port):
            continue
        host = "" if host is None else str(host)
        proto = "" if proto is None else str(proto).lower()
        try:
            byte_count = int(byte_count)  # type: ignore[call-overload]
        except (TypeError, ValueError):
            byte_count = 0
        try:
            packet_count = int(packet_count)  # type: ignore[call-overload]
        except (TypeError, ValueError):
            packet_count = 0
        try:
            flow_count = int(flow_count)  # type: ignore[call-overload]
        except (TypeError, ValueError):
            flow_count = 0

        port_int = int(port)  # type: ignore[call-overload]
        key = (host, port_int, proto)
        bucket = buckets.get(key)
        if bucket is None:
            bucket = {"host": host, "port": port_int, "proto": proto, "packets": 0, "bytes": 0, "flows": 0}
            buckets[key] = bucket
        bucket["packets"] += packet_count  # type: ignore[operator]
        bucket["bytes"] += byte_count  # type: ignore[operator]
        bucket["flows"] += flow_count  # type: ignore[operator]

    result = sorted(
        buckets.values(), key=lambda item: (-item["bytes"], item["host"], item["port"], item["proto"])
    )
    return result


def summarize_flows(flows: Any) -> list[dict]:
    """Normalize and aggregate flow records.

    Accepts an ``Analysis``, a mapping of flows, a list of ``Flow`` objects or
    records, or ``None``.  Empty captures, a single packet and flows without a
    response are handled gracefully.
    """
    items: Any = [] if flows is None else flows
    if hasattr(items, "flows") and not isinstance(items, (list, tuple, dict)):
        items = items.flows
    if isinstance(items, dict):
        items = list(items.values())  # type: ignore[union-attr]
    if isinstance(items, (str, int, float, bool)):
        items = [items]
    if not isinstance(items, list):
        try:
            items = list(items)  # type: ignore[arg-type]
        except TypeError:
            items = [items]
    flows = items
    if not isinstance(flows, list):
        flows = []

    flow_objects: list[Any] = []
    for item in flows:
        if isinstance(item, Flow):
            flow_objects.append(item)
        elif isinstance(item, dict):
            flow_objects.append(item)
        else:
            continue

    keys = set()
    for item in flow_objects:
        if isinstance(item, Flow):
            keys.add((item.src, item.dst, item.sport, item.dport, item.proto))
        else:
            src = _record_value(item, ("src", "source", "from"), "")
            dst = _record_value(item, ("dst", "destination", "to"), "")
            sport = _record_value(item, ("sport", "src_port", "source_port"), 0)
            dport = _record_value(item, ("dport", "dst_port", "destination_port", "port"), 0)
            proto = _record_value(item, ("proto", "protocol"), "")
            keys.add(
                (
                    str(src),
                    str(dst),
                    int(str(sport)) if str(sport).isdigit() else 0,
                    int(str(dport)) if str(dport).isdigit() else 0,
                    str(proto).lower(),
                )
            )

    result: list[dict] = []
    for item in flow_objects:
        if isinstance(item, Flow):
            src = item.src
            dst = item.dst
            sport = item.sport
            dport = item.dport
            proto = item.proto
            packets = item.packets
            byte_count = item.bytes
            first = item.first_seen
            last = item.last_seen
            flags = item.tcp_flags
            incomplete = item.incomplete
        else:
            src = _record_value(item, ("src", "source", "from"), "")
            dst = _record_value(item, ("dst", "destination", "to"), "")
            sport = _record_value(item, ("sport", "src_port", "source_port"), 0)
            dport = _record_value(item, ("dport", "dst_port", "destination_port", "port"), 0)
            proto = _record_value(item, ("proto", "protocol"), "")
            packets = _record_value(item, ("packets", "count"), 1)  # type: ignore[assignment]
            byte_count = _record_value(item, ("bytes", "size", "length"), 0)  # type: ignore[assignment]
            first = _record_value(item, ("first_seen", "first", "start"), 0.0)  # type: ignore[assignment]
            last = _record_value(item, ("last_seen", "last", "end"), 0.0)  # type: ignore[assignment]
            flags = _record_value(item, ("tcp_flags", "flags"), 0)  # type: ignore[assignment]
            incomplete = _record_value(item, ("incomplete",), False)  # type: ignore[assignment]

        try:
            sport_int = int(sport)  # type: ignore[call-overload]
        except (TypeError, ValueError):
            sport_int = 0
        try:
            dport_int = int(dport)  # type: ignore[call-overload]
        except (TypeError, ValueError):
            dport_int = 0
        try:
            packets_int = int(packets)  # type: ignore[call-overload]
        except (TypeError, ValueError):
            packets_int = 0
        try:
            bytes_int = int(byte_count)  # type: ignore[call-overload]
        except (TypeError, ValueError):
            bytes_int = 0
        try:
            first_f = float(first)  # type: ignore[call-overload]
        except (TypeError, ValueError):
            first_f = 0.0
        try:
            last_f = float(last)  # type: ignore[call-overload]
        except (TypeError, ValueError):
            last_f = 0.0
        try:
            flags_int = int(flags)  # type: ignore[call-overload]
        except (TypeError, ValueError):
            flags_int = 0

        reverse_key = (str(dst), str(src), dport_int, sport_int, str(proto).lower())
        one_way = reverse_key not in keys

        result.append(
            {
                "src": str(src) if src is not None else "",
                "dst": str(dst) if dst is not None else "",
                "sport": sport_int,
                "dport": dport_int,
                "proto": str(proto).lower() if proto is not None else "",
                "packets": packets_int,
                "bytes": bytes_int,
                "first_seen": first_f,
                "last_seen": last_f,
                "duration": round(max(0.0, last_f - first_f), 3),
                "tcp_flags": flags_int,
                "incomplete": bool(incomplete),
                "one_way": one_way,
            }
        )

    result.sort(
        key=lambda item: (
            -item["bytes"],
            item["src"],
            item["dst"],
            item["sport"],
            item["dport"],
            item["proto"],
        )
    )
    return result


def summarize_conversations(flows: Any) -> list[dict]:
    """Normalize and aggregate conversation records (host pairs).

    Accepts an ``Analysis``, a mapping of flows, a list of ``Flow`` objects or
    records, or ``None``.  Flows in both directions are merged into one
    conversation per host pair.  Empty captures, a single packet, flows without
    a response and repeated timestamps are handled gracefully.
    """
    items: Any = [] if flows is None else flows
    if hasattr(items, "flows") and not isinstance(items, (list, tuple, dict)):
        items = items.flows
    if isinstance(items, dict):
        items = list(items.values())  # type: ignore[union-attr]
    if isinstance(items, (str, int, float, bool)):
        items = [items]
    if not isinstance(items, list):
        try:
            items = list(items)  # type: ignore[arg-type]
        except TypeError:
            items = [items]
    flows_list = items if isinstance(items, list) else []
    if not isinstance(flows_list, list):
        flows_list = []

    flow_items: list[Any] = []
    for item in flows_list:
        if isinstance(item, Flow):
            flow_items.append(item)
        elif isinstance(item, dict):
            flow_items.append(item)
        else:
            continue

    buckets: dict[tuple[str, str], dict] = {}
    directions: dict[tuple[str, str], set[tuple[str, str]]] = {}
    protocols: dict[tuple[str, str], set[str]] = {}

    for item in flow_items:
        if isinstance(item, Flow):
            src = item.src
            dst = item.dst
            packets = item.packets
            byte_count = item.bytes
            first = item.first_seen
            last = item.last_seen
            flags = item.tcp_flags
            incomplete = item.incomplete
            proto = item.proto
        else:
            src = _record_value(item, ("src", "source", "from"), "")  # type: ignore[assignment]
            dst = _record_value(item, ("dst", "destination", "to"), "")  # type: ignore[assignment]
            packets = _record_value(item, ("packets", "count"), 1)  # type: ignore[assignment]
            byte_count = _record_value(item, ("bytes", "size", "length"), 0)  # type: ignore[assignment]
            first = _record_value(item, ("first_seen", "first", "start"), 0.0)  # type: ignore[assignment]
            last = _record_value(item, ("last_seen", "last", "end"), 0.0)  # type: ignore[assignment]
            flags = _record_value(item, ("tcp_flags", "flags"), 0)  # type: ignore[assignment]
            incomplete = _record_value(item, ("incomplete",), False)  # type: ignore[assignment]
            proto = _record_value(item, ("proto", "protocol"), "")  # type: ignore[assignment]

        try:
            packets_int = int(packets)  # type: ignore[call-overload]
        except (TypeError, ValueError):
            packets_int = 0
        try:
            bytes_int = int(byte_count)  # type: ignore[call-overload]
        except (TypeError, ValueError):
            bytes_int = 0
        try:
            first_f = float(first)  # type: ignore[call-overload]
        except (TypeError, ValueError):
            first_f = 0.0
        try:
            last_f = float(last)  # type: ignore[call-overload]
        except (TypeError, ValueError):
            last_f = 0.0
        try:
            flags_int = int(flags)  # type: ignore[call-overload]
        except (TypeError, ValueError):
            flags_int = 0

        a = str(src) if src is not None else ""
        b = str(dst) if dst is not None else ""
        if a > b:
            a, b = b, a
        key = (a, b)
        bucket = buckets.get(key)
        if bucket is None:
            bucket = {
                "src": a,
                "dst": b,
                "packets": 0,
                "bytes": 0,
                "flows": 0,
                "first_seen": first_f,
                "last_seen": last_f,
                "tcp_flags": 0,
                "incomplete": False,
            }
            buckets[key] = bucket
            directions[key] = set()
            protocols[key] = set()
        bucket["packets"] += packets_int
        bucket["bytes"] += bytes_int
        bucket["flows"] += 1
        bucket["first_seen"] = min(bucket["first_seen"], first_f)
        bucket["last_seen"] = max(bucket["last_seen"], last_f)
        bucket["tcp_flags"] |= flags_int
        bucket["incomplete"] = bool(bucket["incomplete"] or incomplete)
        directions[key].add((str(src), str(dst)))
        protocols[key].add(str(proto).lower() if proto is not None else "")

    result: list[dict] = []
    for key, bucket in buckets.items():
        first_f = float(bucket["first_seen"])
        last_f = float(bucket["last_seen"])
        protos = sorted(p for p in protocols[key] if p not in ("", None))
        proto_text = protos[0] if len(protos) == 1 else ("/".join(protos) if protos else "")
        one_way = len(directions[key]) <= 1
        result.append(
            {
                "src": bucket["src"],
                "dst": bucket["dst"],
                "proto": proto_text,
                "packets": bucket["packets"],
                "bytes": bucket["bytes"],
                "flows": bucket["flows"],
                "first_seen": first_f,
                "last_seen": last_f,
                "duration": round(max(0.0, last_f - first_f), 3),
                "tcp_flags": bucket["tcp_flags"],
                "incomplete": bool(bucket["incomplete"]),
                "one_way": bool(one_way),
            }
        )

    result.sort(key=lambda item: (-item["bytes"], item["src"], item["dst"]))
    return result


def _port_summary(analysis: Analysis) -> list[dict]:
    records: list = []
    for packet in analysis.packets:
        records.append(
            {
                "host": packet.dst,
                "port": packet.dport,
                "proto": packet.proto,
                "bytes": packet.size,
                "packets": 1,
                "flows": 0,
            }
        )
    for flow in analysis.flows.values():
        records.append(
            {
                "host": flow.dst,
                "port": flow.dport,
                "proto": flow.proto,
                "bytes": 0,
                "packets": 0,
                "flows": 1,
            }
        )
    return summarize_ports(records)


def _flow_summary(analysis: Analysis) -> list[dict]:
    return summarize_flows(analysis.flows)


def _conversation_summary(analysis: Analysis) -> list[dict]:
    return summarize_conversations(analysis.flows)


def _host_summary(analysis: Analysis) -> list:
    packets_by_host: Counter[str] = Counter()
    bytes_by_host: Counter[str] = Counter()
    flows_by_host: Counter[str] = Counter()
    for packet in analysis.packets:
        packets_by_host[packet.src] += 1
        bytes_by_host[packet.src] += packet.size
    for flow in analysis.flows.values():
        flows_by_host[flow.src] += 1
    hosts = sorted(packets_by_host, key=lambda host: (-bytes_by_host[host], host))
    return [
        {
            "host": host,
            "packets": packets_by_host[host],
            "bytes": bytes_by_host[host],
            "flows": flows_by_host[host],
            "internal": is_internal(host),
        }
        for host in hosts
    ]


def to_dict(analysis: Analysis) -> dict:
    counts = {"high": 0, "medium": 0, "low": 0}
    for finding in analysis.findings:
        counts[finding.confidence] += 1
    return {
        "schema_version": 6,
        "tool": {"name": "oddnet", "version": __version__},
        "capture": {
            "packets": len(analysis.packets),
            "flows": analysis.n_flows,
            "bytes": analysis.total_bytes,
            "first_seen": _utc(analysis.first_seen),
            "last_seen": _utc(analysis.last_seen),
            "duration_seconds": round(analysis.duration, 3),
            "baseline_hosts": analysis.baseline_hosts,
        },
        "counts": counts,
        "hosts": _host_summary(analysis),
        "ports": _port_summary(analysis),
        "flows": _flow_summary(analysis),
        "conversations": _conversation_summary(analysis),
        "sessions": _conversation_summary(analysis),
        "host_pairs": _conversation_summary(analysis),
        "pairs": _conversation_summary(analysis),
        "findings": [finding.to_dict() for finding in analysis.findings],
    }


def _evidence_text(finding: Finding) -> str:
    parts = []
    for key, value in finding.evidence.items():
        if isinstance(value, (list, tuple)):
            text = "/".join(str(item) for item in value)
        else:
            text = str(value)
        parts.append("%s=%s" % (key, text))
    return ", ".join(parts)


def to_sarif(analysis: Analysis, uri: str) -> str:
    seen = set()
    rules = []
    for finding in analysis.findings:
        if finding.detector in seen:
            continue
        seen.add(finding.detector)
        rules.append({"id": finding.detector, "name": finding.detector})
    results = []
    for finding in analysis.findings:
        if finding.confidence == "high":
            level = "error"
        elif finding.confidence == "medium":
            level = "warning"
        else:
            level = "note"
        results.append(
            {
                "ruleId": finding.detector,
                "level": level,
                "message": {"text": _evidence_text(finding)},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                        }
                    }
                ],
            }
        )
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "oddnet", "version": __version__, "rules": rules}},
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2, sort_keys=False)


def to_json(analysis: Analysis) -> str:
    return json.dumps(to_dict(analysis), indent=2, sort_keys=False)


def to_markdown(analysis: Analysis) -> str:
    lines = [
        "# oddnet report",
        "",
        "Packets: %d  |  Flows: %d  |  Window: %s to %s"
        % (len(analysis.packets), analysis.n_flows, _utc(analysis.first_seen), _utc(analysis.last_seen)),
        "",
        "| Score | Confidence | Detector | Flow | Evidence |",
        "| --- | --- | --- | --- | --- |",
    ]
    for finding in analysis.findings:
        flow = "%s -> %s" % (finding.src, finding.dst)
        if finding.dport:
            flow += ":%d" % finding.dport
        lines.append(
            "| %d | %s | %s | `%s` | %s |"
            % (
                finding.score,
                finding.confidence,
                finding.detector,
                flow,
                _evidence(finding, 80).replace("|", "\\|"),
            )
        )
    if not analysis.findings:
        lines.append("| - | - | - | - | No findings above the score threshold |")
    return "\n".join(lines) + "\n"


def to_html(analysis: Analysis, capture: str = "capture") -> str:
    counts = {"high": 0, "medium": 0, "low": 0}
    for finding in analysis.findings:
        counts[finding.confidence] += 1
    capture_name = capture
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
    rows = []
    for finding in analysis.findings:
        flow_label = "%s -> %s" % (finding.src, finding.dst)
        if finding.dport:
            flow_label += ":%d" % finding.dport
        rows.append(
            "<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>"
            % (
                html.escape(finding.detector),
                html.escape(finding.confidence),
                html.escape(flow_label),
                html.escape(_evidence(finding, 120)),
            )
        )
    findings_table = (
        "<table><thead><tr><th>Detector</th><th>Severity</th><th>Flow</th><th>Evidence</th></tr></thead><tbody>%s</tbody></table>"
        % "".join(rows)
    )
    if not analysis.findings:
        findings_table = "<p>No findings above the score threshold.</p>"

    incomplete_rows = []
    for flow in analysis.flows.values():
        if not getattr(flow, "incomplete", False):
            continue
        flow_text = "%s -> %s" % (flow.src, flow.dst)
        if flow.dport:
            flow_text += ":%d" % flow.dport
        reason = getattr(flow, "incomplete_reason", "") or "incomplete"
        incomplete_rows.append(
            "<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>"
            % (
                html.escape(flow_text),
                html.escape(flow.proto),
                html.escape(reason),
                html.escape(str(getattr(flow, "lost_bytes", 0))),
            )
        )
    if incomplete_rows:
        incomplete_table = (
            "<table><thead><tr><th>Flow</th><th>Proto</th><th>Reason</th><th>Lost bytes</th></tr></thead><tbody>%s</tbody></table>"
            % "".join(incomplete_rows)
        )
    else:
        incomplete_table = "<p>No unanalyzable flows.</p>"

    return (
        '<!DOCTYPE html><html><head><meta charset="utf-8"><title>oddnet report</title>'
        "<style>body{font-family:sans-serif;margin:2rem;}table{border-collapse:collapse;width:100%%;}th,td{border:1px solid #ccc;padding:.4rem;text-align:left;}th{background:#f2f2f2;}</style>"
        "</head><body>"
        "<h1>oddnet report</h1>"
        "<p>Capture: %s | Generated: %s</p>"
        "<p>Packets: %d | Flows: %d | Findings: %d (high %d, medium %d, low %d)</p>"
        "<h2>Findings</h2>%s"
        "<h2>Unanalyzable flows</h2>%s"
        "</body></html>"
    ) % (
        html.escape(capture_name),
        html.escape(generated),
        len(analysis.packets),
        analysis.n_flows,
        len(analysis.findings),
        counts["high"],
        counts["medium"],
        counts["low"],
        findings_table,
        incomplete_table,
    )


# Backwards/alternative names for the same aggregation.
summarize_sessions = summarize_conversations
summarize_host_pairs = summarize_conversations
summarize_pairs = summarize_conversations
