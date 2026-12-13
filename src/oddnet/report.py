"""Console, JSON and Markdown reports."""

from __future__ import annotations

import html
import json
from collections import Counter
from datetime import datetime, timezone
from typing import List, Optional

from . import __version__
from .detectors import Analysis, Finding
from .flows import is_internal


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
        "schema_version": 3,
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
