"""Command line interface."""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import struct
import sys
from dataclasses import replace
from pathlib import Path
from typing import List, Optional

from . import __version__
from .baseline import Baseline
from .capture import CaptureError, packets_from_bytes, read_packets, read_pcap_format
from .config import PROFILES, settings_for
from .detectors import Analysis, Finding, Settings, analyze
from .report import format_table, summary_line, to_html, to_json, to_markdown, to_sarif
from .samples import clean_capture, demo_capture

DEFAULT_MAX_PACKETS = 1_000_000

CONFIDENCE_ORDER = {"low": 0, "medium": 1, "high": 2}
EXPECTED_DETECTORS = {
    "port-mismatch",
    "dns-tunnel",
    "dns-unusual-port",
    "dns-nxdomain",
    "scan",
    "arp-spoof",
    "arp-flood",
    "cleartext-credentials",
    "cleartext-protocol",
    "suspicious-port",
    "tcp-anomaly",
    "http-anomaly",
    "tls-anomaly",
    "beacon",
    "tcp-estab-repeat",
    "tcp-attempt-repeat",
    "volume-outlier",
    "icmp-tunnel",
    "dns-amplification",
}


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="oddnet",
        description="Find unusual traffic in packet captures. Read-only, no packets sent.",
    )
    parser.add_argument("--version", action="version", version="oddnet " + __version__)
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("analyze", help="analyze one or more captures")
    run.add_argument("captures", nargs="+", metavar="CAPTURE", help=".pcap, .pcapng or .gz file")
    run.add_argument(
        "--format",
        choices=["text", "json", "sarif", "html"],
        default="text",
        help="output format (default text)",
    )
    run.add_argument("--json", metavar="PATH", help="write JSON report ('-' for stdout)")
    run.add_argument(
        "--min-severity",
        choices=["low", "medium", "high"],
        default="low",
        help="hide findings below this severity (default low)",
    )
    run.add_argument("--markdown", metavar="PATH", help="write a Markdown report")
    run.add_argument("--out", metavar="PATH", help="write the HTML report to this file")
    run.add_argument(
        "--profile", choices=PROFILES, default="balanced", help="threshold profile (default balanced)"
    )
    run.add_argument(
        "--min-score", type=int, default=None, help="hide findings below this score (overrides the profile)"
    )
    run.add_argument(
        "--fail-on",
        choices=["none", "low", "medium", "high"],
        default="high",
        help="exit 1 when a finding reaches this confidence (default high)",
    )
    run.add_argument("--top", type=int, help="show only the top N findings in the table")
    run.add_argument(
        "--allow",
        action="append",
        metavar="IP_OR_CIDR",
        help="ignore findings where src or dst matches (repeatable)",
    )
    run.add_argument("--scan-ports", type=int, default=None, help="ports that make a vertical scan")
    run.add_argument("--scan-hosts", type=int, default=None, help="hosts that make a horizontal scan")
    run.add_argument("--baseline", metavar="PATH", help="compare against a saved baseline profile")
    run.add_argument(
        "--stream", action="store_true", help="bounded streaming mode: one packet at a time, LRU flow budget"
    )
    run.add_argument(
        "--max-flows", type=int, default=5000, help="flows kept in memory in --stream mode (default 5000)"
    )
    run.add_argument(
        "--max-packets",
        type=int,
        default=DEFAULT_MAX_PACKETS,
        help="stop after N packets, 0 means no limit (default %d)" % DEFAULT_MAX_PACKETS,
    )
    run.add_argument("--quiet", action="store_true", help="print only the table")

    profile = sub.add_parser("baseline", help="build a per-host baseline profile")
    profile.add_argument("captures", nargs="+", metavar="CAPTURE", help=".pcap, .pcapng or .gz file")
    profile.add_argument("--out", default="baseline.json", help="output profile (default baseline.json)")
    profile.add_argument(
        "--max-packets",
        type=int,
        default=DEFAULT_MAX_PACKETS,
        help="stop after N packets, 0 means no limit (default %d)" % DEFAULT_MAX_PACKETS,
    )

    evaluation = sub.add_parser("eval", help="flow-level recall and precision on a labeled corpus")
    evaluation.add_argument("--corpus", required=True, help="directory with manifest.json and packs")
    evaluation.add_argument(
        "--profile", choices=PROFILES + ("all",), default="all", help="profile to evaluate, or all (default)"
    )
    evaluation.add_argument("--tune", action="store_true", help="sweep beacon event and CV thresholds")
    evaluation.add_argument("--json", metavar="PATH", help="write the results as JSON")

    sub.add_parser("selftest", help="run the built-in synthetic checks")
    demo = sub.add_parser("demo", help="write a synthetic capture with known anomalies")
    demo.add_argument("--out", default="suspicious.pcap", help="output path")

    extract = sub.add_parser("extract", help="write a pcap with only suspicious flows")
    extract.add_argument("capture", metavar="CAPTURE", help=".pcap, .pcapng or .gz file")
    extract.add_argument("--out", required=True, metavar="PATH", help="output .pcap path")
    extract.add_argument(
        "--profile", choices=PROFILES, default="balanced", help="threshold profile (default balanced)"
    )
    extract.add_argument(
        "--min-severity",
        choices=["low", "medium", "high"],
        default="low",
        help="consider findings at or above this severity (default low)",
    )
    extract.add_argument("--only", metavar="DETECTOR", help="keep only findings from this detector")
    extract.add_argument("--force", action="store_true", help="overwrite an existing output file")
    return parser


def _parse_networks(values: Optional[List[str]]) -> list:
    networks = []
    for value in values or []:
        try:
            networks.append(ipaddress.ip_network(value, strict=False))
        except ValueError:
            print("oddnet: ignoring invalid allow value %r" % value, file=sys.stderr)
    return networks


def _allowed(finding: Finding, networks: list) -> bool:
    for value in (finding.src, finding.dst):
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            continue
        if any(address in network for network in networks):
            return True
    return False


def _collect(paths: List[str], limit: int):
    """Read captures up to a packet limit. Returns (packets, error)."""
    packets: list = []
    stopped = False
    for path in paths:
        try:
            for packet in read_packets(path):
                if limit > 0 and len(packets) >= limit:
                    stopped = True
                    break
                packets.append(packet)
        except OSError as exc:
            return packets, "cannot read %s: %s" % (path, exc)
        except CaptureError as exc:
            return packets, "%s: %s" % (path, exc)
        if stopped:
            break
    if stopped:
        print("oddnet: stopped after %d packets (use --max-packets 0 for no limit)" % limit, file=sys.stderr)
    return packets, None


def _settings_for_args(args: argparse.Namespace) -> Settings:
    settings = settings_for(args.profile)
    overrides = {}
    if getattr(args, "min_score", None) is not None:
        overrides["min_score"] = max(0, args.min_score)
    if getattr(args, "scan_ports", None) is not None:
        overrides["scan_ports"] = args.scan_ports
    if getattr(args, "scan_hosts", None) is not None:
        overrides["scan_hosts"] = args.scan_hosts
    if overrides:
        settings = replace(settings, **overrides)
    return settings


def _stream_analysis(
    args: argparse.Namespace, settings: Settings, baseline: Optional[Baseline]
) -> Optional[Analysis]:
    from .engine import StreamingAnalyzer

    analyzer = StreamingAnalyzer(settings, baseline, args.max_flows)
    limit = args.max_packets
    stopped = False
    for path in args.captures:
        try:
            for packet in read_packets(path):
                analyzer.feed(packet)
                if limit and analyzer.packets >= limit:
                    stopped = True
                    break
        except (OSError, CaptureError) as exc:
            print("oddnet: cannot read %s: %s" % (path, exc), file=sys.stderr)
            return None
        if stopped:
            break
    if stopped:
        print("oddnet: stopped after %d packets (use --max-packets 0 for no limit)" % limit, file=sys.stderr)
    if not analyzer.packets:
        print("oddnet: no packets parsed", file=sys.stderr)
        return None
    return Analysis(
        packets=[],
        flows={},
        findings=analyzer.finish(),
        total_bytes=analyzer.total_bytes,
        first_seen=analyzer.first_seen,
        last_seen=analyzer.last_seen,
        flow_count=analyzer.flow_count,
    )


def _run_analyze(args: argparse.Namespace) -> int:
    settings = _settings_for_args(args)

    baseline = None
    if args.baseline:
        try:
            baseline = Baseline.load(args.baseline)
        except (OSError, ValueError) as exc:
            print("oddnet: cannot read baseline %s: %s" % (args.baseline, exc), file=sys.stderr)
            return 2

    if args.stream:
        streamed = _stream_analysis(args, settings, baseline)
        if streamed is None:
            return 3
        analysis = streamed
    else:
        packets, error = _collect(args.captures, args.max_packets)
        if error:
            print("oddnet: %s" % error, file=sys.stderr)
            return 2
        if not packets:
            print("oddnet: no packets parsed", file=sys.stderr)
            return 3
        analysis = analyze(packets, settings, baseline)
    networks = _parse_networks(args.allow)
    if networks:
        analysis.findings = [f for f in analysis.findings if not _allowed(f, networks)]

    all_findings = list(analysis.findings)
    visible = [
        finding
        for finding in all_findings
        if CONFIDENCE_ORDER[finding.confidence] >= CONFIDENCE_ORDER[args.min_severity]
    ]
    analysis.findings = visible

    if args.format == "text":
        if not args.quiet:
            print(summary_line(analysis))
            print()
        print(format_table(analysis, args.top))

    if args.format == "json" or args.json:
        payload = to_json(analysis)
        if args.json == "-" or (args.format == "json" and not args.json):
            print(payload)
        if args.json and args.json != "-":
            with open(args.json, "w", encoding="utf-8") as handle:
                handle.write(payload + "\n")
    if args.format == "sarif":
        uri = args.captures[0] if args.captures else "input.pcap"
        print(to_sarif(analysis, uri))
    if args.format == "html":
        payload = to_html(analysis, args.captures[0] if args.captures else "capture")
        if args.out:
            with open(args.out, "w", encoding="utf-8") as handle:
                handle.write(payload + "\n")
        else:
            print(payload)
    if args.markdown:
        with open(args.markdown, "w", encoding="utf-8") as handle:
            handle.write(to_markdown(analysis))

    if args.fail_on != "none":
        threshold = CONFIDENCE_ORDER[args.fail_on]
        if any(CONFIDENCE_ORDER[f.confidence] >= threshold for f in all_findings):
            return 1
    return 0


def _run_selftest(_args: argparse.Namespace) -> int:
    dirty = analyze(packets_from_bytes(demo_capture()), Settings(min_score=0))
    clean = analyze(packets_from_bytes(clean_capture()), Settings(min_score=0))
    found = {finding.detector for finding in dirty.findings}
    missing = EXPECTED_DETECTORS - found

    print("packets: %d  flows: %d" % (len(dirty.packets), len(dirty.flows)))
    for name in sorted(found):
        print("  ok    %s" % name)
    for name in sorted(missing):
        print("  FAIL  %s" % name)
    if clean.findings:
        print("  FAIL  clean capture produced %d findings" % len(clean.findings))
        for finding in clean.findings:
            print("        %s %s %s" % (finding.detector, finding.score, finding.src))
    else:
        print("  ok    clean capture produced no findings")
    return 0 if not missing and not clean.findings else 1


def _run_baseline(args: argparse.Namespace) -> int:
    packets, error = _collect(args.captures, args.max_packets)
    if error:
        print("oddnet: %s" % error, file=sys.stderr)
        return 2
    if not packets:
        print("oddnet: no packets parsed", file=sys.stderr)
        return 3
    profile = Baseline.build(packets)
    profile.save(args.out)
    print("wrote %s (%d hosts, %d packets)" % (args.out, len(profile.hosts), len(packets)))
    return 0


def _run_eval(args: argparse.Namespace) -> int:
    from .eval import (
        evaluate_corpus,
        format_eval,
        format_tuning,
        tune_thresholds,
    )

    corpus = os.path.abspath(args.corpus)
    if not os.path.isdir(corpus):
        print("oddnet: corpus not found: %s" % corpus, file=sys.stderr)
        return 2
    profiles = PROFILES if args.profile == "all" else (args.profile,)
    results = []
    for name in profiles:
        result = evaluate_corpus(Path(corpus), name)
        results.append(result)
        print(format_eval(result))
        print()
    tuning = tune_thresholds(Path(corpus)) if args.tune else []
    if tuning:
        print("beacon threshold sweep (flow level, corpus total)")
        print(format_tuning(tuning))
    if args.json:
        payload = {"results": [_jsonable(result) for result in results], "tuning": tuning}
        with open(args.json, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2, default=str)
    return 0


def _jsonable(result: dict) -> dict:
    payload = {key: value for key, value in result.items() if key != "captures"}
    payload["captures"] = [
        {key: value for key, value in item.items() if key != "findings"} for item in result["captures"]
    ]
    return payload


def _run_demo(args: argparse.Namespace) -> int:
    blob = demo_capture()
    parent = os.path.dirname(os.path.abspath(args.out))
    os.makedirs(parent, exist_ok=True)
    with open(args.out, "wb") as handle:
        handle.write(blob)
    print("wrote %s (%d bytes)" % (args.out, len(blob)))
    return 0


def _run_extract(args: argparse.Namespace) -> int:
    settings = _settings_for_args(args)
    try:
        packets = list(read_packets(args.capture))
    except (OSError, CaptureError) as exc:
        print("oddnet: cannot read %s: %s" % (args.capture, exc), file=sys.stderr)
        return 2
    if not packets:
        print("oddnet: no packets parsed", file=sys.stderr)
        return 3
    analysis = analyze(packets, settings)
    findings = [
        finding
        for finding in analysis.findings
        if CONFIDENCE_ORDER[finding.confidence] >= CONFIDENCE_ORDER[args.min_severity]
    ]
    if args.only:
        findings = [finding for finding in findings if finding.detector == args.only]
    if not findings:
        print("oddnet: no findings, nothing to extract")
        return 1
    suspicious = {
        (finding.src, finding.dst, finding.sport, finding.dport, finding.proto) for finding in findings
    }
    selected = [
        packet
        for packet in packets
        if (packet.src, packet.dst, packet.sport, packet.dport, packet.proto) in suspicious
    ]
    if not selected:
        print("oddnet: no packets matched the findings")
        return 1

    out = args.out
    if os.path.exists(out) and not args.force:
        print("oddnet: output file exists, use --force to overwrite: %s" % out, file=sys.stderr)
        return 2
    parent = os.path.dirname(os.path.abspath(out))
    if not os.path.isdir(parent):
        print("oddnet: output directory does not exist: %s" % parent, file=sys.stderr)
        return 2
    if not os.access(parent, os.W_OK):
        print("oddnet: no write permission for: %s" % parent, file=sys.stderr)
        return 2
    if os.path.exists(out) and not os.access(out, os.W_OK):
        print("oddnet: no write permission for: %s" % out, file=sys.stderr)
        return 2

    try:
        endian, scale, global_header = read_pcap_format(args.capture)
    except (OSError, CaptureError) as exc:
        print("oddnet: cannot read %s: %s" % (args.capture, exc), file=sys.stderr)
        return 2

    try:
        with open(out, "wb") as handle:
            handle.write(global_header)
            for packet in selected:
                if not packet.raw:
                    continue
                ts = packet.ts
                sec = int(ts)
                frac = int(round((ts - sec) * scale))
                handle.write(struct.pack(endian + "IIII", sec, frac, len(packet.raw), len(packet.raw)))
                handle.write(packet.raw)
    except OSError as exc:
        print("oddnet: cannot write %s: %s" % (out, exc), file=sys.stderr)
        return 2
    print("wrote %s (%d packets)" % (out, len(selected)))
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command == "analyze":
        return _run_analyze(args)
    if args.command == "baseline":
        return _run_baseline(args)
    if args.command == "eval":
        return _run_eval(args)
    if args.command == "selftest":
        return _run_selftest(args)
    if args.command == "demo":
        return _run_demo(args)
    if args.command == "extract":
        return _run_extract(args)
    parser.print_help()
    return 2
