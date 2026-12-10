"""Command line interface."""

from __future__ import annotations

import argparse
import ipaddress
import os
import sys
from typing import List, Optional

from . import __version__
from .capture import CaptureError, packets_from_bytes, read_packets
from .detectors import Finding, Settings, analyze
from .report import format_table, summary_line, to_json, to_markdown
from .samples import clean_capture, demo_capture

CONFIDENCE_ORDER = {"low": 0, "medium": 1, "high": 2}
EXPECTED_DETECTORS = {
    "port-mismatch", "dns-tunnel", "dns-unusual-port", "dns-nxdomain",
    "scan", "arp-spoof", "arp-flood", "cleartext-credentials",
    "cleartext-protocol", "suspicious-port", "tcp-anomaly", "http-anomaly",
    "tls-anomaly", "beacon", "volume-outlier", "icmp-tunnel",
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
    run.add_argument("--json", metavar="PATH", help="write JSON report ('-' for stdout)")
    run.add_argument("--markdown", metavar="PATH", help="write a Markdown report")
    run.add_argument("--min-score", type=int, default=40, help="hide findings below this score (default 40)")
    run.add_argument("--fail-on", choices=["none", "low", "medium", "high"], default="high",
                     help="exit 1 when a finding reaches this confidence (default high)")
    run.add_argument("--top", type=int, help="show only the top N findings in the table")
    run.add_argument("--allow", action="append", metavar="IP_OR_CIDR",
                     help="ignore findings where src or dst matches (repeatable)")
    run.add_argument("--scan-ports", type=int, default=10, help="ports that make a vertical scan")
    run.add_argument("--scan-hosts", type=int, default=10, help="hosts that make a horizontal scan")
    run.add_argument("--quiet", action="store_true", help="print only the table")

    sub.add_parser("selftest", help="run the built-in synthetic checks")
    demo = sub.add_parser("demo", help="write a synthetic capture with known anomalies")
    demo.add_argument("--out", default="suspicious.pcap", help="output path")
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


def _run_analyze(args: argparse.Namespace) -> int:
    packets: list = []
    for path in args.captures:
        try:
            packets.extend(read_packets(path))
        except OSError as exc:
            print("oddnet: cannot read %s: %s" % (path, exc), file=sys.stderr)
            return 2
        except CaptureError as exc:
            print("oddnet: %s: %s" % (path, exc), file=sys.stderr)
            return 2
    if not packets:
        print("oddnet: no packets parsed", file=sys.stderr)
        return 3

    settings = Settings(scan_ports=args.scan_ports, scan_hosts=args.scan_hosts,
                        min_score=max(0, args.min_score))
    analysis = analyze(packets, settings)
    networks = _parse_networks(args.allow)
    if networks:
        analysis.findings = [f for f in analysis.findings if not _allowed(f, networks)]

    if not args.quiet:
        print(summary_line(analysis))
        print()
    print(format_table(analysis, args.top))

    if args.json:
        payload = to_json(analysis)
        if args.json == "-":
            print(payload)
        else:
            with open(args.json, "w", encoding="utf-8") as handle:
                handle.write(payload + "\n")
    if args.markdown:
        with open(args.markdown, "w", encoding="utf-8") as handle:
            handle.write(to_markdown(analysis))

    if args.fail_on != "none":
        threshold = CONFIDENCE_ORDER[args.fail_on]
        if any(CONFIDENCE_ORDER[f.confidence] >= threshold for f in analysis.findings):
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


def _run_demo(args: argparse.Namespace) -> int:
    blob = demo_capture()
    parent = os.path.dirname(os.path.abspath(args.out))
    os.makedirs(parent, exist_ok=True)
    with open(args.out, "wb") as handle:
        handle.write(blob)
    print("wrote %s (%d bytes)" % (args.out, len(blob)))
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command == "analyze":
        return _run_analyze(args)
    if args.command == "selftest":
        return _run_selftest(args)
    if args.command == "demo":
        return _run_demo(args)
    parser.print_help()
    return 2
