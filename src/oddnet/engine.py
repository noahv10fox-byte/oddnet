"""Bounded streaming analyzer."""

from __future__ import annotations

import statistics
import struct
from collections import Counter, OrderedDict, defaultdict
from typing import Dict, List, Optional, Tuple

from . import dns
from .baseline import Baseline
from .capture import TH_ACK, TH_SYN, Packet
from .detectors import (Finding, Settings, _cleartext_credentials, _cleartext_protocols, _dedup, _http_anomalies, _port_mismatch, _suspicious_ports, _tcp_attempt_repeat, _tcp_estab_repeat, _tls_anomalies,
)
from .flows import Flow, is_internal
from .stream import MAX_SEGMENTS, reassemble_ex

DEFAULT_MAX_FLOWS = 5_000
MAX_SAMPLES = 3
STREAM_BUDGET = 8192
MAX_AGGREGATE_KEYS = 10_000


class StreamingAnalyzer:
    def __init__(
        self,
        settings: Optional[Settings] = None,
        baseline: Optional[Baseline] = None,
        max_flows: int = DEFAULT_MAX_FLOWS,
    ) -> None:
        self.settings = settings or Settings()
        self.baseline = baseline
        self.max_flows = max(1, max_flows)
        self.flows: "OrderedDict[Tuple[str, str, int, int, str], Flow]" = OrderedDict()
        self.findings: List[Finding] = []
        self.packets = 0
        self.total_bytes = 0
        self.first_seen = 0.0
        self.last_seen = 0.0
        self.evicted = 0
        self.flow_count = 0
        self.sizes: List[int] = []
        self.volume: List[dict] = []
        self.dns_bases: Dict[str, dict] = {}
        self.dns_ports: Dict[tuple, List[float]] = defaultdict(list)
        self.dns_port_names: Dict[tuple, str] = {}
        self.nxdomain: Dict[tuple, List[float]] = defaultdict(list)
        self.scan_attempts: Dict[str, set] = defaultdict(set)
        self.scan_answered: set = set()
        self.arp_claims: Dict[str, set] = defaultdict(set)
        self.arp_counts: Counter = Counter()
        self.arp_mac: Counter = Counter()
        self.arp_first: Dict[str, float] = {}
        self.arp_last: Dict[str, float] = {}
        self.gratuitous = 0
        self.flags: Dict[tuple, tuple] = {}
        self.icmp_groups: Dict[tuple, List[int]] = defaultdict(lambda: [0, 0])
        self.udp_groups: Dict[Tuple[str, str], int] = defaultdict(int)
        self.udp_first: Dict[Tuple[str, str], float] = {}
        self.udp_last: Dict[Tuple[str, str], float] = {}
        self.beacon_times: Dict[tuple, List[float]] = defaultdict(list)

    # -- ingest ---------------------------------------------------------
    def feed(self, packet: Packet) -> None:
        self.packets += 1
        self.total_bytes += packet.size
        if not self.first_seen or packet.ts < self.first_seen:
            self.first_seen = packet.ts
        if packet.ts > self.last_seen:
            self.last_seen = packet.ts
        self._feed_dns(packet)
        if packet.proto == "arp":
            self._feed_arp(packet)
            return
        if packet.proto in ("icmp", "icmpv6") and len(packet.payload) >= self.settings.icmp_payload:
            group = self.icmp_groups[(packet.src, packet.dst)]
            group[0] += 1
            group[1] += len(packet.payload)
        if packet.proto == "udp":
            ukey = (packet.src, packet.dst)
            self.udp_groups[ukey] += 1
            if ukey not in self.udp_first or packet.ts < self.udp_first[ukey]:
                self.udp_first[ukey] = packet.ts
            if ukey not in self.udp_last or packet.ts > self.udp_last[ukey]:
                self.udp_last[ukey] = packet.ts
        if packet.proto == "tcp":
            self._feed_tcp(packet)
        if packet.proto not in ("tcp", "udp", "icmp", "icmpv6"):
            return
        key = (packet.src, packet.dst, packet.sport, packet.dport, packet.proto)
        flow = self.flows.get(key)
        if flow is None:
            flow = Flow(
                src=packet.src,
                dst=packet.dst,
                sport=packet.sport,
                dport=packet.dport,
                proto=packet.proto,
                first_seen=packet.ts,
                last_seen=packet.ts,
            )
            self.flows[key] = flow
            self.flow_count += 1
            while len(self.flows) > self.max_flows:
                _old_key, old = self.flows.popitem(last=False)
                self._flush(old)
                self.evicted += 1
        else:
            self.flows.move_to_end(key)
        flow.packets += 1
        flow.bytes += packet.size
        flow.tcp_flags |= packet.tcp_flags
        flow.last_seen = packet.ts
        if packet.payload and len(flow.samples) < MAX_SAMPLES:
            flow.samples.append(packet.payload[:4096])
        if packet.proto == "tcp" and packet.tcp_flags & TH_SYN:
            flow.syn_seen = True
        self.sizes.append(packet.size)
        if packet.proto in ("tcp", "udp"):
            self.volume.append({"src": packet.src, "dst": packet.dst, "bytes": packet.size})

    # -- flush one flow --------------------------------------------------------
    def _flush(self, flow: Flow) -> None:
        if flow.packets == 0:
            return
        self.findings.extend(self._port_mismatch(flow))
        self.findings.extend(self._dns_findings(flow))
        self.findings.extend(self._nexdomain(flow))
        self.findings.extend(self._cleartext_credentials(flow))
        self.findings.extend(self._cleartext_protocols(flow))
        self.findings.extend(self._suspicious_ports(flow))
        self.findings.extend(self._http_anomalies(flow))
        self.findings.extend(self._tls_anomalies(flow))
        self.findings.extend(self._dedupe(flow))

        # udp-flood findings are computed from aggregated counts, not per-flow
        # (see _flush_all). Aggregation keys are evicted after each flush so memory
        # stays bounded.

    # -- flush all ---------------------------------------------------------
    def _flush_all(self) -> None:
        for flow in list(self.flows.values()):
            self._flush(flow)
        self.flows.clear()
        self.flow_count = 0
        self.findings.extend(self._udp_flood(self.udp_groups, self.settings))
        self.udp_groups.clear()
        self.udp_first.clear()
        self.udp_last.clear()
        self.findings.extend(self._tcp_estab_repeat(self))
        self.findings.extend(self._tcp_attempt_repeat(self))
        self.findings.extend(self._beacon_findings(self))
        self.findings.extend(self._dns_amplification_findings(self))
        self.findings.extend(self._icmp_tunnel(self))
        self.findings.extend(self._volume_outlier(self))
        self.findings.extend(self._scan(self))
        self.findings.extend(self._arp_spoof(self))
        self.findings.extend(self._arp_flood(self))
        self.findings.extend(self._cleartext_arp(self))
        self.findings.extend(self._dns_tunnel(self))
        self.findings.extend(self._dns_unsusual_port(self))
        self.findings.extend(self._dns_nxdomain(self))

    # -- summary ----------------------------------------------------------
    def summary(self) -> dict:
        return {
            "packets": self.packets,
            "bytes": self.total_bytes,
            "flows": self.flow_count,
            "findings": len(self.findings),
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "evicted": self.evicted,
        }

    # -- finalize ---------------------------------------------------------
    def finalize(self) -> List[Finding]:
        self._flush_all()
        return self.findings


def analyze(
    packets: Iterator[Packet],
    settings: Optional[Settings] = None,
    baseline: Optional[Baseline] = None,
) -> "Analysis":
    settings = settings or Settings_from_env()
    analyzer = StreamingAnalyzer(settings, baseline)
    for packet in packets:
        analyzer.feed(packet)
    findings = analyzer.finalize()
    return Analysis(packets=analyzer.packets, bytes=analyzer.total_bytes, flows=..., findings=findings)


def _udp_flood(packets: Dict[Tuple[str, str], int], settings: Settings) -> List[Finding]:
    findings: List[Finding] = []
    for (src, dst), count in packets.items():
        if count < settings.udp_flood_packets:
            continue
        findings.append(
            Finding(
                detector="udp-flood",
                title="Many UDP packets from one source to one destination",
                score=min(90, 60 + count // 50),
                src=src,
                dst=dst,
                proto="udp",
                evidence={"packets": count},
                tags=["T1498"],
                first_seen=0.0,
                last_seen=0.0,
            )
        )
    return findings
