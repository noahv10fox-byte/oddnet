"""Bounded streaming analyzer.

Reads packets one at a time, keeps per-flow state in an LRU map and a small
set of detector aggregates. Payload findings for a flow are computed when the
flow leaves the map, so eviction does not hide them.
"""

from __future__ import annotations

import statistics
import struct
from collections import Counter, OrderedDict, defaultdict
from typing import Dict, List, Optional, Tuple

from . import dns
from .baseline import Baseline
from .capture import TH_ACK, TH_SYN, Packet
from .detectors import (
    Finding,
    Settings,
    _cleartext_credentials,
    _cleartext_protocols,
    _dedupe,
    _http_anomalies,
    _port_mismatch,
    _suspicious_ports,
    _tcp_attempt_repeat,
    _tcp_estab_repeat,
    _tls_anomalies,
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
        if packet.proto == "tcp" and packet.tcp_flags & TH_SYN and not packet.tcp_flags & TH_ACK:
            if flow.isn < 0:
                flow.isn = (packet.tcp_seq + 1) & 0xFFFFFFFF
        if packet.proto == "tcp" and packet.payload:
            if len(flow.segments) < MAX_SEGMENTS and flow.segment_bytes < STREAM_BUDGET:
                flow.segments.append((packet.tcp_seq, packet.payload))
                flow.segment_bytes += len(packet.payload)
            else:
                flow.segments_dropped += 1

    def _feed_arp(self, packet: Packet) -> None:
        if not packet.arp_sender_ip:
            return
        self.arp_claims[packet.arp_sender_ip].add(packet.arp_sender_mac)
        self.arp_counts[packet.arp_sender_ip] += 1
        self.arp_mac[packet.arp_sender_mac] += 1
        self.arp_first.setdefault(packet.arp_sender_ip, packet.ts)
        self.arp_last[packet.arp_sender_ip] = packet.ts
        if packet.arp_op == 2 and packet.arp_sender_ip == packet.arp_target_ip:
            self.gratuitous += 1

    def _feed_tcp(self, packet: Packet) -> None:
        flags = packet.tcp_flags
        if flags & TH_SYN and not flags & TH_ACK:
            if packet.src in self.scan_attempts or len(self.scan_attempts) < MAX_AGGREGATE_KEYS:
                peers = self.scan_attempts[packet.src]
                if len(peers) < 5000:
                    peers.add((packet.dst, packet.dport))
            beacon_key = (packet.src, packet.dst, packet.dport)
            if beacon_key in self.beacon_times or len(self.beacon_times) < MAX_AGGREGATE_KEYS:
                stamps = self.beacon_times[beacon_key]
                if len(stamps) < 500:
                    stamps.append(packet.ts)
        elif flags & TH_SYN and flags & TH_ACK:
            self.scan_answered.add((packet.dst, packet.src, packet.sport))
        if flags == 0:
            score, kind = 80, "NULL scan (no TCP flags)"
        elif flags & 0x29 == 0x29:
            score, kind = 80, "XMAS scan (FIN+PSH+URG)"
        elif flags & TH_SYN and flags & 0x01:
            score, kind = 75, "SYN and FIN together"
        else:
            return
        key = (packet.src, packet.dst)
        current = self.flags.get(key)
        if current is None:
            self.flags[key] = (score, kind, 1)
        else:
            self.flags[key] = (max(score, current[0]), kind, current[2] + 1)

    def _feed_dns(self, packet: Packet) -> None:
        if packet.proto != "udp":
            return
        message = dns.parse_message(packet.payload)
        if message is not None:
            self._add_dns(message, packet.src, packet.dst, packet.sport, packet.dport, packet.ts)

    def _add_dns(self, message, src, dst, sport, dport, ts) -> None:
        base = dns.base_domain(message.qname)
        if not base:
            return
        record = self.dns_bases.get(base)
        if record is None:
            if len(self.dns_bases) >= MAX_AGGREGATE_KEYS:
                return
            record = self.dns_bases[base] = {
                "queries": 0,
                "labels": set(),
                "qtypes": set(),
                "sources": set(),
                "response_bytes": 0,
                "max_answer": 0,
                "first": ts,
                "last": ts,
            }
        record["first"] = min(record["first"], ts)
        record["last"] = max(record["last"], ts)
        if message.is_response:
            record["response_bytes"] += message.answer_bytes
            record["max_answer"] = max(record["max_answer"], message.answer_bytes)
            if message.rcode == 3:
                self.nxdomain[(src, dst)].append(ts)
            if 53 in (sport, dport) and (len(message.answers) >= 10 or message.answer_bytes >= 1024):
                self.findings.append(
                    Finding(
                        detector="dns-amplification",
                        title="DNS response with many or large answers",
                        score=70,
                        src=src,
                        dst=dst,
                        sport=sport,
                        dport=dport,
                        proto="udp" if sport == 53 or dport == 53 else "tcp",
                        evidence={"answers": len(message.answers), "answer_bytes": message.answer_bytes},
                        tags=["T1071.004"],
                        first_seen=ts,
                        last_seen=ts,
                    )
                )
            return
        record["queries"] += 1
        record["labels"].add(dns.subdomain(message.qname))
        record["qtypes"].add(message.qtype)
        record["sources"].add(src)
        if 53 not in (sport, dport):
            key = (src, dst, dport, "udp")
            self.dns_ports[key].append(ts)
            self.dns_port_names.setdefault(key, message.qname)

    # -- flush ----------------------------------------------------------
    def _flush(self, flow: Flow) -> None:
        if flow.segments or flow.segments_dropped:
            info = reassemble_ex(
                flow.segments,
                base_seq=flow.isn if flow.isn >= 0 else None,
                dropped=flow.segments_dropped,
            )
            flow.stream = info.data
            flow.incomplete = info.incomplete
            flow.incomplete_reason = info.reason
            flow.lost_bytes = info.lost_bytes
            flow.conflict = info.conflict
            flow.segments = []
            flow.segment_bytes = 0
        if flow.proto == "tcp" and flow.stream and len(flow.stream) >= 2:
            self._tcp_dns(flow)
        single = {flow.key: flow}
        found: List[Finding] = []
        found += _port_mismatch(single, self.settings)
        found += _cleartext_credentials(single, self.settings)
        found += _cleartext_protocols(single, self.settings)
        found += _suspicious_ports(single, self.settings)
        found += _http_anomalies(single, self.settings)
        found += _tls_anomalies(single, self.settings)
        for finding in found:
            finding.flow_incomplete = flow.incomplete
            if flow.incomplete:
                finding.evidence["flow_incomplete"] = True
                finding.evidence.setdefault("incomplete_reason", flow.incomplete_reason)
        self.findings.extend(found)
        if len(self.sizes) < 200_000:
            self.sizes.append(flow.bytes)
        if flow.bytes >= self.settings.min_outlier_bytes:
            self.volume.append(
                {
                    "src": flow.src,
                    "dst": flow.dst,
                    "sport": flow.sport,
                    "dport": flow.dport,
                    "proto": flow.proto,
                    "bytes": flow.bytes,
                    "packets": flow.packets,
                    "first": flow.first_seen,
                    "last": flow.last_seen,
                }
            )

    def _tcp_dns(self, flow: Flow) -> None:
        stream = flow.stream
        offset = 0
        while offset + 2 <= len(stream):
            length = struct.unpack("!H", stream[offset : offset + 2])[0]
            if length == 0:
                offset += 2
                continue
            if offset + 2 + length > len(stream):
                break
            message = dns.parse_message(stream[offset + 2 : offset + 2 + length])
            if message is not None:
                self._add_dns(message, flow.src, flow.dst, flow.sport, flow.dport, flow.first_seen)
            offset += 2 + length

    # -- finish ---------------------------------------------------------
    def finish(self) -> List[Finding]:
        repeat = _tcp_estab_repeat(dict(self.flows), self.settings)
        attempts = _tcp_attempt_repeat(dict(self.flows), self.settings)
        while self.flows:
            _key, flow = self.flows.popitem(last=False)
            self._flush(flow)
        findings = list(self.findings) + repeat + attempts
        findings += self._volume_findings()
        findings += self._dns_findings()
        findings += self._event_findings()
        findings = [f for f in _dedupe(findings) if f.score >= self.settings.min_score]
        findings.sort(key=lambda f: (-f.score, f.detector, f.src))
        return findings

    def _volume_findings(self) -> List[Finding]:
        if not self.volume:
            return []
        median = statistics.median(self.sizes) if self.sizes else 0
        results = []
        for item in self.volume:
            host = self.baseline.host(item["src"]) if self.baseline else None
            if host and int(host.get("flows", 0)) > 0:
                reference = float(host["bytes"]) / float(host["flows"])
                basis = "baseline"
            else:
                reference = float(median) if median else 0.0
                basis = "median"
            if reference <= 0:
                continue
            ratio = item["bytes"] / reference
            needed = 4.0 if basis == "baseline" else self.settings.volume_ratio
            if ratio < needed or item["bytes"] < self.settings.min_outlier_bytes:
                continue
            if item["bytes"] < self.settings.large_flow_bytes and ratio < 25:
                continue
            score = 55
            if ratio >= 4:
                score += 10
            if ratio >= 10:
                score += 10
            if ratio >= 30:
                score += 10
            if is_internal(item["src"]) and not is_internal(item["dst"]):
                score += 5
            results.append(
                Finding(
                    detector="volume-outlier",
                    title="Large outbound transfer",
                    score=min(95, score),
                    src=item["src"],
                    dst=item["dst"],
                    sport=item["sport"],
                    dport=item["dport"],
                    proto=item["proto"],
                    evidence={
                        "bytes": item["bytes"],
                        "packets": item["packets"],
                        "reference_bytes": int(reference),
                        "basis": basis,
                        "ratio": round(ratio, 1),
                    },
                    tags=["T1048"],
                    first_seen=item["first"],
                    last_seen=item["last"],
                )
            )
        return results

    def _dns_findings(self) -> List[Finding]:
        payload_settings = self.settings
        results: List[Finding] = []
        for base, record in self.dns_bases.items():
            labels = [label for label in record["labels"] if label]
            if record["queries"] < 3 or not labels:
                continue
            longest = max(len(label) for label in labels)
            candidates = [dns.shannon_entropy(label) for label in labels if len(label) >= 20]
            entropy = max(candidates) if candidates else 0.0
            unique = len(labels)
            score = 0
            reasons = []
            if longest >= payload_settings.dns_label_len:
                score += 25
                reasons.append("long labels")
            if entropy >= payload_settings.dns_entropy:
                score += 25
                reasons.append("high entropy labels")
            if unique >= payload_settings.dns_unique_subdomains:
                score += 30
                reasons.append("many unique subdomains")
            if record["qtypes"] & {dns.TXT, dns.NULL, dns.ANY}:
                score += 10
                reasons.append("TXT/NULL queries")
            if record["response_bytes"] >= 4096 or record["max_answer"] >= 512:
                score += 15
                reasons.append("large answers")
            if record["queries"] >= 100:
                score += 15
                reasons.append("query volume")
            strong = unique >= payload_settings.dns_unique_subdomains and bool(
                {"long labels", "high entropy labels", "TXT/NULL queries", "query volume"} & set(reasons)
            )
            if score < 55 or not strong:
                continue
            sources = sorted(record["sources"])
            results.append(
                Finding(
                    detector="dns-tunnel",
                    title="DNS traffic that looks like a tunnel",
                    score=min(100, score),
                    src=sources[0] if len(sources) == 1 else "%d hosts" % len(sources),
                    dst=base,
                    dport=53,
                    proto="udp",
                    evidence={
                        "base_domain": base,
                        "queries": record["queries"],
                        "unique_subdomains": unique,
                        "longest_label": longest,
                        "max_entropy": round(entropy, 2),
                        "reasons": reasons,
                    },
                    tags=["T1071.004", "T1048.003"],
                    first_seen=record["first"],
                    last_seen=record["last"],
                )
            )
        for key, times in self.dns_ports.items():
            src, dst, port, proto = key
            results.append(
                Finding(
                    detector="dns-unusual-port",
                    title="DNS message on a non-standard port",
                    score=70,
                    src=src,
                    dst=dst,
                    dport=port,
                    proto=proto,
                    evidence={"port": port, "queries": len(times), "qname": self.dns_port_names[key]},
                    tags=["T1071.004", "T1571"],
                    first_seen=min(times),
                    last_seen=max(times),
                )
            )
        for (server, client), times in self.nxdomain.items():
            if len(times) < payload_settings.nxdomain_min:
                continue
            results.append(
                Finding(
                    detector="dns-nxdomain",
                    title="Burst of NXDOMAIN answers",
                    score=70 if len(times) < 50 else 80,
                    src=client,
                    dst=server,
                    dport=53,
                    proto="udp",
                    evidence={"nxdomain": len(times)},
                    tags=["T1008", "T1568"],
                    first_seen=min(times),
                    last_seen=max(times),
                )
            )
        return results

    def _event_findings(self) -> List[Finding]:
        findings: List[Finding] = []
        findings += self._scan_findings()
        findings += self._arp_findings()
        findings += self._flag_findings()
        findings += self._icmp_findings()
        findings += self._udp_findings()
        findings += self._beacon_findings()
        return findings

    def _scan_findings(self) -> List[Finding]:
        results = []
        for src, peers in self.scan_attempts.items():
            hosts = {dst for dst, _port in peers}
            ports = {port for _dst, port in peers}
            completed = sum(1 for dst, port in peers if (src, dst, port) in self.scan_answered)
            if len(ports) < self.settings.scan_ports and len(hosts) < self.settings.scan_hosts:
                continue
            score = 70 if len(ports) >= self.settings.scan_ports else 55
            if len(hosts) >= self.settings.scan_hosts:
                score = max(score, 75)
            kind = (
                "vertical+horizontal"
                if len(ports) >= self.settings.scan_ports and len(hosts) >= self.settings.scan_hosts
                else ("vertical" if len(ports) >= self.settings.scan_ports else "horizontal")
            )
            results.append(
                Finding(
                    detector="scan",
                    title="Host contacted many ports or hosts with SYN only",
                    score=min(95, score),
                    src=src,
                    dst=next(iter(hosts)) if len(hosts) == 1 else "%d hosts" % len(hosts),
                    proto="tcp",
                    evidence={
                        "kind": kind,
                        "syn": len(peers),
                        "answered": completed,
                        "distinct_ports": len(ports),
                        "distinct_hosts": len(hosts),
                    },
                    tags=["T1046"],
                    first_seen=self.first_seen,
                    last_seen=self.last_seen,
                )
            )
        return results

    def _arp_findings(self) -> List[Finding]:
        results = []
        for address, macs in self.arp_claims.items():
            if len(macs) < 2:
                continue
            results.append(
                Finding(
                    detector="arp-spoof",
                    title="One IP address announced by several MAC addresses",
                    score=85,
                    src=address,
                    dst=address,
                    proto="arp",
                    evidence={"macs": sorted(macs), "claims": self.arp_counts[address]},
                    tags=["T1557.002"],
                    first_seen=self.arp_first[address],
                    last_seen=self.arp_last[address],
                )
            )
        total = sum(self.arp_mac.values())
        if total >= self.settings.arp_flood_packets and self.arp_mac:
            mac, count = self.arp_mac.most_common(1)[0]
            if count >= total * 0.5:
                results.append(
                    Finding(
                        detector="arp-flood",
                        title="Many ARP packets from one MAC address",
                        score=60 if self.gratuitous < self.settings.arp_flood_packets else 70,
                        src=mac,
                        dst="broadcast",
                        proto="arp",
                        evidence={"arp": count, "total_arp": total, "gratuitous": self.gratuitous},
                        tags=["T1557.002"],
                        first_seen=self.first_seen,
                        last_seen=self.last_seen,
                    )
                )
        return results

    def _flag_findings(self) -> List[Finding]:
        return [
            Finding(
                detector="tcp-anomaly",
                title=kind,
                score=score,
                src=src,
                dst=dst,
                proto="tcp",
                evidence={"packets": count},
                tags=["T1046"],
                first_seen=self.first_seen,
                last_seen=self.last_seen,
            )
            for (src, dst), (score, kind, count) in self.flags.items()
        ]

    def _icmp_findings(self) -> List[Finding]:
        results = []
        for (src, dst), (count, total_payload) in self.icmp_groups.items():
            if count < self.settings.icmp_packets:
                continue
            results.append(
                Finding(
                    detector="icmp-tunnel",
                    title="Many large ICMP packets to one destination",
                    score=min(90, 60 + count // 10),
                    src=src,
                    dst=dst,
                    proto="icmp",
                    evidence={"packets": count, "avg_payload": total_payload // count},
                    tags=["T1095", "T1048"],
                    first_seen=self.first_seen,
                    last_seen=self.last_seen,
                )
            )
        return results

    def _udp_findings(self) -> List[Finding]:
        results = []
        for (src, dst), count in self.udp_groups.items():
            if count < self.settings.udp_flood_packets:
                continue
            results.append(
                Finding(
                    detector="udp-flood",
                    title="Many UDP packets from one source to one destination",
                    score=min(90, 60 + count // 50),
                    src=src,
                    dst=dst,
                    proto="udp",
                    evidence={"packets": count},
                    tags=["T1498"],
                    first_seen=self.udp_first[(src, dst)],
                    last_seen=self.udp_last[(src, dst)],
                )
            )
        return results

    def _beacon_findings(self) -> List[Finding]:
        results = []
        for (src, dst, dport), stamps in self.beacon_times.items():
            if len(stamps) < self.settings.beacon_min_events:
                continue
            ordered = sorted(stamps)
            gaps = [b - a for a, b in zip(ordered, ordered[1:]) if b > a]
            if len(gaps) < 3:
                continue
            mean = statistics.mean(gaps)
            if mean < self.settings.beacon_min_interval:
                continue
            cv = statistics.pstdev(gaps) / mean if mean else 0.0
            known = self.baseline.periodic(src, dst, dport) if self.baseline else None
            if known:
                known_mean = float(known.get("mean_interval", 0.0))
                known_cv = float(known.get("cv", 1.0))
                close = known_mean > 0 and 0.5 * known_mean <= mean <= 1.5 * known_mean
                if close and cv <= max(0.1, known_cv + 0.1):
                    continue
                title, score = "Periodicity changed against baseline", 70
            else:
                if cv > self.settings.beacon_cv:
                    continue
                title, score = "Regular connections to one destination", 65 if cv <= 0.1 else 55
            results.append(
                Finding(
                    detector="beacon",
                    title=title,
                    score=score,
                    src=src,
                    dst=dst,
                    dport=dport,
                    proto="tcp",
                    evidence={
                        "connections": len(stamps),
                        "mean_interval": round(mean, 1),
                        "cv": round(cv, 2),
                        "baseline_known": bool(known),
                    },
                    tags=["T1071", "T1573"],
                    first_seen=ordered[0],
                    last_seen=ordered[-1],
                )
            )
        return results


def stream_file(
    path: str,
    settings: Optional[Settings] = None,
    baseline: Optional[Baseline] = None,
    max_flows: int = DEFAULT_MAX_FLOWS,
) -> StreamingAnalyzer:
    from .capture import read_packets

    analyzer = StreamingAnalyzer(settings, baseline, max_flows)
    for packet in read_packets(path):
        analyzer.feed(packet)
    return analyzer
