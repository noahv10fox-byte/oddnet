"""Detectors for unusual traffic.

Every detector reads parsed packets or flows and returns findings. A finding
carries a score from 0 to 100 and a confidence label. Scores rank work for a
human; they are not proof.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
import statistics
import struct
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Dict, Iterator, List, Optional, Sequence, Tuple

from . import dns
from .baseline import Baseline
from .capture import TH_ACK, TH_SYN, Packet
from .flows import Flow, is_internal

DETECTOR_NAMES = (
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
    "udp-flood",
)

HTTP_PORTS = {80, 8000, 8008, 8080, 8081, 8888, 3128}
TLS_PORTS = {443, 8443, 9443, 4443}
HTTP_METHODS = (
    b"GET ",
    b"POST ",
    b"PUT ",
    b"HEAD ",
    b"DELETE ",
    b"OPTIONS ",
    b"PATCH ",
    b"CONNECT ",
)

# Ports that show up in backdoors, IRC bots and proxies more often than in
# normal business traffic. Port alone is weak evidence, so the score is low.
SUSPICIOUS_PORTS = {
    4444: "common backdoor",
    4445: "common backdoor",
    1337: "common backdoor",
    31337: "Back Orifice",
    12345: "NetBus",
    54321: "backdoor",
    6667: "IRC",
    6668: "IRC",
    6669: "IRC",
    9001: "Tor",
    9050: "Tor proxy",
    1080: "SOCKS",
    5555: "ADB / backdoor",
}

CLEARTEXT_PORTS = {
    21: ("FTP control", 55),
    23: ("Telnet", 60),
    25: ("SMTP", 45),
    110: ("POP3", 50),
    143: ("IMAP", 50),
    513: ("rlogin", 55),
}

CRED_PATTERNS = (
    ("HTTP Basic auth", re.compile(rb"authorization:\s*basic\s+[A-Za-z0-9+/=]{4,}", re.I)),
    ("HTTP password field", re.compile(rb"[?&]password=[^&\s\r\n]{1,64}", re.I)),
    ("FTP login", re.compile(rb"(?:^|\r\n)\s*(?:USER|PASS)\s+\S+", re.I)),
)

REQUEST_LINE = re.compile(rb"^(GET|POST|HEAD|PUT|DELETE|OPTIONS|PATCH|CONNECT) (\S+) HTTP/1\.[01]")
EXECUTABLE_PATH = re.compile(rb"\.(exe|dll|scr|js|vbs|ps1|hta|jar|msi|bat|cmd)(?:[?\s]|$)", re.I)
SCRIPTED_UA = re.compile(
    rb"user-agent:\s*(curl|wget|python-requests|python-urllib|go-http-client|powershell|"
    rb"nmap|masscan|zgrab|libwww-perl|java/\d)",
    re.I,
)
HOST_HEADER = re.compile(rb"host:\s*([^\r\n]+)", re.I)


@dataclass
class Settings:
    min_score: int = 40
    scan_ports: int = 10
    scan_hosts: int = 10
    dns_label_len: int = 40
    dns_entropy: float = 3.6
    dns_unique_subdomains: int = 8
    # New DNS tunnel signals. Weight and threshold are documented inline.
    dns_avg_label_len: int = 20  # weight 15: average label length per query
    dns_labels_per_query: int = 4  # weight 10: average labels per query
    dns_txt_ratio: float = 0.5  # weight 15: share of responses carrying TXT/NULL
    nxdomain_min: int = 20
    large_flow_bytes: int = 1_000_000
    min_outlier_bytes: int = 250_000
    volume_ratio: float = 10.0
    icmp_payload: int = 64
    icmp_packets: int = 20
    udp_flood_packets: int = 100
    arp_flood_packets: int = 50
    beacon_min_events: int = 10
    beacon_cv: float = 0.2
    # Homogeneity of packet sizes across the repeated connections.
    beacon_size_cv: float = 0.2  # weight 20: size coefficient of variation
    beacon_min_interval: float = 5.0
    tcp_estab_repeat_min_flows: int = 6
    tcp_estab_repeat_min_ports: int = 6
    tcp_estab_repeat_max_client_bytes: int = 2_000
    tcp_estab_repeat_max_sources: int = 3
    tcp_attempt_repeat_min_attempts: int = 10
    tcp_attempt_repeat_min_ports: int = 5
    tcp_attempt_repeat_window: float = 43_200.0
    tcp_attempt_repeat_max_sources: int = 3


@dataclass
class Finding:
    detector: str
    title: str
    score: int
    src: str
    dst: str
    sport: int = 0
    dport: int = 0
    proto: str = ""
    evidence: Dict[str, object] = field(default_factory=dict)
    tags: List[str] = field(default_factory=list)
    first_seen: float = 0.0
    last_seen: float = 0.0
    flow_incomplete: bool = False

    @property
    def confidence(self) -> str:
        if self.score >= 75:
            level = 2
        elif self.score >= 55:
            level = 1
        else:
            level = 0
        if self.flow_incomplete:
            level = max(0, level - 1)
        return ("low", "medium", "high")[level]

    @property
    def fingerprint(self) -> str:
        raw = "%s|%s|%s|%d|%d" % (self.detector, self.src, self.dst, self.sport, self.dport)
        return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:16]

    def to_dict(self) -> dict:
        return {
            "detector": self.detector,
            "title": self.title,
            "score": self.score,
            "confidence": self.confidence,
            "fingerprint": self.fingerprint,
            "src": self.src,
            "dst": self.dst,
            "sport": self.sport,
            "dport": self.dport,
            "proto": self.proto,
            "evidence": self.evidence,
            "tags": self.tags,
            "first_seen": round(self.first_seen, 6),
            "last_seen": round(self.last_seen, 6),
            "flow_incomplete": self.flow_incomplete,
        }


@dataclass
class Analysis:
    packets: List[Packet]
    flows: Dict[Tuple[str, str, int, int, str], Flow]
    findings: List[Finding]
    total_bytes: int = 0
    first_seen: float = 0.0
    last_seen: float = 0.0
    baseline_hosts: int = 0
    flow_count: int = 0

    @property
    def n_flows(self) -> int:
        return self.flow_count or len(self.flows)

    @property
    def duration(self) -> float:
        return max(0.0, self.last_seen - self.first_seen)


def analyze(
    packets: Sequence[Packet],
    settings: Optional[Settings] = None,
    baseline: Optional[Baseline] = None,
    max_flows: int = 5000,
) -> Analysis:
    from .engine import StreamingAnalyzer

    settings = settings or Settings()
    packet_list = list(packets)
    analyzer = StreamingAnalyzer(settings, baseline, max_flows)
    for packet in packet_list:
        analyzer.feed(packet)
    flows = dict(analyzer.flows)
    findings = analyzer.finish()
    times = [p.ts for p in packet_list]
    return Analysis(
        packets=packet_list,
        flows=flows,
        findings=findings,
        total_bytes=analyzer.total_bytes,
        first_seen=analyzer.first_seen if analyzer.first_seen else (min(times) if times else 0.0),
        last_seen=analyzer.last_seen if analyzer.last_seen else (max(times) if times else 0.0),
        baseline_hosts=len(baseline.hosts) if baseline else 0,
        flow_count=analyzer.flow_count,
    )


def _as_int(value: object) -> int:
    return value if isinstance(value, int) else 0


def _dedupe(findings: Sequence[Finding]) -> List[Finding]:
    best: Dict[Tuple[str, str, str, int], Finding] = {}
    for finding in findings:
        key = (finding.detector, finding.src, finding.dst, finding.dport)
        current = best.get(key)
        if current is None or finding.score > current.score:
            best[key] = finding
    return list(best.values())


def _payload(flow: Flow) -> bytes:
    """Reassembled bytes when we have them, else the first packet payload."""
    if flow.stream:
        return flow.stream
    return flow.samples[0] if flow.samples else b""


def _iter_dns(
    packets: Sequence[Packet],
    flows: Dict[Tuple[str, str, int, int, str], Flow],
    only_port: Optional[int] = 53,
) -> Iterator[Tuple[str, str, int, int, str, float, "dns.DnsMessage"]]:
    """Yield DNS messages, reassembling DNS over TCP."""
    done = set()
    for packet in packets:
        if packet.proto not in ("udp", "tcp"):
            continue
        if only_port is not None and only_port not in (packet.sport, packet.dport):
            continue
        if packet.proto == "udp":
            message = dns.parse_message(packet.payload)
            if message is not None:
                yield packet.src, packet.dst, packet.sport, packet.dport, "udp", packet.ts, message
            continue
        key = (packet.src, packet.dst, packet.sport, packet.dport, "tcp")
        if key in done:
            continue
        done.add(key)
        flow = flows.get(key)
        if flow is None or len(flow.stream) < 2:
            continue
        length = struct.unpack("!H", flow.stream[:2])[0]
        message = dns.parse_message(flow.stream[2 : 2 + length])
        if message is not None:
            yield packet.src, packet.dst, packet.sport, packet.dport, "tcp", packet.ts, message


def _signature(payload: bytes) -> Optional[str]:
    head = payload[:16]
    if head.startswith(HTTP_METHODS) or head.startswith(b"HTTP/1."):
        return "http"
    if (
        len(payload) >= 9
        and payload[0] == 0x16
        and payload[1] == 0x03
        and payload[2] <= 0x04
        and payload[5] in (0x01, 0x02)
    ):
        return "tls"
    if head.startswith(b"SSH-"):
        return "ssh"
    return None


def tls_sni(payload: bytes) -> Optional[str]:
    """Return the SNI of a TLS ClientHello, "" when it has none, None if not a hello."""
    try:
        if len(payload) < 9 or payload[0] != 0x16 or payload[5] != 0x01:
            return None
        body = payload[9:]
        if len(body) < 35:
            return None
        offset = 34
        session_len = body[offset]
        offset += 1 + session_len
        cipher_len = struct.unpack("!H", body[offset : offset + 2])[0]
        offset += 2 + cipher_len
        compression_len = body[offset]
        offset += 1 + compression_len
        if offset + 2 > len(body):
            return ""
        extensions_len = struct.unpack("!H", body[offset : offset + 2])[0]
        offset += 2
        end = min(len(body), offset + extensions_len)
        while offset + 4 <= end:
            ext_type, ext_len = struct.unpack("!HH", body[offset : offset + 4])
            offset += 4
            if ext_type == 0:
                data = body[offset : offset + ext_len]
                if len(data) >= 5 and data[2] == 0:
                    name_len = struct.unpack("!H", data[3:5])[0]
                    return data[5 : 5 + name_len].decode("latin-1").lower()
                return ""
            offset += ext_len
    except (IndexError, struct.error):
        return None
    return ""


def _port_mismatch(flows: Dict[tuple, Flow], settings: Settings) -> List[Finding]:
    groups: Dict[tuple, Finding] = {}
    for flow in flows.values():
        if flow.proto != "tcp":
            continue
        signature = _signature(_payload(flow))
        if signature is None:
            continue
        if signature == "http" and flow.dport in TLS_PORTS:
            score, title = 65, "Plaintext HTTP on a TLS port"
        elif signature == "http" and flow.dport not in HTTP_PORTS:
            score, title = 35, "HTTP on an unusual port"
        elif signature == "tls" and flow.dport in HTTP_PORTS:
            score, title = 35, "TLS on a plaintext HTTP port"
        elif signature == "tls" and flow.dport not in TLS_PORTS:
            score, title = 30, "TLS on an unusual port"
        elif signature == "ssh" and flow.dport != 22:
            score, title = 30, "SSH on an unusual port"
        else:
            continue
        key = (flow.src, flow.dst, flow.dport, title)
        finding = groups.get(key)
        if finding is None:
            groups[key] = Finding(
                detector="port-mismatch",
                title=title,
                score=score,
                src=flow.src,
                dst=flow.dst,
                sport=flow.sport,
                dport=flow.dport,
                proto=flow.proto,
                evidence={"protocol": signature, "port": flow.dport, "flows": 1, "bytes": flow.bytes},
                tags=["T1571"],
                first_seen=flow.first_seen,
                last_seen=flow.last_seen,
            )
        else:
            finding.evidence["flows"] = _as_int(finding.evidence["flows"]) + 1
            finding.evidence["bytes"] = _as_int(finding.evidence["bytes"]) + flow.bytes
            finding.first_seen = min(finding.first_seen, flow.first_seen)
            finding.last_seen = max(finding.last_seen, flow.last_seen)
    return list(groups.values())


def _cleartext_credentials(flows: Dict[tuple, Flow], settings: Settings) -> List[Finding]:
    findings = []
    for flow in flows.values():
        if flow.proto != "tcp" or not flow.samples:
            continue
        payload = _payload(flow)
        for kind, pattern in CRED_PATTERNS:
            if kind == "FTP login" and 21 not in (flow.sport, flow.dport):
                continue
            if kind == "HTTP password field":
                http_like = flow.dport in HTTP_PORTS or b"HTTP/" in payload
                if not http_like:
                    continue
            if not pattern.search(payload):
                continue
            score = 70 if kind == "HTTP Basic auth" else 65 if kind == "HTTP password field" else 60
            findings.append(
                Finding(
                    detector="cleartext-credentials",
                    title="Login or password sent in cleartext",
                    score=score,
                    src=flow.src,
                    dst=flow.dst,
                    sport=flow.sport,
                    dport=flow.dport,
                    proto=flow.proto,
                    evidence={"kind": kind, "bytes": flow.bytes, "value": "<redacted>"},
                    tags=["T1040", "T1552.001"],
                    first_seen=flow.first_seen,
                    last_seen=flow.last_seen,
                )
            )
            break
    return findings


def _cleartext_protocols(flows: Dict[tuple, Flow], settings: Settings) -> List[Finding]:
    findings = []
    for flow in flows.values():
        if flow.proto != "tcp" or not flow.samples:
            continue
        port = flow.dport if flow.dport in CLEARTEXT_PORTS else flow.sport
        if port not in CLEARTEXT_PORTS:
            continue
        name, score = CLEARTEXT_PORTS[port]
        findings.append(
            Finding(
                detector="cleartext-protocol",
                title="%s session in cleartext" % name,
                score=score,
                src=flow.src,
                dst=flow.dst,
                sport=flow.sport,
                dport=flow.dport,
                proto=flow.proto,
                evidence={"protocol": name, "bytes": flow.bytes},
                tags=["T1040"],
                first_seen=flow.first_seen,
                last_seen=flow.last_seen,
            )
        )
    return findings


def _suspicious_ports(flows: Dict[tuple, Flow], settings: Settings) -> List[Finding]:
    findings = []
    for flow in flows.values():
        if flow.proto not in ("tcp", "udp") or flow.dport not in SUSPICIOUS_PORTS:
            continue
        if flow.bytes == 0:
            continue
        score = 70 if flow.samples else 60
        findings.append(
            Finding(
                detector="suspicious-port",
                title="Traffic to a port seen in backdoors and bots",
                score=score,
                src=flow.src,
                dst=flow.dst,
                sport=flow.sport,
                dport=flow.dport,
                proto=flow.proto,
                evidence={"port": flow.dport, "use": SUSPICIOUS_PORTS[flow.dport], "bytes": flow.bytes},
                tags=["T1571"],
                first_seen=flow.first_seen,
                last_seen=flow.last_seen,
            )
        )
    return findings


def _http_anomalies(flows: Dict[tuple, Flow], settings: Settings) -> List[Finding]:
    findings = []
    for flow in flows.values():
        if flow.proto != "tcp" or not flow.samples:
            continue
        request = _payload(flow)
        match = REQUEST_LINE.match(request)
        if not match:
            continue
        headers = request[:2048]
        title, score = None, 0
        if EXECUTABLE_PATH.search(request.split(b"\r\n", 1)[0]):
            title, score = "Executable download over HTTP", 60
        if SCRIPTED_UA.search(headers):
            if score < 55:
                title, score = "HTTP request from a scripted client", 55
        if title is None:
            continue
        host = HOST_HEADER.search(headers)
        if host:
            value = host.group(1).strip().decode("latin-1")
            try:
                ipaddress.ip_address(value.split(":")[0])
            except ValueError:
                pass
            else:
                score = min(95, score + 10)
                title += " to a bare IP"
        findings.append(
            Finding(
                detector="http-anomaly",
                title=title,
                score=score,
                src=flow.src,
                dst=flow.dst,
                sport=flow.sport,
                dport=flow.dport,
                proto=flow.proto,
                evidence={
                    "request": request.split(b"\r\n", 1)[0][:80].decode("latin-1"),
                    "bytes": flow.bytes,
                },
                tags=["T1071.001", "T1105"],
                first_seen=flow.first_seen,
                last_seen=flow.last_seen,
            )
        )
    return findings


def _tls_anomalies(flows: Dict[tuple, Flow], settings: Settings) -> List[Finding]:
    findings = []
    for flow in flows.values():
        if flow.proto != "tcp" or not flow.samples:
            continue
        sni = tls_sni(_payload(flow))
        if sni is None:
            continue
        title, score = None, 0
        if not sni:
            title, score = "TLS ClientHello without SNI", 55
        else:
            try:
                ipaddress.ip_address(sni)
                title, score = "TLS server name is a bare IP address", 65
            except ValueError:
                if "." not in sni and dns.shannon_entropy(sni) >= 3.6:
                    title, score = "TLS server name looks random", 55
        if title is None:
            continue
        findings.append(
            Finding(
                detector="tls-anomaly",
                title=title,
                score=score,
                src=flow.src,
                dst=flow.dst,
                sport=flow.sport,
                dport=flow.dport,
                proto=flow.proto,
                evidence={"sni": sni or "<none>", "bytes": flow.bytes},
                tags=["T1071.001"],
                first_seen=flow.first_seen,
                last_seen=flow.last_seen,
            )
        )
    return findings


def beacon_candidates(
    packets: Sequence[Packet],
    settings: Settings,
    baseline: Optional[Baseline] = None,
) -> List[dict]:
    """Return every connection group with its interval and size statistics.

    Signals and weights:
    - regular interval: the gap CV must be at most beacon_cv (default 0.2).
      Weight 30.
    - connection count: at least beacon_min_events (default 10) SYNs.
      Weight 20.
    - size homogeneity: packet size CV at most beacon_size_cv (default 0.2).
      Weight 20.
    - repeated destination: all SYNs go to the same dst:dport. Weight 10.

    Unlike _beacon this keeps groups that fail a threshold, with score 0.
    That is what the evaluation needs to explain a false negative.
    """
    groups: Dict[tuple, List[Tuple[float, int]]] = defaultdict(list)
    for packet in packets:
        if packet.proto != "tcp":
            continue
        if packet.tcp_flags & TH_SYN and not packet.tcp_flags & TH_ACK:
            groups[(packet.src, packet.dst, packet.dport)].append((packet.ts, packet.size))
    candidates = []
    for (src, dst, dport), items in groups.items():
        ordered = sorted(items, key=lambda item: item[0])
        stamps = [item[0] for item in ordered]
        sizes = [item[1] for item in ordered]
        gaps = [later - earlier for earlier, later in zip(stamps, stamps[1:]) if later > earlier]
        mean = statistics.mean(gaps) if gaps else 0.0
        cv = statistics.pstdev(gaps) / mean if mean else 0.0
        size_mean = statistics.mean(sizes) if sizes else 0.0
        size_cv = (statistics.pstdev(sizes) / size_mean) if size_mean else 0.0
        known = baseline.periodic(src, dst, dport) if baseline else None
        reasons = []
        if len(stamps) < settings.beacon_min_events:
            reasons.append("few_events")
        if len(gaps) < 3:
            reasons.append("few_intervals")
        if mean < settings.beacon_min_interval:
            reasons.append("short_interval")
        if not known and cv > settings.beacon_cv:
            reasons.append("high_cv")
        if size_cv > settings.beacon_size_cv:
            reasons.append("variable_size")
        title, score = "", 0
        if not reasons:
            if known:
                known_mean = float(known.get("mean_interval", 0.0))
                known_cv = float(known.get("cv", 1.0))
                close = known_mean > 0 and 0.5 * known_mean <= mean <= 1.5 * known_mean
                if close and cv <= max(0.1, known_cv + 0.1):
                    reasons.append("matches_baseline")
                else:
                    title, score = "Periodicity changed against baseline", 70
            else:
                title, score = "Regular connections to one destination", 65 if cv <= 0.1 else 55
        candidates.append(
            {
                "src": src,
                "dst": dst,
                "dport": dport,
                "connections": len(stamps),
                "mean_interval": mean,
                "cv": cv,
                "size_mean": size_mean,
                "size_cv": size_cv,
                "first_seen": stamps[0] if stamps else 0.0,
                "last_seen": stamps[-1] if stamps else 0.0,
                "score": score,
                "title": title,
                "reasons": reasons,
                "baseline_known": bool(known),
            }
        )
    return candidates


def _tcp_estab_repeat(flows: Dict[tuple, Flow], settings: Settings) -> List[Finding]:
    """Many small completed TCP flows to one external host from many ports.

    A bot that checks in over HTTP or HTTPS often opens a new short connection
    to the same server for every check-in. A normal browser reuses connections
    or contacts many different servers, so this pattern is a useful signal for
    the From-Botnet TCP-Established flows in the CTU corpus.
    """
    groups: Dict[Tuple[str, str, int], List[Flow]] = defaultdict(list)
    dest_sources: Dict[str, set] = defaultdict(set)
    for flow in flows.values():
        if flow.proto != "tcp":
            continue
        if not is_internal(flow.src) or is_internal(flow.dst):
            continue
        if not flow.tcp_flags & TH_SYN or not flow.tcp_flags & TH_ACK:
            continue
        reverse = flows.get((flow.dst, flow.src, flow.dport, flow.sport, "tcp"))
        if reverse is None:
            continue
        if not reverse.tcp_flags & TH_SYN or not reverse.tcp_flags & TH_ACK:
            continue
        if flow.bytes > settings.tcp_estab_repeat_max_client_bytes:
            continue
        groups[(flow.src, flow.dst, flow.dport)].append(flow)
        dest_sources[flow.dst].add(flow.src)

    findings = []
    for (src, dst, dport), items in groups.items():
        ports = {flow.sport for flow in items}
        if len(items) < settings.tcp_estab_repeat_min_flows:
            continue
        if len(ports) < settings.tcp_estab_repeat_min_ports:
            continue
        if len(dest_sources[dst]) > settings.tcp_estab_repeat_max_sources:
            continue
        total_bytes = sum(flow.bytes for flow in items)
        first = min(flow.first_seen for flow in items)
        last = max(flow.last_seen for flow in items)
        findings.append(
            Finding(
                detector="tcp-estab-repeat",
                title="Many small completed TCP flows to one external host",
                score=60,
                src=src,
                dst=dst,
                dport=dport,
                proto="tcp",
                evidence={
                    "connections": len(items),
                    "distinct_ports": len(ports),
                    "avg_client_bytes": int(total_bytes / len(items)),
                    "max_client_bytes": settings.tcp_estab_repeat_max_client_bytes,
                    "internal_sources_for_dst": len(dest_sources[dst]),
                },
                tags=["T1071", "T1571"],
                first_seen=first,
                last_seen=last,
            )
        )
    return findings


def _tcp_attempt_repeat(flows: Dict[tuple, Flow], settings: Settings) -> List[Finding]:
    """Repeated failed TCP connection attempts to one external host.

    A bot that cannot finish the handshake often retries the same service from
    a new source port. A few failed attempts are normal; many attempts from
    several ports in one window are not.
    """
    groups: Dict[Tuple[str, str, int], List[Flow]] = defaultdict(list)
    dest_sources: Dict[str, set] = defaultdict(set)
    for flow in flows.values():
        if flow.proto != "tcp":
            continue
        if not is_internal(flow.src) or is_internal(flow.dst):
            continue
        if not flow.tcp_flags & TH_SYN or flow.tcp_flags & TH_ACK:
            continue
        reverse = flows.get((flow.dst, flow.src, flow.dport, flow.sport, "tcp"))
        if reverse is not None and reverse.tcp_flags & TH_SYN and reverse.tcp_flags & TH_ACK:
            continue
        groups[(flow.src, flow.dst, flow.dport)].append(flow)
        dest_sources[flow.dst].add(flow.src)

    findings = []
    for (src, dst, dport), items in groups.items():
        ports = {flow.sport for flow in items}
        if len(ports) < settings.tcp_attempt_repeat_min_ports:
            continue
        if len(dest_sources[dst]) > settings.tcp_attempt_repeat_max_sources:
            continue
        stamps = sorted(flow.first_seen for flow in items)
        best = 0
        start = 0
        for index, stamp in enumerate(stamps):
            while stamps[start] < stamp - settings.tcp_attempt_repeat_window:
                start += 1
            best = max(best, index - start + 1)
        if best < settings.tcp_attempt_repeat_min_attempts:
            continue
        findings.append(
            Finding(
                detector="tcp-attempt-repeat",
                title="Repeated failed TCP connection attempts to one external host",
                score=60,
                src=src,
                dst=dst,
                dport=dport,
                proto="tcp",
                evidence={
                    "attempts": len(items),
                    "distinct_ports": len(ports),
                    "max_in_window": best,
                    "window_seconds": int(settings.tcp_attempt_repeat_window),
                    "internal_sources_for_dst": len(dest_sources[dst]),
                },
                tags=["T1046"],
                first_seen=stamps[0],
                last_seen=stamps[-1],
            )
        )
    return findings
