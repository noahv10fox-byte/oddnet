"""Group packets into directional flows and reassemble TCP streams."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Dict, List, Sequence, Tuple

from .capture import Packet
from .stream import MAX_SEGMENTS, MAX_STREAM, reassemble_ex

MAX_SAMPLE_BYTES = 4096
Bytes = bytes


@dataclass
class Flow:
    src: str
    dst: str
    sport: int
    dport: int
    proto: str
    packets: int = 0
    bytes: int = 0
    first_seen: float = 0.0
    last_seen: float = 0.0
    tcp_flags: int = 0
    samples: List[Bytes] = field(default_factory=list)
    segments: List[Tuple[int, Bytes]] = field(default_factory=list)
    segment_bytes: int = 0
    segments_dropped: int = 0
    isn: int = -1
    stream: Bytes = b""
    incomplete: bool = False
    incomplete_reason: str = ""
    lost_bytes: int = 0
    conflict: bool = False

    @property
    def key(self) -> Tuple[str, str, int, int, str]:
        return (self.src, self.dst, self.sport, self.dport, self.proto)


def build_flows(packets: Sequence[Packet]) -> Dict[Tuple[str, str, int, int, str], Flow]:
    flows: Dict[Tuple[str, str, int, int, str], Flow] = {}
    for packet in packets:
        if packet.proto not in ("tcp", "udp", "icmp", "icmpv6"):
            continue
        key = (packet.src, packet.dst, packet.sport, packet.dport, packet.proto)
        flow = flows.get(key)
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
            flows[key] = flow
        flow.packets += 1
        flow.bytes += packet.size
        flow.tcp_flags |= packet.tcp_flags
        flow.first_seen = min(flow.first_seen, packet.ts)
        flow.last_seen = max(flow.last_seen, packet.ts)
        if packet.payload and len(flow.samples) < 3:
            flow.samples.append(packet.payload[:MAX_SAMPLE_BYTES])
        if packet.proto == "tcp" and packet.tcp_flags & 0x02 and not packet.tcp_flags & 0x10:
            if flow.isn < 0:
                flow.isn = (packet.tcp_seq + 1) & 0xFFFFFFFF
        if packet.proto == "tcp" and packet.payload:
            if len(flow.segments) < MAX_SEGMENTS and flow.segment_bytes < MAX_STREAM:
                flow.segments.append((packet.tcp_seq, packet.payload))
                flow.segment_bytes += len(packet.payload)
            else:
                flow.segments_dropped += 1
    for flow in flows.values():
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
    return flows


def is_internal(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return ip.is_private or ip.is_loopback or ip.is_link_local
