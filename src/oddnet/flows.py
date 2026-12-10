"""Group packets into directional flows."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Dict, List, Sequence, Tuple

from .capture import Packet

MAX_SAMPLES = 3
MAX_SAMPLE_BYTES = 4096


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
    samples: List[bytes] = field(default_factory=list)

    @property
    def key(self) -> Tuple[str, str, int, int, str]:
        return (self.src, self.dst, self.sport, self.dport, self.proto)


def build_flows(packets: Sequence[Packet]) -> Dict[Tuple[str, str, int, int, str], Flow]:
    flows = {}
    for packet in packets:
        if packet.proto not in ("tcp", "udp", "icmp", "icmpv6"):
            continue
        key = (packet.src, packet.dst, packet.sport, packet.dport, packet.proto)
        flow = flows.get(key)
        if flow is None:
            flow = Flow(src=packet.src, dst=packet.dst, sport=packet.sport,
                        dport=packet.dport, proto=packet.proto,
                        first_seen=packet.ts, last_seen=packet.ts)
            flows[key] = flow
        flow.packets += 1
        flow.bytes += packet.size
        flow.tcp_flags |= packet.tcp_flags
        flow.first_seen = min(flow.first_seen, packet.ts)
        flow.last_seen = max(flow.last_seen, packet.ts)
        if packet.payload and len(flow.samples) < MAX_SAMPLES:
            flow.samples.append(packet.payload[:MAX_SAMPLE_BYTES])
    return flows


def is_internal(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return ip.is_private or ip.is_loopback or ip.is_link_local
