"""Per-host baseline: ports, destinations, volume and periodicity.

A baseline is a JSON file built from a capture you trust. Detectors compare new
traffic against it, so a host's own history sets the reference instead of a
global median.
"""

from __future__ import annotations

import json
import statistics
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Optional, Sequence

from .capture import Packet

VERSION = 1
MAX_PORTS = 100
MAX_DESTINATIONS = 500
MAX_PERIODIC = 200


def interval_stats(times: Sequence[float]) -> Optional[dict]:
    ordered = sorted(times)
    gaps = [later - earlier for earlier, later in zip(ordered, ordered[1:]) if later > earlier]
    if len(gaps) < 3:
        return None
    mean = statistics.mean(gaps)
    if mean <= 0:
        return None
    return {
        "events": len(ordered),
        "mean_interval": round(mean, 3),
        "cv": round(statistics.pstdev(gaps) / mean, 3),
    }


@dataclass
class Baseline:
    hosts: Dict[str, dict] = field(default_factory=dict)
    version: int = VERSION
    created: str = ""

    @classmethod
    def build(cls, packets: Sequence[Packet]) -> "Baseline":
        hosts: Dict[str, dict] = {}
        syn_times: Dict[tuple, List[float]] = {}
        flow_keys = set()
        for packet in packets:
            if not packet.src or packet.proto in ("", "arp"):
                continue
            host = hosts.get(packet.src)
            if host is None:
                host = hosts[packet.src] = {
                    "ports": {},
                    "destinations": {},
                    "bytes": 0,
                    "flows": 0,
                    "first_seen": packet.ts,
                    "last_seen": packet.ts,
                    "periodicity": {},
                }
            host["bytes"] += packet.size
            host["first_seen"] = min(host["first_seen"], packet.ts)
            host["last_seen"] = max(host["last_seen"], packet.ts)
            if packet.dport:
                port = str(packet.dport)
                host["ports"][port] = host["ports"].get(port, 0) + 1
            host["destinations"][packet.dst] = host["destinations"].get(packet.dst, 0) + 1
            if packet.proto in ("tcp", "udp", "icmp", "icmpv6"):
                flow_keys.add((packet.src, packet.dst, packet.sport, packet.dport, packet.proto))
            if packet.proto == "tcp" and packet.tcp_flags & 0x02 and not packet.tcp_flags & 0x10:
                syn_times.setdefault((packet.src, packet.dst, packet.dport), []).append(packet.ts)

        for src, _dst, _sport, _dport, _proto in flow_keys:
            if src in hosts:
                hosts[src]["flows"] += 1

        for (src, dst, dport), times in syn_times.items():
            stats = interval_stats(times)
            if stats is None or src not in hosts or stats["cv"] > 0.25:
                continue
            hosts[src]["periodicity"]["%s:%d" % (dst, dport)] = stats

        for host in hosts.values():
            host["ports"] = dict(sorted(host["ports"].items(), key=lambda item: -item[1])[:MAX_PORTS])
            host["destinations"] = dict(
                sorted(host["destinations"].items(), key=lambda item: -item[1])[:MAX_DESTINATIONS]
            )
            host["periodicity"] = dict(list(host["periodicity"].items())[:MAX_PERIODIC])
            host["bytes"] = int(host["bytes"])
            host["flows"] = int(host["flows"])
        return cls(hosts=hosts, created=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))

    def host(self, address: str) -> Optional[dict]:
        return self.hosts.get(address)

    def periodic(self, address: str, dst: str, dport: int) -> Optional[dict]:
        host = self.hosts.get(address)
        if not host:
            return None
        return host.get("periodicity", {}).get("%s:%d" % (dst, dport))

    def knows_destination(self, address: str, dst: str) -> bool:
        host = self.hosts.get(address)
        return bool(host and dst in host.get("destinations", {}))

    def to_dict(self) -> dict:
        return {"version": self.version, "created": self.created, "hosts": self.hosts}

    @classmethod
    def from_dict(cls, data: dict) -> "Baseline":
        if not isinstance(data, dict) or not isinstance(data.get("hosts"), dict):
            raise ValueError("baseline file has no hosts map")
        return cls(
            hosts=data["hosts"],
            version=int(data.get("version", VERSION)),
            created=str(data.get("created", "")),
        )

    def save(self, path: str) -> None:
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(self.to_dict(), handle, indent=2, sort_keys=True)
            handle.write("\n")

    @classmethod
    def load(cls, path: str) -> "Baseline":
        with open(path, encoding="utf-8") as handle:
            return cls.from_dict(json.load(handle))
