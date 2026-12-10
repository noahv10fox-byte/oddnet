"""Named detection profiles.

`balanced` is the default. `strict` raises every threshold to cut noise.
`sensitive` lowers them to catch slow or jittered C2, at the cost of more
false positives.
"""

from __future__ import annotations

from dataclasses import replace
from typing import Dict, Tuple

from .detectors import Settings

PROFILE_VALUES: Dict[str, dict] = {
    "strict": {
        "min_score": 60,
        "scan_ports": 15,
        "scan_hosts": 15,
        "dns_unique_subdomains": 12,
        "dns_label_len": 35,
        "nxdomain_min": 30,
        "beacon_min_events": 12,
        "beacon_min_interval": 10.0,
        "arp_flood_packets": 100,
        "large_flow_bytes": 2_000_000,
        "min_outlier_bytes": 500_000,
        "volume_ratio": 15.0,
    },
    "balanced": {},
    "sensitive": {
        "min_score": 40,
        "scan_ports": 6,
        "scan_hosts": 6,
        "dns_unique_subdomains": 5,
        "dns_label_len": 25,
        "dns_entropy": 3.2,
        "nxdomain_min": 10,
        "beacon_min_events": 6,
        "beacon_cv": 0.3,
        "beacon_min_interval": 1.0,
        "arp_flood_packets": 30,
        "large_flow_bytes": 500_000,
        "min_outlier_bytes": 100_000,
        "volume_ratio": 6.0,
    },
}

PROFILES: Tuple[str, ...] = tuple(PROFILE_VALUES)


def settings_for(name: str) -> Settings:
    if name not in PROFILE_VALUES:
        raise ValueError("unknown profile %r (choose from %s)" % (name, ", ".join(PROFILES)))
    return replace(Settings(), **PROFILE_VALUES[name])
