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
from .capture import TH_ACK, TH_FIN, TH_SYN, Packet
from .flows import Flow, build_flows, is_internal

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
    tcp_estab_repeat_max_source_bytes: int = 2_000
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
       -åŠw¬ãM|ÑÈZ®Ç.µ8^¶Š%jZÞiÜ«jtè­æ¶¦­æ¶Š%¢ëiºØ€žš¼B‰é]²×hºÚ~Ç­ëž:f—'7E÷6VVãÖw&÷W³ÒçG2À¢Æ7E÷6VVãÖw&÷W²ÓÒçG2À¢¢¢&WGW&âf–æF–æw0  ¦FVböFç5ö×Æ–f–6F–öâ€¢6¶WG3¢6WVVæ6Uµ6¶WEÒÂfÆ÷w3¢F–7EµGWÆU·7G"Â7G"Â–çBÂ–çBÂ7G%ÒÂfÆ÷uÒÂ6WGF–æw3¢6WGF–æw0¢’ÓâÆ—7E´f–æF–æuÓ ¢f–æF–æw3¢Æ—7E´f–æF–æuÒÒµÐ¢6VVã¢6WEµGWÆU·7G"Â7G"Â–çBÂ–çEÕÒÒ6WB‚¢f÷"7&2ÂG7BÂ7÷'BÂG÷'BÂ÷&÷FòÂG2ÂÖW76vR–âö—FW%öFç2‡6¶WG2ÂfÆ÷w2ÂöæÇ•÷÷'CÓS2“ ¢–bæ÷BÖW76vRæ—5÷&W7öç6S ¢6öçF–çVP¢–bÆVâ†ÖW76vRæç7vW'2’ÂæBÖW76vRæç7vW%ö'—FW2Â#C ¢6öçF–çVP¢¶W’Ò‡7&2ÂG7BÂ7÷'BÂG÷'B¢–b¶W’–â6VVã ¢6öçF–çVP¢6VVâæFB†¶W’¢f–æF–æw2æVæB€¢f–æF–ær€¢FWFV7F÷#Ò&Fç2Ö×Æ–f–6F–öâ"À¢F—FÆSÒ$Då2&W7öç6Rv—F‚Öç’÷"Æ&vRç7vW'2"À¢66÷&SÓsÀ¢7&3×7&2À¢G7CÖG7BÀ¢7÷'C×7÷'BÀ¢G÷'CÖG÷'BÀ¢&÷FóÒ'VG"À¢Wf–FVæ6S×²&ç7vW'2#¢ÆVâ†ÖW76vRæç7vW'2’Â&ç7vW%ö'—FW2#¢ÖW76vRæç7vW%ö'—FW7ÒÀ¢Fw3Õ²%CsãB%ÒÀ¢f—'7E÷6VVã×G2À¢Æ7E÷6VVã×G2À¢¢¢&WGW&âf–æF–æw0  ¦FVb÷VGöfÆööB‡6¶WG3¢6WVVæ6Uµ6¶WEÒÂ6WGF–æw3¢6WGF–æw2’ÓâÆ—7E´f–æF–æuÓ ¢w&÷W3¢F–7EµGWÆU·7G"Â7G%ÒÂ–çEÒÒFVfVÇFF–7B†–çB¢f—'7C¢F–7EµGWÆU·7G"Â7G%ÒÂfÆöEÒÒ·Ð¢Æ7C¢F–7EµGWÆU·7G"Â7G%ÒÂfÆöEÒÒ·Ð¢f÷"6¶WB–â6¶WG3 ¢–b6¶WBç&÷FòÒ'VG# ¢6öçF–çVP¢¶W’Ò‡6¶WBç7&2Â6¶WBæG7B¢w&÷W5¶¶W•Ò³Ò¢–b¶W’æ÷B–âf—'7B÷"6¶WBçG2Âf—'7E¶¶W•Ó ¢f—'7E¶¶W•ÒÒ6¶WBçG0¢–b¶W’æ÷B–âÆ7B÷"6¶WBçG2âÆ7E¶¶W•Ó ¢Æ7E¶¶W•ÒÒ6¶WBçG0¢f–æF–æw3¢Æ—7E´f–æF–æuÒÒµÐ¢f÷"‡7&2ÂG7B’Â6÷VçB–âw&÷W2æ—FV×2‚“ ¢–b6÷VçBÂ6WGF–æw2çVGöfÆööE÷6¶WG3 ¢6öçF–çVP¢f–æF–æw2æVæB€¢f–æF–ær€¢FWFV7F÷#Ò'VGÖfÆööB"À¢F—FÆSÒ$Öç’TE6¶WG2g&öÒöæR6÷W&6RFòöæRFW7F–æF–öâ"À¢66÷&SÖÖ–âƒ“Âc²6÷VçBòòS’À¢7&3×7&2À¢G7CÖG7BÀ¢&÷FóÒ'VG"À¢Wf–FVæ6S×²'6¶WG2#¢6÷VçGÒÀ¢Fw3Õ²%CC“‚%ÒÀ¢f—'7E÷6VVãÖf—'7E²‡7&2ÂG7B•ÒÀ¢Æ7E÷6VVãÖÆ7E²‡7&2ÂG7B•ÒÀ¢¢¢&WGW&âf–æF–æw0