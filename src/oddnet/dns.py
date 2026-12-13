"""Small DNS message parser and text helpers."""

from __future__ import annotations

import math
import re
import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

MULTI_LABEL_SUFFIXES = {
    "co.uk",
    "org.uk",
    "ac.uk",
    "com.au",
    "net.au",
    "co.jp",
    "com.br",
    "com.mx",
    "co.za",
    "com.cn",
    "co.nz",
    "com.tr",
    "com.ar",
}

TXT = 16
NULL = 10
ANY = 255

# Question types seen in real traffic. Random binary rarely passes this list.
KNOWN_QTYPES = {
    1,
    2,
    3,
    4,
    5,
    6,
    7,
    8,
    9,
    10,
    11,
    12,
    13,
    14,
    15,
    16,
    17,
    28,
    33,
    35,
    36,
    39,
    41,
    43,
    44,
    46,
    47,
    48,
    50,
    51,
    52,
    53,
    55,
    59,
    60,
    61,
    62,
    63,
    64,
    65,
    99,
    108,
    249,
    250,
    251,
    252,
    253,
    254,
    255,
    256,
    257,
    32768,
    32769,
}
NAME_CHARS = re.compile(r"^[a-z0-9_.-]+$")


@dataclass
class DnsMessage:
    is_response: bool
    qname: str
    qtype: int
    rcode: int
    answers: List[Tuple[int, int]] = field(default_factory=list)

    @property
    def answer_bytes(self) -> int:
        return sum(length for _atype, length in self.answers)

    @property
    def answer_types(self) -> set:
        return {atype for atype, _length in self.answers}


def parse_message(payload: bytes) -> Optional[DnsMessage]:
    if len(payload) < 12:
        return None
    _txid, flags, qdcount, ancount, _nscount, _arcount = struct.unpack("!HHHHHH", payload[:12])
    if qdcount < 1:
        return None
    name, offset = read_name(payload, 12)
    if name is None or offset + 4 > len(payload):
        return None
    qtype, qclass = struct.unpack("!HH", payload[offset : offset + 4])
    offset += 4
    if (flags >> 11) & 0x0F:
        return None
    if qclass not in (1, 3, 4, 255) or qtype not in KNOWN_QTYPES:
        return None
    if not _valid_name(name):
        return None
    answers = []
    for _ in range(min(ancount, 64)):
        _aname, offset = read_name(payload, offset)
        if offset is None or offset + 10 > len(payload):
            break
        atype, _aclass, _ttl, rdlength = struct.unpack("!HHIH", payload[offset : offset + 10])
        offset += 10 + rdlength
        if offset > len(payload):
            break
        answers.append((atype, rdlength))
    return DnsMessage(
        is_response=bool(flags & 0x8000),
        qname=name,
        qtype=qtype,
        rcode=flags & 0x000F,
        answers=answers,
    )


def _valid_name(name: str) -> bool:
    if not name or len(name) > 253 or ".." in name:
        return False
    return bool(NAME_CHARS.match(name))


def read_name(data: bytes, offset: int, depth: int = 0) -> Tuple[Optional[str], int]:
    """Read a DNS name, following compression pointers."""
    labels = []
    end = None
    while True:
        if offset >= len(data) or depth > 16:
            return None, offset
        length = data[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                return None, offset
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            if end is None:
                end = offset + 2
            offset = pointer
            depth += 1
            continue
        offset += 1
        label = data[offset : offset + length]
        if len(label) < length:
            return None, offset
        labels.append(label.decode("latin-1"))
        offset += length
    return ".".join(labels).lower(), (end if end is not None else offset)


def base_domain(name: str) -> str:
    labels = [label for label in name.strip(".").lower().split(".") if label]
    if len(labels) <= 2:
        return ".".join(labels)
    if ".".join(labels[-2:]) in MULTI_LABEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def subdomain(name: str) -> str:
    base = base_domain(name)
    if name.endswith("." + base):
        return name[: -len(base) - 1]
    return ""


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: Dict[str, int] = {}
    for char in text:
        counts[char] = counts.get(char, 0) + 1
    total = len(text)
    return -sum((count / total) * math.log2(count / total) for count in counts.values())
