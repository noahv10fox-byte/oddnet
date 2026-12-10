"""Read pcap and pcapng files with the standard library only.

The reader is passive: it opens a file, parses frames and yields packets.
It opens no sockets and sends nothing.
"""

from __future__ import annotations

import gzip
import io
import socket
import struct
from dataclasses import dataclass
from typing import BinaryIO, Iterator, Optional

TH_FIN = 0x01
TH_SYN = 0x02
TH_RST = 0x04
TH_PSH = 0x08
TH_ACK = 0x10

PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),
    b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),
}

MAX_PACKET = 262144
MAX_BLOCK = 256 * 1024 * 1024


class CaptureError(Exception):
    """The file is not a capture we can read."""


@dataclass
class Packet:
    ts: float
    src: str = ""
    dst: str = ""
    sport: int = 0
    dport: int = 0
    proto: str = ""
    size: int = 0
    payload: bytes = b""
    tcp_flags: int = 0
    src_mac: str = ""
    dst_mac: str = ""
    vlan: Optional[int] = None
    arp_sender_ip: str = ""
    arp_sender_mac: str = ""
    arp_target_ip: str = ""
    arp_op: int = 0


def read_packets(path: str) -> Iterator[Packet]:
    """Yield packets from a .pcap, .pcapng or gzipped capture."""
    with open(path, "rb") as raw:
        head = raw.read(4)
        if head[:2] == b"\x1f\x8b":
            raw.seek(0)
            with gzip.open(raw, "rb") as gz:
                yield from _read_stream(gz)
            return
        raw.seek(0)
        yield from _read_stream(raw)


def packets_from_bytes(blob: bytes) -> list:
    """Parse an in-memory capture (used by tests and the demo)."""
    return list(_read_stream(io.BytesIO(blob)))


def _read_stream(stream: BinaryIO) -> Iterator[Packet]:
    head = stream.read(4)
    if len(head) < 4:
        raise CaptureError("empty capture")
    if head == b"\x0a\x0d\x0d\x0a":
        yield from _iter_pcapng(stream)
        return
    if head not in PCAP_MAGICS:
        raise CaptureError("not a pcap or pcapng file (bad magic)")
    endian, scale = PCAP_MAGICS[head]
    rest = stream.read(20)
    if len(rest) < 20:
        raise CaptureError("truncated pcap header")
    network = struct.unpack(endian + "HHiIII", rest)[5]
    while True:
        record = stream.read(16)
        if len(record) < 16:
            break
        ts_sec, ts_frac, caplen, _origlen = struct.unpack(endian + "IIII", record)
        if caplen > MAX_PACKET:
            raise CaptureError("packet length too large")
        data = stream.read(caplen)
        if len(data) < caplen:
            break
        packet = _decode(ts_sec + ts_frac / scale, network, data)
        if packet is not None:
            yield packet


def _iter_pcapng(stream: BinaryIO) -> Iterator[Packet]:
    raw_len = _read_exact(stream, 4)
    bom = _read_exact(stream, 4)
    if bom == b"\x4d\x3c\x2b\x1a":
        endian = "<"
    elif bom == b"\x1a\x2b\x3c\x4d":
        endian = ">"
    else:
        raise CaptureError("bad pcapng byte-order magic")
    total = struct.unpack(endian + "I", raw_len)[0]
    if total < 28 or total > MAX_BLOCK:
        raise CaptureError("bad pcapng section header")
    _read_exact(stream, total - 12)

    interfaces = []  # list of (linktype, tsresol)
    while True:
        head = stream.read(8)
        if len(head) < 8:
            break
        block_type, block_len = struct.unpack(endian + "II", head)
        if block_len < 12 or block_len % 4 or block_len > MAX_BLOCK:
            break
        body = stream.read(block_len - 12)
        if len(body) < block_len - 12:
            break
        stream.read(4)
        if block_type == 1:
            linktype = struct.unpack(endian + "H", body[0:2])[0]
            interfaces.append((linktype, _tsresol(body[8:], endian)))
        elif block_type == 6 and len(body) >= 20:
            iface, ts_high, ts_low, caplen = struct.unpack(endian + "IIII", body[:16])
            if iface >= len(interfaces):
                continue
            linktype, tsresol = interfaces[iface]
            data = body[20:20 + caplen]
            ts = _pcapng_time(ts_high, ts_low, tsresol)
            packet = _decode(ts, linktype, data)
            if packet is not None:
                yield packet
        elif block_type == 3 and body:
            linktype, tsresol = interfaces[0] if interfaces else (1, 6)
            packet = _decode(0.0, linktype, body[4:])
            if packet is not None:
                yield packet


def _read_exact(stream: BinaryIO, count: int) -> bytes:
    data = stream.read(count)
    if len(data) < count:
        raise CaptureError("truncated capture")
    return data


def _tsresol(options: bytes, endian: str) -> int:
    offset = 0
    while offset + 4 <= len(options):
        code, length = struct.unpack(endian + "HH", options[offset:offset + 4])
        offset += 4
        if code == 0:
            break
        if code == 9 and length >= 1:
            return options[offset]
        offset += length + (-length % 4)
    return 6


def _pcapng_time(high: int, low: int, tsresol: int) -> float:
    ticks = (high << 32) | low
    if tsresol < 128:
        return ticks / float(10 ** tsresol)
    return ticks / float(2 ** (tsresol & 0x7F))


def _decode(ts: float, linktype: int, data: bytes) -> Optional[Packet]:
    if linktype == 1:
        return _decode_ethernet(ts, data)
    if linktype in (101, 228):
        return _decode_l3(ts, data, 0, 0x0800 if data and data[0] >> 4 == 4 else 0x86DD, "", "", None)
    if linktype == 113 and len(data) >= 16:
        return _decode_l3(ts, data, 16, struct.unpack("!H", data[14:16])[0], "", "", None)
    return None


def _mac(raw: bytes) -> str:
    return ":".join("%02x" % byte for byte in raw)


def _decode_ethernet(ts: float, data: bytes) -> Optional[Packet]:
    if len(data) < 14:
        return None
    dst_mac = _mac(data[0:6])
    src_mac = _mac(data[6:12])
    ethertype = struct.unpack("!H", data[12:14])[0]
    offset = 14
    vlan = None
    while ethertype in (0x8100, 0x88A8, 0x9100):
        if len(data) < offset + 4:
            return None
        tci, ethertype = struct.unpack("!HH", data[offset:offset + 4])
        vlan = tci & 0x0FFF
        offset += 4
    return _decode_l3(ts, data, offset, ethertype, src_mac, dst_mac, vlan)


def _decode_l3(ts, data, offset, ethertype, src_mac, dst_mac, vlan) -> Optional[Packet]:
    body = data[offset:]
    if ethertype == 0x0806:
        return _decode_arp(ts, body, src_mac, dst_mac)
    if ethertype == 0x0800:
        return _decode_ipv4(ts, body, src_mac, dst_mac, vlan)
    if ethertype == 0x86DD:
        return _decode_ipv6(ts, body, src_mac, dst_mac, vlan)
    return None


def _decode_arp(ts, data, src_mac, dst_mac) -> Optional[Packet]:
    if len(data) < 28:
        return None
    htype, ptype, hlen, plen, op = struct.unpack("!HHBBH", data[:8])
    if htype != 1 or ptype != 0x0800 or hlen != 6 or plen != 4:
        return None
    sender_mac = _mac(data[8:14])
    sender_ip = socket.inet_ntoa(data[14:18])
    target_ip = socket.inet_ntoa(data[24:28])
    return Packet(
        ts=ts,
        src=sender_ip,
        dst=target_ip,
        proto="arp",
        size=len(data),
        src_mac=src_mac or sender_mac,
        dst_mac=dst_mac,
        arp_sender_ip=sender_ip,
        arp_sender_mac=sender_mac,
        arp_target_ip=target_ip,
        arp_op=op,
    )


def _decode_ipv4(ts, data, src_mac, dst_mac, vlan) -> Optional[Packet]:
    if len(data) < 20 or data[0] >> 4 != 4:
        return None
    ihl = (data[0] & 0x0F) * 4
    if ihl < 20 or len(data) < ihl:
        return None
    total = struct.unpack("!H", data[2:4])[0]
    protocol = data[9]
    fragment = struct.unpack("!H", data[6:8])[0] & 0x1FFF
    src = socket.inet_ntoa(data[12:16])
    dst = socket.inet_ntoa(data[16:20])
    body = data[ihl:total] if total >= ihl else data[ihl:]
    if fragment:
        return Packet(ts=ts, src=src, dst=dst, proto="frag", size=total,
                      src_mac=src_mac, dst_mac=dst_mac, vlan=vlan)
    return _decode_l4(ts, src, dst, protocol, body, total, src_mac, dst_mac, vlan)


def _decode_ipv6(ts, data, src_mac, dst_mac, vlan) -> Optional[Packet]:
    if len(data) < 40 or data[0] >> 4 != 6:
        return None
    length = struct.unpack("!H", data[4:6])[0]
    next_header = data[6]
    src = socket.inet_ntop(socket.AF_INET6, data[8:24])
    dst = socket.inet_ntop(socket.AF_INET6, data[24:40])
    body = data[40:40 + length] if length else data[40:]
    while next_header in (0, 43, 44, 60) and len(body) >= 8:
        if next_header == 44:
            next_header, step = body[0], 8
        else:
            next_header, step = body[0], (body[1] + 1) * 8
        body = body[step:]
    return _decode_l4(ts, src, dst, next_header, body, 40 + length, src_mac, dst_mac, vlan)


def _decode_l4(ts, src, dst, protocol, body, size, src_mac, dst_mac, vlan) -> Optional[Packet]:
    base = dict(ts=ts, src=src, dst=dst, size=size, src_mac=src_mac, dst_mac=dst_mac, vlan=vlan)
    if protocol == 6:
        if len(body) < 20:
            return Packet(proto="tcp", **base)
        sport, dport, _seq, _ack, offset_flags = struct.unpack("!HHIIH", body[:14])
        header_len = (offset_flags >> 12) * 4
        flags = offset_flags & 0x1FF
        payload = body[header_len:] if header_len >= 20 else b""
        return Packet(proto="tcp", sport=sport, dport=dport, tcp_flags=flags,
                      payload=payload, **base)
    if protocol == 17:
        if len(body) < 8:
            return Packet(proto="udp", **base)
        sport, dport, length = struct.unpack("!HHH", body[:6])
        payload = body[8:length] if length >= 8 else body[8:]
        return Packet(proto="udp", sport=sport, dport=dport, payload=payload, **base)
    if protocol == 1:
        payload = body[8:] if len(body) >= 8 else b""
        return Packet(proto="icmp", payload=payload, **base)
    if protocol == 58:
        payload = body[8:] if len(body) >= 8 else b""
        return Packet(proto="icmpv6", payload=payload, **base)
    return Packet(proto="ip-%d" % protocol, **base)
