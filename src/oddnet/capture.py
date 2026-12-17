"""Read pcap and pcapng files with the standard library only.

The reader is passive: it opens a file, parses frames and yields packets.
It opens no sockets and sends nothing. IPv4 and IPv6 fragments are held until
they are complete, then decoded as one packet.
"""

from __future__ import annotations

import gzip
import io
import socket
import struct
import zlib
from dataclasses import dataclass
from typing import IO, Any, Dict, Iterator, Optional, Tuple, Union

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
MAX_FRAGMENT_PENDING = 128
MAX_FRAGMENT_SIZE = 65535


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
    tcp_seq: int = 0
    src_mac: str = ""
    dst_mac: str = ""
    vlan: Optional[int] = None
    arp_sender_ip: str = ""
    arp_sender_mac: str = ""
    arp_target_ip: str = ""
    arp_op: int = 0
    raw: bytes = b""


@dataclass
class _Fragment:
    ts: float
    src: str
    dst: str
    ident: int
    proto: int
    offset: int
    more: bool
    payload: bytes
    size: int
    src_mac: str
    dst_mac: str
    vlan: Optional[int]


def read_packets(path: str) -> Iterator[Packet]:
    """Yield packets from a .pcap, .pcapng or gzipped capture."""
    with open(path, "rb") as raw:
        head = raw.read(4)
        if head[:2] == b"\x1f\x8b":
            raw.seek(0)
            try:
                with gzip.open(raw, "rb") as gz:
                    yield from _read_stream(gz)
            except (OSError, EOFError, zlib.error) as exc:
                raise CaptureError(f"cannot read gzip stream: {exc}") from None
            return
        raw.seek(0)
        yield from _read_stream(raw)


def packets_from_bytes(blob: bytes) -> list:
    """Parse an in-memory capture (used by tests and the demo)."""
    return list(_read_stream(io.BytesIO(blob)))


def _read_stream(stream: Any) -> Iterator[Packet]:
    head = stream.read(4)
    if len(head) < 4:
        raise CaptureError("empty capture")
    fragments: Dict[Tuple[str, str, int, int], dict] = {}
    if head == b"\x0a\x0d\x0d\x0a":
        stream.seek(0)
        yield from _iter_pcapng(stream, fragments)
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
        item = _decode(ts_sec + ts_frac / scale, network, data)
        packet = _resolve_fragment(item, fragments)
        if packet is not None:
            packet.raw = data
            yield packet


def _iter_pcapng(stream: IO[bytes], fragments: Dict[Tuple[str, str, int, int], dict]) -> Iterator[Packet]:
    endian: Optional[str] = None
    previous_endian: Optional[str] = None
    while True:
        type_bytes = stream.read(4)
        if type_bytes == b"":
            break
        if len(type_bytes) < 4:
            raise CaptureError("truncated pcapng block")
        # The first block of a file/section must be a Section Header Block.
        # Its type is the same in both byte orders.
        if type_bytes != b"\x0a\x0d\x0d\x0a":
            raise CaptureError("expected a pcapng section header block")

        prefix = stream.read(8)
        if len(prefix) < 8:
            raise CaptureError("truncated pcapng section header")
        bom = prefix[4:8]
        if bom == b"M<+\x1a":
            endian = "<"
        elif bom == b"\x1a+<M":
            endian = ">"
        else:
            raise CaptureError("bad pcapng byte-order magic")
        if previous_endian is not None and endian != previous_endian:
            raise CaptureError("mixed byte order in pcapng")
        previous_endian = endian
        total = struct.unpack(endian + "I", prefix[0:4])[0]
        if total < 28 or total > MAX_BLOCK:
            raise CaptureError("bad pcapng section header")
        _read_exact(stream, total - 12)

        interfaces = []
        while True:
            head = stream.read(8)
            if len(head) == 0:
                return
            if len(head) < 8:
                raise CaptureError("truncated pcapng block")
            block_type, block_len = struct.unpack(endian + "II", head)
            if block_type == 0x0A0D0D0A:
                stream.seek(-8, 1)
                break
            if block_len < 12 or block_len % 4 or block_len > MAX_BLOCK:
                raise CaptureError("bad pcapng block length")
            body = _read_exact(stream, block_len - 12)
            _read_exact(stream, 4)
            if block_type == 1:
                if len(body) >= 8:
                    linktype = struct.unpack(endian + "H", body[0:2])[0]
                    interfaces.append((linktype, _tsresol(body[8:], endian)))
            elif block_type == 6:
                if len(body) >= 20:
                    iface, ts_high, ts_low, caplen = struct.unpack(endian + "IIII", body[:16])
                    if iface < len(interfaces):
                        linktype, tsresol = interfaces[iface]
                        data = body[20 : 20 + caplen]
                        ts = _pcapng_time(ts_high, ts_low, tsresol)
                        item = _decode(ts, linktype, data)
                        packet = _resolve_fragment(item, fragments)
                        if packet is not None:
                            packet.raw = data
                            yield packet
            elif block_type == 3:
                if interfaces and len(body) >= 4:
                    linktype, _ts = interfaces[0]
                    caplen = struct.unpack(endian + "I", body[:4])[0]
                    data = body[4 : 4 + caplen]
                    item = _decode(ts, linktype, data)
                    packet = _resolve_fragment(item, fragments)
                    if packet is not None:
                        packet.raw = data
                        yield packet


def _read_exact(stream: IO[bytes], count: int) -> bytes:
    data = stream.read(count)
    if len(data) < count:
        raise CaptureError("truncated capture")
    return data


def _tsresol(options: bytes, endian: str) -> int:
    offset = 0
    while offset + 4 <= len(options):
        code, length = struct.unpack(endian + "HH", options[offset : offset + 4])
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
        return ticks / float(10**tsresol)
    return ticks / float(2 ** (tsresol & 0x7F))


def _resolve_fragment(
    item: Optional[Union[Packet, _Fragment]],
    pending: Dict[Tuple[str, str, int, int], dict],
) -> Optional[Packet]:
    if item is None or isinstance(item, Packet):
        return item
    complete = _collect_fragment(item, pending)
    if complete is None:
        return None
    return _decode_l4(
        complete.ts,
        complete.src,
        complete.dst,
        complete.proto,
        complete.payload,
        complete.size,
        complete.src_mac,
        complete.dst_mac,
        complete.vlan,
    )


def _collect_fragment(
    fragment: _Fragment,
    pending: Dict[Tuple[str, str, int, int], dict],
) -> Optional[_Fragment]:
    key = (fragment.src, fragment.dst, fragment.ident, fragment.proto)
    if len(pending) > MAX_FRAGMENT_PENDING:
        pending.clear()
    entry = pending.get(key)
    if entry is None:
        entry = pending[key] = {"parts": {}, "total": None, "meta": fragment, "bytes": 0}
    entry["parts"][fragment.offset] = (fragment.more, fragment.payload)
    entry["bytes"] += len(fragment.payload)
    if entry["bytes"] > MAX_FRAGMENT_SIZE * 4:
        pending.pop(key, None)
        return None
    if not fragment.more:
        entry["total"] = fragment.offset + len(fragment.payload)
    total = entry["total"]
    if total is None or total > MAX_FRAGMENT_SIZE:
        return None
    covered = 0
    for offset in sorted(entry["parts"]):
        _more, payload = entry["parts"][offset]
        if offset > covered:
            return None
        covered = max(covered, offset + len(payload))
    if covered < total:
        return None
    data = bytearray(total)
    for offset, (_more, payload) in entry["parts"].items():
        data[offset : offset + len(payload)] = payload
    meta = entry["meta"]
    pending.pop(key, None)
    return _Fragment(
        ts=meta.ts,
        src=meta.src,
        dst=meta.dst,
        ident=meta.ident,
        proto=meta.proto,
        offset=0,
        more=False,
        payload=bytes(data),
        size=total,
        src_mac=meta.src_mac,
        dst_mac=meta.dst_mac,
        vlan=meta.vlan,
    )


def _decode(ts: float, linktype: int, data: bytes) -> Optional[Union[Packet, _Fragment]]:
    if linktype == 1:
        return _decode_ethernet(ts, data)
    if linktype in (101, 228):
        ethertype = 0x0800 if data and data[0] >> 4 == 4 else 0x86DD
        return _decode_l3(ts, data, 0, ethertype, "", "", None)
    if linktype == 113 and len(data) >= 16:
        return _decode_l3(ts, data, 16, struct.unpack("!H", data[14:16])[0], "", "", None)
    return None


def _mac(raw: bytes) -> str:
    return ":".join("%02x" % byte for byte in raw)


def _decode_ethernet(ts: float, data: bytes) -> Optional[Union[Packet, _Fragment]]:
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
        tci, ethertype = struct.unpack("!HH", data[offset : offset + 4])
        vlan = tci & 0x0FFF
        offset += 4
    return _decode_l3(ts, data, offset, ethertype, src_mac, dst_mac, vlan)


def _decode_l3(ts, data, offset, ethertype, src_mac, dst_mac, vlan) -> Optional[Union[Packet, _Fragment]]:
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


def _decode_ipv4(ts, data, src_mac, dst_mac, vlan) -> Optional[Union[Packet, _Fragment]]:
    if len(data) < 20 or data[0] >> 4 != 4:
        return None
    ihl = (data[0] & 0x0F) * 4
    if ihl < 20 or len(data) < ihl:
        return None
    total = struct.unpack("!H", data[2:4])[0]
    ident = struct.unpack("!H", data[4:6])[0]
    protocol = data[9]
    flags_offset = struct.unpack("!H", data[6:8])[0]
    fragment_offset = (flags_offset & 0x1FFF) * 8
    more_fragments = bool(flags_offset & 0x2000)
    src = socket.inet_ntoa(data[12:16])
    dst = socket.inet_ntoa(data[16:20])
    if total and total >= ihl:
        body = data[ihl:total] if total <= len(data) else data[ihl:]
    else:
        body = b""
    if fragment_offset or more_fragments:
        if more_fragments and (fragment_offset % 8):
            return None
        if more_fragments and (len(body) % 8):
            return None
        return _Fragment(
            ts=ts,
            src=src,
            dst=dst,
            ident=ident,
            proto=protocol,
            offset=fragment_offset,
            more=more_fragments,
            payload=body,
            size=total,
            src_mac=src_mac,
            dst_mac=dst_mac,
            vlan=vlan,
        )
    return _decode_l4(ts, src, dst, protocol, body, total, src_mac, dst_mac, vlan)


def _decode_ipv6(ts, data, src_mac, dst_mac, vlan) -> Optional[Union[Packet, _Fragment]]:
    if len(data) < 40 or data[0] >> 4 != 6:
        return None
    length = struct.unpack("!H", data[4:6])[0]
    next_header = data[6]
    src = socket.inet_ntop(socket.AF_INET6, data[8:24])
    dst = socket.inet_ntop(socket.AF_INET6, data[24:40])
    if length:
        body = data[40 : 40 + length] if (40 + length) <= len(data) else data[40:]
    else:
        body = b""
    while next_header in (0, 43, 60, 44) and len(body) >= 8:
        if next_header == 44:
            frag_next, reserved, offset_flags, ident = struct.unpack("!BBHI", body[:8])
            # RFC 8200: the reserved byte and the two reserved bits in the
            # offset field must be zero; a fragment carrying them is malformed.
            if reserved != 0 or (offset_flags & 0x06) != 0:
                return None
            # Non-final fragments must carry a multiple of eight bytes.
            if (offset_flags & 1) and (len(body) - 8) % 8:
                return None
            return _Fragment(
                ts=ts,
                src=src,
                dst=dst,
                ident=ident,
                proto=frag_next,
                offset=(offset_flags >> 3) * 8,
                more=bool(offset_flags & 1),
                payload=body[8:],
                size=40 + length - 8,
                src_mac=src_mac,
                dst_mac=dst_mac,
                vlan=vlan,
            )
        next_header, step = body[0], (body[1] + 1) * 8
        body = body[step:]
    return _decode_l4(ts, src, dst, next_header, body, 40 + length, src_mac, dst_mac, vlan)


def _decode_l4(ts, src, dst, protocol, body, size, src_mac, dst_mac, vlan) -> Optional[Packet]:
    base = dict(ts=ts, src=src, dst=dst, size=size, src_mac=src_mac, dst_mac=dst_mac, vlan=vlan)
    if protocol == 6:
        if len(body) < 20:
            return Packet(proto="tcp", **base)
        sport, dport, seq, _ack, offset_flags = struct.unpack("!HHIIH", body[:14])
        header_len = (offset_flags >> 12) * 4
        flags = offset_flags & 0x1FF
        if header_len < 20 or header_len > 60 or header_len % 4:
            payload = b""
        else:
            payload = body[header_len:] if header_len <= len(body) else b""
        return Packet(
            proto="tcp", sport=sport, dport=dport, tcp_flags=flags, tcp_seq=seq, payload=payload, **base
        )
    if protocol == 17:
        if len(body) < 8:
            return Packet(proto="udp", **base)
        sport, dport, length = struct.unpack("!HHH", body[:6])
        payload = body[8:length] if length >= 8 else body[8:]
        return Packet(
            proto="udp", sport=sport, dport=dport, payload=payload, **base
        )
    if protocol == 1:
        payload = body[8:] if len(body) >= 8 else b""
        return Packet(proto="icmp", payload=payload, **base)
    if protocol == 58:
        payload = body[8:] if len(body) >= 8 else b""
        return Packet(proto="icmpv6", payload=payload, **base)
    return Packet(proto="ip-%d" % protocol, **base)


def read_pcap_format(path: str) -> tuple:
    """Return (endian, timestamp_scale, global_header_bytes) for a capture."""
    with open(path, "rb") as stream:
        head = stream.read(4)
        if head == b"\x0a\x0d\x0d\x0a":
            linktype = _first_pcapng_linktype(path)
            global_header = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype)
            return "<", 1_000_000, global_header
        if head not in PCAP_MAGICS:
            raise CaptureError("not a pcap or pcapng file (bad magic)")
        endian, scale = PCAP_MAGICS[head]
        stream.seek(0)
        global_header = stream.read(24)
        if len(global_header) < 24:
            raise CaptureError("truncated capture")
        return endian, scale, global_header


def _first_pcapng_linktype(path: str) -> int:
    with open(path, "rb") as stream:
        if stream.read(4) != b"\x0a\x0d\x0d\x0a":
            return 1
        prefix = stream.read(8)
        if len(prefix) < 8:
            return 1
        bom = prefix[4:8]
        if bom == b"M<+\x1a":
            endian = "<"
        elif bom == b"\x1a+<M":
            endian = ">"
        else:
            return 1
        total = struct.unpack(endian + "I", prefix[0:4])[0]
        stream.seek(total)
        while True:
            head = stream.read(8)
            if len(head) < 8:
                return 1
            block_type, block_len = struct.unpack(endian + "II", head)
            if block_type == 0x0A0D0D0A:
                prefix = stream.read(8)
                if len(prefix) < 8:
                    return 1
                bom = prefix[4:8]
                endian = "<" if bom == b"M<+\x1a" else ">"
                total = struct.unpack(endian + "I", prefix[0:4])[0]
                stream.seek(total - 12, 1)
                continue
            if block_len < 12 or block_len > MAX_BLOCK:
                return 1
            body = stream.read(block_len - 12)
            stream.read(4)
            if block_type == 1 and len(body) >= 2:
                return struct.unpack(endian + "H", body[0:2])[0]
