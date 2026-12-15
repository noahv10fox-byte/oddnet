"""Build a demo capture with known anomalies.

The demo is synthetic and safe: it contains no real hosts and no payloads
that do anything. It exists so tests and the selftest can prove each detector
fires, and so a new user has a file to try.
"""

from __future__ import annotations

import hashlib
import socket
import struct
from typing import List, Optional, Tuple

MAC_A = b"\x02\x00\x00\x00\x00\x0a"
MAC_B = b"\x02\x00\x00\x00\x00\x0b"
MAC_GW = b"\x02\x00\x00\x00\x00\x01"
MAC_BCAST = b"\xff\xff\xff\xff\xff\xff"


def frame(
    payload: bytes,
    ethertype: int = 0x0800,
    vlan: Optional[int] = None,
    src_mac: bytes = MAC_A,
    dst_mac: bytes = MAC_GW,
) -> bytes:
    header = dst_mac + src_mac
    if vlan is not None:
        header += struct.pack("!HH", 0x8100, vlan & 0x0FFF) + struct.pack("!H", ethertype)
    else:
        header += struct.pack("!H", ethertype)
    return header + payload


def ipv4(src: str, dst: str, protocol: int, body: bytes) -> bytes:
    total = 20 + len(body)
    return (
        struct.pack(
            "!BBHHHBBH4s4s",
            0x45,
            0,
            total,
            0,
            0,
            64,
            protocol,
            0,
            socket.inet_aton(src),
            socket.inet_aton(dst),
        )
        + body
    )


def ipv4_fragment(
    src: str, dst: str, protocol: int, body: bytes, ident: int, offset: int = 0, more: bool = False
) -> bytes:
    flags = (0x2000 if more else 0) | (offset // 8)
    total = 20 + len(body)
    return (
        struct.pack(
            "!BBHHHBBH4s4s",
            0x45,
            0,
            total,
            ident,
            flags,
            64,
            protocol,
            0,
            socket.inet_aton(src),
            socket.inet_aton(dst),
        )
        + body
    )


def ipv6_fragment(
    src: str, dst: str, next_header: int, body: bytes, ident: int, offset: int = 0, more: bool = False
) -> bytes:
    offset_flags = ((offset // 8) << 3) | (1 if more else 0)
    fragment = struct.pack("!BBHI", next_header, 0, offset_flags, ident) + body
    return ipv6(src, dst, 44, fragment)


def ipv6(src: str, dst: str, next_header: int, body: bytes) -> bytes:
    payload = (
        struct.pack("!HBB", len(body), next_header, 64)
        + socket.inet_pton(socket.AF_INET6, src)
        + socket.inet_pton(socket.AF_INET6, dst)
        + body
    )
    return struct.pack("!I", 6 << 28) + payload


def tcp(sport: int, dport: int, flags: int, payload: bytes = b"", seq: int = 1000, ack: int = 0) -> bytes:
    header = struct.pack("!HHIIHHHH", sport, dport, seq, ack, (5 << 12) | flags, 8192, 0, 0)
    return header + payload


def udp(sport: int, dport: int, payload: bytes) -> bytes:
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def icmp(type_: int, code: int, payload: bytes) -> bytes:
    return struct.pack("!BBH", type_, code, 0) + payload


def arp(op: int, sender_mac: bytes, sender_ip: str, target_ip: str, target_mac: bytes = b"\x00" * 6) -> bytes:
    return struct.pack(
        "!HHBBH6s4s6s4s",
        1,
        0x0800,
        6,
        4,
        op,
        sender_mac,
        socket.inet_aton(sender_ip),
        target_mac,
        socket.inet_aton(target_ip),
    )


def _dns_name(name: str) -> bytes:
    out = b""
    for label in name.split("."):
        out += bytes([len(label)]) + label.encode("ascii")
    return out + b"\x00"


def dns_query(name: str, qtype: int = 1, txid: int = 0x1234) -> bytes:
    return struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0) + _dns_name(name) + struct.pack("!HH", qtype, 1)


def dns_response(name: str, qtype: int = 1, rdata: bytes = b"", txid: int = 0x1234, rcode: int = 0) -> bytes:
    answer = b"\xc0\x0c" + struct.pack("!HHIH", qtype, 1, 60, len(rdata)) + rdata
    answers = 1 if rdata else 0
    flags = 0x8180 | (rcode & 0x0F)
    return (
        struct.pack("!HHHHHH", txid, flags, 1, answers, 0, 0)
        + _dns_name(name)
        + struct.pack("!HH", qtype, 1)
        + (answer if rdata else b"")
    )


def tls_client_hello(sni: Optional[str] = None) -> bytes:
    """Build a minimal TLS 1.2 ClientHello, with or without SNI."""
    extensions = b""
    if sni is not None:
        name = sni.encode("ascii")
        entry = b"\x00" + struct.pack("!H", len(name)) + name
        extensions += struct.pack("!HH", 0, len(entry) + 2) + struct.pack("!H", len(entry)) + entry
    extensions += struct.pack("!HH", 10, 4) + b"\x00\x02\x00\x1d"
    extensions += struct.pack("!HH", 11, 2) + b"\x01\x00"
    ciphers = b"\x13\x01\x13\x02\x13\x03\xc0\x2b\xc0\x2f"
    body = b"\x03\x03" + b"\x11" * 32 + b"\x00" + struct.pack("!H", len(ciphers)) + ciphers
    body += b"\x01\x00" + struct.pack("!H", len(extensions)) + extensions
    handshake = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


def pcap_bytes(records: List[Tuple[float, bytes]], linktype: int = 1) -> bytes:
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype)
    for ts, data in records:
        seconds = int(ts)
        micros = int(round((ts - seconds) * 1_000_000))
        out += struct.pack("<IIII", seconds, micros, len(data), len(data)) + data
    return out


def pcapng_bytes(records: List[Tuple[float, bytes]], linktype: int = 1) -> bytes:
    def block(block_type: int, body: bytes) -> bytes:
        padding = b"\x00" * (-len(body) % 4)
        total = 12 + len(body) + len(padding)
        return struct.pack("<II", block_type, total) + body + padding + struct.pack("<I", total)

    section = struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)
    interface = struct.pack("<HHI", linktype, 0, 65535)
    out = block(0x0A0D0D0A, section) + block(1, interface)
    for ts, data in records:
        ticks = int(round(ts * 1_000_000))
        body = struct.pack("<IIIII", 0, ticks >> 32, ticks & 0xFFFFFFFF, len(data), len(data)) + data
        out += block(6, body)
    return out


def _connection(records, ts, src, dst, sport, dport, payload, src_mac=MAC_A, dst_mac=MAC_GW):
    records.append((ts, frame(ipv4(src, dst, 6, tcp(sport, dport, 0x02)), src_mac=src_mac, dst_mac=dst_mac)))
    records.append(
        (
            ts + 0.001,
            frame(
                ipv4(dst, src, 6, tcp(dport, sport, 0x12, b"", seq=2000, ack=1001)),
                src_mac=dst_mac,
                dst_mac=src_mac,
            ),
        )
    )
    records.append(
        (
            ts + 0.002,
            frame(
                ipv4(src, dst, 6, tcp(sport, dport, 0x18, payload, seq=1001, ack=2001)),
                src_mac=src_mac,
                dst_mac=dst_mac,
            ),
        )
    )


def demo_records() -> List[Tuple[float, bytes]]:
    records: List[Tuple[float, bytes]] = []
    start = 1700000000.0

    for index in range(20):
        _connection(
            records,
            start + index * 0.6,
            "10.0.0.10",
            "93.184.216.34",
            40000 + index,
            443,
            b"\x16\x03\x01\x00\x50" + b"\x00" * 64,
        )

    _connection(
        records,
        start + 1.0,
        "10.0.0.11",
        "203.0.113.10",
        41000,
        443,
        b"GET /admin HTTP/1.1\r\nHost: intranet.example\r\nAuthorization: Basic dXNlcjpwYXNz\r\n\r\n",
    )

    for index in range(14):
        label = hashlib.sha1(("chunk-%d" % index).encode()).hexdigest()
        name = label + ".t.example.net"
        records.append(
            (
                start + index * 3,
                frame(ipv4("10.0.0.12", "10.0.0.53", 17, udp(50000 + index, 53, dns_query(name, 16)))),
            )
        )
        records.append(
            (
                start + index * 3 + 0.05,
                frame(
                    ipv4(
                        "10.0.0.53",
                        "10.0.0.12",
                        17,
                        udp(53, 50000 + index, dns_response(name, 16, b"A" * 1024)),
                    )
                ),
            )
        )

    for port in range(1, 31):
        records.append(
            (start + 2 + port * 0.01, frame(ipv4("10.0.0.66", "10.0.0.5", 6, tcp(45000, port, 0x02))))
        )

    for index in range(12):
        records.append(
            (
                start + 30 + index,
                frame(ipv4("10.0.0.60", "8.8.8.8", 6, tcp(52000 + index, 13606, 0x02))),
            )
        )

    records.append(
        (
            start + 3.0,
            frame(arp(2, MAC_A, "10.0.0.1", "10.0.0.50"), ethertype=0x0806, src_mac=MAC_A, dst_mac=MAC_BCAST),
        )
    )
    records.append(
        (
            start + 4.0,
            frame(arp(2, MAC_B, "10.0.0.1", "10.0.0.50"), ethertype=0x0806, src_mac=MAC_B, dst_mac=MAC_BCAST),
        )
    )

    for index in range(25):
        records.append(
            (start + 5 + index * 0.2, frame(ipv4("10.0.0.30", "198.51.100.9", 1, icmp(8, 0, b"Z" * 200))))
        )

    for index in range(20):
        records.append(
            (
                start + 6 + index * 0.1,
                frame(
                    ipv4(
                        "10.0.0.20",
                        "198.51.100.7",
                        6,
                        tcp(46000, 8080, 0x18, b"U" * 60000, seq=1000 + index * 60000),
                    )
                ),
            )
        )

    _connection(records, start + 7.0, "10.0.0.40", "198.51.100.20", 47000, 23, b"login: ")
    _connection(records, start + 8.0, "10.0.0.41", "198.51.100.21", 47001, 4444, b"\x00\x01\x02")
    _connection(
        records,
        start + 9.0,
        "10.0.0.42",
        "203.0.113.30",
        47002,
        80,
        b"GET /update.exe HTTP/1.1\r\nHost: 203.0.113.30\r\nUser-Agent: curl/8.4.0\r\n\r\n",
    )
    _connection(records, start + 10.0, "10.0.0.43", "198.51.100.22", 47003, 8443, tls_client_hello())

    records.append(
        (
            start + 11.0,
            frame(ipv4("10.0.0.12", "10.0.0.53", 17, udp(50010, 5353, dns_query("odd.example.org")))),
        )
    )
    records.append(
        (
            start + 11.05,
            frame(
                ipv4(
                    "10.0.0.53",
                    "10.0.0.12",
                    17,
                    udp(5353, 50010, dns_response("odd.example.org", 1, b"\x01\x02\x03\x04")),
                )
            ),
        )
    )

    for index in range(25):
        name = hashlib.sha1(("nx-%d" % index).encode()).hexdigest()[:16] + ".bad.example"
        records.append(
            (
                start + 12 + index * 0.05,
                frame(
                    ipv4(
                        "10.0.0.53",
                        "10.0.0.14",
                        17,
                        udp(53, 50020 + index, dns_response(name, 1, b"", rcode=3)),
                    )
                ),
            )
        )

    records.append((start + 13.0, frame(ipv4("10.0.0.70", "10.0.0.7", 6, tcp(48000, 443, 0x00)))))

    for index in range(60):
        records.append(
            (
                start + 14 + index * 0.01,
                frame(
                    arp(1, MAC_B, "10.0.0.77", "10.0.0.1"), ethertype=0x0806, src_mac=MAC_B, dst_mac=MAC_BCAST
                ),
            )
        )

    for index in range(12):
        records.append(
            (start + 20 + index * 30, frame(ipv4("10.0.0.50", "198.51.100.50", 6, tcp(49000, 443, 0x02))))
        )
    return records


def demo_capture() -> bytes:
    return pcap_bytes(demo_records())


def clean_capture() -> bytes:
    records: List[Tuple[float, bytes]] = []
    start = 1700000000.0
    for index in range(5):
        _connection(
            records,
            start + index,
            "10.0.0.10",
            "93.184.216.34",
            40000 + index,
            443,
            b"\x16\x03\x01\x00\x30" + b"\x00" * 32,
        )
    for index, name in enumerate(("www.example.com", "mail.example.com", "cdn.example.net")):
        records.append(
            (
                start + index * 2,
                frame(ipv4("10.0.0.10", "10.0.0.53", 17, udp(51000 + index, 53, dns_query(name)))),
            )
        )
        records.append(
            (
                start + index * 2 + 0.02,
                frame(
                    ipv4(
                        "10.0.0.53",
                        "10.0.0.10",
                        17,
                        udp(53, 51000 + index, dns_response(name, 1, b"\x5d\xb8\xd8\x22")),
                    )
                ),
            )
        )
    return pcap_bytes(records)
