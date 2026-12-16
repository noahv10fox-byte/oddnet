import pytest

from oddnet.capture import CaptureError, packets_from_bytes
from oddnet.samples import (
    arp,
    dns_query,
    frame,
    ipv4,
    ipv6,
    pcap_bytes,
    pcapng_bytes,
    tcp,
    udp,
)


def test_pcap_tcp_packet():
    record = frame(ipv4("10.0.0.1", "10.0.0.2", 6, tcp(1234, 80, 0x18, b"GET / HTTP/1.1\r\n")))
    packets = packets_from_bytes(pcap_bytes([(1700000000.5, record)]))
    assert len(packets) == 1
    packet = packets[0]
    assert (packet.src, packet.dst) == ("10.0.0.1", "10.0.0.2")
    assert (packet.sport, packet.dport) == (1234, 80)
    assert packet.proto == "tcp"
    assert packet.payload.startswith(b"GET ")
    assert packet.ts == pytest.approx(1700000000.5)


def test_vlan_and_ipv6_udp():
    record = frame(
        ipv6("fd00::1", "fd00::2", 17, udp(5353, 53, dns_query("host.example.com"))),
        ethertype=0x86DD,
        vlan=42,
    )
    packet = packets_from_bytes(pcap_bytes([(1700000000.5, record)]))[0]
    assert packet.vlan == 42
    assert packet.src == "fd00::1"
    assert packet.dport == 53
    assert packet.proto == "udp"


def test_pcapng_round_trip():
    record = frame(ipv4("10.0.0.1", "10.0.0.2", 6, tcp(1234, 80, 0x02)))
    packets = packets_from_bytes(pcapng_bytes([(1700000000.5, record)]))
    assert len(packets) == 1
    assert packets[0].ts == pytest.approx(1700000000.5)
    assert packets[0].tcp_flags == 0x02


def test_arp_fields():
    record = frame(
        arp(2, b"\x02\x00\x00\x00\x00\x0a", "10.0.0.1", "10.0.0.50"),
        ethertype=0x0806,
    )
    packet = packets_from_bytes(pcap_bytes([(1700000000.5, record)]))[0]
    assert packet.proto == "arp"
    assert packet.arp_sender_ip == "10.0.0.1"
    assert packet.arp_sender_mac == "02:00:00:00:00:0a"
    assert packet.arp_target_ip == "10.0.0.50"
    assert packet.arp_op == 2


def test_bad_magic_raises():
    with pytest.raises(CaptureError):
        packets_from_bytes(b"NOPE" + b"\x00" * 40)


def test_ipv4_truncated_total_length_does_not_crash():
    import struct

    record = bytearray(frame(ipv4("10.0.0.1", "10.0.0.2", 6, tcp(1234, 80, 0x18, b"GET / HTTP/1.1\r\n"))))
    # Corrupt the IPv4 total length so it is smaller than the header.
    record[16:18] = struct.pack("!H", 19)
    packets = packets_from_bytes(pcap_bytes([(1700000000.5, bytes(record))]))
    assert len(packets) == 1
    assert packets[0].payload == b""


def test_ipv6_fragment_with_bad_reserved_bits_is_ignored():
    from oddnet.samples import frame, ipv6, pcap_bytes

    fragment = bytes([6, 1, 0, 0, 0, 0, 0, 1]) + b"payload"
    record = frame(ipv6("fd00::1", "fd00::2", 44, fragment), ethertype=0x86DD)
    packets = packets_from_bytes(pcap_bytes([(1700000000.5, record)]))
    assert packets == []


def test_ipv4_fragment_with_bad_offset_is_ignored():
    from oddnet.samples import frame, ipv4_fragment, pcap_bytes

    record = frame(ipv4_fragment("10.0.0.1", "10.0.0.2", 6, b"payload", 1, offset=1, more=True))
    packets = packets_from_bytes(pcap_bytes([(1700000000.5, record)]))
    assert packets == []


def test_ipv6_fragment_with_bad_length_is_ignored():
    from oddnet.samples import frame, ipv6, pcap_bytes

    fragment = bytes([6, 0, 0, 1, 0, 0, 0, 1]) + b"payload"
    record = frame(ipv6("fd00::1", "fd00::2", 44, fragment), ethertype=0x86DD)
    packets = packets_from_bytes(pcap_bytes([(1700000000.5, record)]))
    assert packets == []


def test_ipv4_fragment_with_bad_length_is_ignored():
    from oddnet.samples import frame, ipv4_fragment, pcap_bytes

    record = frame(ipv4_fragment("10.0.0.1", "10.0.0.2", 6, b"payload", 1, offset=0, more=True))
    packets = packets_from_bytes(pcap_bytes([(1700000000.5, record)]))
    assert packets == []
