import struct

from oddnet.capture import packets_from_bytes
from oddnet.detectors import Settings, analyze
from oddnet.samples import dns_query, frame, ipv4, pcap_bytes, tcp


def _analyze(frames, **kwargs):
    records = [(1700000000.0 + index, payload) for index, payload in enumerate(frames)]
    return analyze(packets_from_bytes(pcap_bytes(records)), Settings(min_score=0, **kwargs))


def test_tcp_dns_parses_multiple_messages():
    m1 = dns_query("a.example.org")
    m2 = dns_query("b.example.org")
    wire = struct.pack("!H", len(m1)) + m1 + struct.pack("!H", len(m2)) + m2
    frames = [
        frame(ipv4("10.0.0.7", "10.0.0.53", 6, tcp(50002, 5353, 0x18, wire, seq=3000))),
    ]
    findings = _analyze(frames).findings
    dns_findings = [f for f in findings if f.detector == "dns-unusual-port"]
    assert len(dns_findings) == 1
    assert dns_findings[0].evidence["queries"] == 2


def test_tcp_dns_skips_zero_length_messages():
    from oddnet.samples import dns_query as dq

    m = dq("a.example.org")
    wire = struct.pack("!H", len(m)) + m + struct.pack("!H", 0) + struct.pack("!H", len(m)) + m
    frames = [
        frame(ipv4("10.0.0.7", "10.0.0.53", 6, tcp(50002, 5353, 0x18, wire, seq=3000))),
    ]
    findings = _analyze(frames).findings
    dns_findings = [f for f in findings if f.detector == "dns-unusual-port"]
    assert len(dns_findings) == 1
    assert dns_findings[0].evidence["queries"] == 2
