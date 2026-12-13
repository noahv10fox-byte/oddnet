"""IPv6 handling tests."""

from oddnet.capture import packets_from_bytes
from oddnet.detectors import Settings, analyze
from oddnet.samples import dns_query, frame, icmp, ipv6, pcap_bytes, tcp, udp


def _run(blob):
    return analyze(packets_from_bytes(blob), Settings())


def test_ipv6_tcp_clean_has_no_findings():
    record = frame(ipv6("2001:db8::1", "2001:db8::2", 6, tcp(40000, 443, 0x02)), ethertype=0x86DD)
    assert _run(pcap_bytes([(1.0, record)])).findings == []


def test_ipv6_udp_unusual_port_is_flagged():
    record = frame(
        ipv6("2001:db8::1", "2001:db8::2", 17, udp(51000, 5355, dns_query("weird.example"))),
        ethertype=0x86DD,
    )
    findings = [f for f in _run(pcap_bytes([(1.0, record)])).findings if f.detector == "dns-unusual-port"]
    assert len(findings) == 1
    assert findings[0].src == "2001:db8::1"


def test_ipv6_extension_header_is_followed():
    tcp_bytes = tcp(40000, 80, 0x02)
    ext = bytes([6, 0, 0, 0, 0, 0, 0, 0]) + tcp_bytes
    record = frame(ipv6("2001:db8::1", "2001:db8::2", 0, ext), ethertype=0x86DD)
    packets = packets_from_bytes(pcap_bytes([(1.0, record)]))
    assert len(packets) == 1
    assert packets[0].proto == "tcp"
    assert packets[0].dport == 80


def test_ipv6_canonical_addresses():
    record = frame(ipv6("2001:DB8::1", "::1", 6, tcp(40000, 443, 0x02)), ethertype=0x86DD)
    packets = packets_from_bytes(pcap_bytes([(1.0, record)]))
    assert packets[0].src == "2001:db8::1"
    assert packets[0].dst == "::1"


def test_ipv6_icmpv6_has_no_findings():
    payload = icmp(128, 0, b"\x00" * 64)
    record = frame(ipv6("2001:db8::1", "2001:db8::2", 58, payload), ethertype=0x86DD)
    an = _run(pcap_bytes([(1.0 + i * 0.1, record) for i in range(25)]))
    assert an.findings == []
