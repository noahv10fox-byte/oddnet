import struct

from oddnet.capture import packets_from_bytes
from oddnet.detectors import Settings, analyze
from oddnet.samples import (
    dns_query,
    frame,
    ipv4,
    ipv4_fragment,
    ipv6,
    ipv6_fragment,
    pcap_bytes,
    tcp,
    tls_client_hello,
    udp,
)


def _analyze(frames, **kwargs):
    records = [(1700000000.0 + index, payload) for index, payload in enumerate(frames)]
    return analyze(packets_from_bytes(pcap_bytes(records)), Settings(min_score=0, **kwargs))


def test_incomplete_flow_keeps_finding_with_lower_confidence():
    request = b"GET /payload.exe HTTP/1.1\r\nHost: 203.0.113.5\r\n\r\n"
    frames = [
        frame(ipv4("10.0.0.5", "203.0.113.5", 6, tcp(50009, 80, 0x02, b"", seq=999))),
        frame(ipv4("10.0.0.5", "203.0.113.5", 6, tcp(50009, 80, 0x18, request, seq=1000))),
        frame(ipv4("10.0.0.5", "203.0.113.5", 6, tcp(50009, 80, 0x18, b"tail", seq=5000))),
    ]
    result = _analyze(frames)
    finding = next(item for item in result.findings if item.detector == "http-anomaly")
    assert finding.flow_incomplete
    assert finding.confidence == "low"
    assert finding.evidence["incomplete_reason"] == "gap"


def test_credentials_split_across_segments_out_of_order():
    first = b"GET /admin HTTP/1.1\r\nHost: intranet\r\nAuthoriz"
    second = b"ation: Basic dXNlcjpwYXNz\r\n\r\n"
    frames = [
        frame(ipv4("10.0.0.5", "203.0.113.5", 6, tcp(50000, 80, 0x18, second, seq=1000 + len(first)))),
        frame(ipv4("10.0.0.5", "203.0.113.5", 6, tcp(50000, 80, 0x18, first, seq=1000))),
    ]
    found = {finding.detector for finding in _analyze(frames).findings}
    assert "cleartext-credentials" in found


def test_http_request_split_across_segments():
    first = b"GET /payload.exe HTTP/1.1\r\nUser-Agent: cu"
    second = b"rl/8.0\r\nHost: 203.0.113.9\r\n\r\n"
    frames = [
        frame(ipv4("10.0.0.6", "203.0.113.9", 6, tcp(50001, 80, 0x18, first, seq=2000))),
        frame(ipv4("10.0.0.6", "203.0.113.9", 6, tcp(50001, 80, 0x18, second, seq=2000 + len(first)))),
    ]
    found = {finding.detector for finding in _analyze(frames).findings}
    assert "http-anomaly" in found


def test_dns_over_tcp_split_across_segments():
    message = dns_query("a.example.org")
    wire = struct.pack("!H", len(message)) + message
    middle = len(wire) // 2
    frames = [
        frame(ipv4("10.0.0.7", "10.0.0.53", 6, tcp(50002, 5353, 0x18, wire[:middle], seq=3000))),
        frame(ipv4("10.0.0.7", "10.0.0.53", 6, tcp(50002, 5353, 0x18, wire[middle:], seq=3000 + middle))),
    ]
    found = {finding.detector for finding in _analyze(frames).findings}
    assert "dns-unusual-port" in found


def test_fragmented_dns_is_reassembled():
    body = udp(50003, 5353, dns_query("frag.example.org"))
    first, second = body[:24], body[24:]
    frames = [
        frame(ipv4_fragment("10.0.0.8", "10.0.0.53", 17, first, 4242, offset=0, more=True)),
        frame(ipv4_fragment("10.0.0.8", "10.0.0.53", 17, second, 4242, offset=len(first), more=False)),
    ]
    found = {finding.detector for finding in _analyze(frames).findings}
    assert "dns-unusual-port" in found


def test_fragmented_ipv6_dns_is_reassembled():
    body = udp(50004, 5353, dns_query("v6frag.example.org"))
    first, second = body[:24], body[24:]
    frames = [
        frame(ipv6_fragment("fd00::8", "fd00::53", 17, first, 7, offset=0, more=True), ethertype=0x86DD),
        frame(
            ipv6_fragment("fd00::8", "fd00::53", 17, second, 7, offset=len(first), more=False),
            ethertype=0x86DD,
        ),
    ]
    found = {finding.detector for finding in _analyze(frames).findings}
    assert "dns-unusual-port" in found


def test_ipv6_with_vlan_http_on_443():
    frames = [
        frame(
            ipv6("fd00::10", "fd00::20", 6, tcp(40000, 443, 0x18, b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")),
            ethertype=0x86DD,
            vlan=100,
        )
    ]
    findings = _analyze(frames).findings
    finding = next(item for item in findings if item.detector == "port-mismatch")
    assert finding.title == "Plaintext HTTP on a TLS port"
    assert finding.src == "fd00::10"


def test_tls_on_unusual_port_is_per_flow():
    frames = [
        frame(ipv4("10.0.0.9", "198.51.100.9", 6, tcp(50005, 2222, 0x18, tls_client_hello("example.com")))),
        frame(ipv4("10.0.0.9", "198.51.100.10", 6, tcp(50006, 443, 0x18, tls_client_hello("example.com")))),
    ]
    findings = _analyze(frames).findings
    mismatches = [item for item in findings if item.detector == "port-mismatch"]
    assert len(mismatches) == 1
    assert mismatches[0].dport == 2222
    assert mismatches[0].score == 30
