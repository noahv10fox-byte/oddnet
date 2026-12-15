from oddnet import dns
from oddnet.capture import packets_from_bytes
from oddnet.detectors import Settings, analyze, tls_sni
from oddnet.samples import (
    clean_capture,
    demo_capture,
    dns_response,
    frame,
    ipv4,
    pcap_bytes,
    tcp,
    tls_client_hello,
)


def _run(blob: bytes, **kwargs):
    return analyze(packets_from_bytes(blob), Settings(min_score=0, **kwargs))


EXPECTED = {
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
}


def test_demo_triggers_every_detector():
    found = {finding.detector for finding in _run(demo_capture()).findings}
    assert found == EXPECTED


def test_clean_capture_has_no_findings():
    assert _run(clean_capture()).findings == []


def _small_tcp_flows(count: int) -> bytes:
    records = []
    for index in range(count):
        sport = 50000 + index
        ts = 1700000000.0 + index * 2
        records.append((ts, frame(ipv4("10.0.0.5", "93.184.216.34", 6, tcp(sport, 80, 0x02)))))
        records.append(
            (
                ts + 0.01,
                frame(ipv4("93.184.216.34", "10.0.0.5", 6, tcp(80, sport, 0x12, seq=2000, ack=1001))),
            )
        )
        records.append(
            (
                ts + 0.02,
                frame(ipv4("10.0.0.5", "93.184.216.34", 6, tcp(sport, 80, 0x18, b"x" * 40))),
            )
        )
    return pcap_bytes(records)


def test_tcp_estab_repeat_flags_many_small_flows():
    findings = [
        finding for finding in _run(_small_tcp_flows(12)).findings if finding.detector == "tcp-estab-repeat"
    ]
    assert len(findings) == 1
    finding = findings[0]
    assert finding.dst == "93.184.216.34"
    assert finding.dport == 80
    assert finding.evidence["connections"] == 12
    assert finding.evidence["distinct_ports"] == 12


def test_tcp_estab_repeat_needs_enough_flows():
    findings = [
        finding for finding in _run(_small_tcp_flows(5)).findings if finding.detector == "tcp-estab-repeat"
    ]
    assert findings == []


def _failed_tcp_attempts(count: int) -> bytes:
    records = []
    for index in range(count):
        records.append(
            (
                1700000000.0 + index,
                frame(ipv4("10.0.0.5", "93.184.216.34", 6, tcp(50000 + index, 13606, 0x02))),
            )
        )
    return pcap_bytes(records)


def test_tcp_attempt_repeat_flags_many_failed_attempts():
    findings = [
        finding
        for finding in _run(_failed_tcp_attempts(12)).findings
        if finding.detector == "tcp-attempt-repeat"
    ]
    assert len(findings) == 1
    finding = findings[0]
    assert finding.dst == "93.184.216.34"
    assert finding.dport == 13606
    assert finding.evidence["attempts"] == 12
    assert finding.evidence["distinct_ports"] == 12
    assert finding.evidence["max_in_window"] == 12


def test_tcp_attempt_repeat_needs_enough_attempts():
    findings = [
        finding
        for finding in _run(_failed_tcp_attempts(5)).findings
        if finding.detector == "tcp-attempt-repeat"
    ]
    assert findings == []


def test_dns_tunnel_evidence():
    finding = next(f for f in _run(demo_capture()).findings if f.detector == "dns-tunnel")
    assert finding.dst == "example.net"
    assert finding.score >= 75
    assert finding.evidence["unique_subdomains"] == 14


def test_scan_counts_ports():
    finding = next(f for f in _run(demo_capture()).findings if f.detector == "scan")
    assert finding.src == "10.0.0.66"
    assert finding.evidence["distinct_ports"] == 30
    assert finding.evidence["answered"] == 0


def test_arp_spoof_finds_two_macs():
    finding = next(f for f in _run(demo_capture()).findings if f.detector == "arp-spoof")
    assert finding.score == 85
    assert len(finding.evidence["macs"]) == 2


def test_credentials_are_redacted():
    finding = next(f for f in _run(demo_capture()).findings if f.detector == "cleartext-credentials")
    assert finding.evidence["value"] == "<redacted>"
    assert finding.evidence["kind"] == "HTTP Basic auth"


def test_plaintext_http_on_443():
    finding = next(f for f in _run(demo_capture()).findings if f.detector == "port-mismatch")
    assert finding.dport == 443
    assert finding.evidence["protocol"] == "http"


def test_min_score_filters():
    result = analyze(packets_from_bytes(demo_capture()), Settings(min_score=90))
    assert result.findings
    assert all(finding.score >= 90 for finding in result.findings)


def test_dns_parser_reads_answer():
    message = dns.parse_message(dns_response("host.example.com", 1, b"\x01\x02\x03\x04"))
    assert message is not None
    assert message.is_response
    assert message.qname == "host.example.com"
    assert message.answer_bytes == 4


def test_base_domain_and_subdomain():
    assert dns.base_domain("a.b.example.co.uk") == "example.co.uk"
    assert dns.base_domain("example.net") == "example.net"
    assert dns.subdomain("abc.t.example.net") == "abc.t"


def test_tls_sni_parser():
    assert tls_sni(tls_client_hello("Example.COM")) == "example.com"
    assert tls_sni(tls_client_hello()) == ""
    assert tls_sni(b"\x16\x03\x01\x00\x05\x00") is None


def test_tls_hello_is_not_dns():
    assert dns.parse_message(tls_client_hello("example.com")) is None
