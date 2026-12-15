"""Tests for concrete oddnet responses on small captures."""

from oddnet.capture import packets_from_bytes
from oddnet.detectors import Settings, analyze
from oddnet.report import to_dict, to_json
from oddnet.samples import dns_query, frame, ipv4, pcap_bytes, tcp, udp


def _run(blob):
    return analyze(packets_from_bytes(blob), Settings())


def _tcp_clean_records():
    records = []
    start = 1700000000.0
    for index in range(2):
        sport = 40000 + index
        ts = start + index
        syn = frame(ipv4("10.0.0.10", "93.184.216.34", 6, tcp(sport, 443, 0x02)))
        synack = frame(ipv4("93.184.216.34", "10.0.0.10", 6, tcp(443, sport, 0x12, seq=2000, ack=1001)))
        data = frame(
            ipv4("10.0.0.10", "93.184.216.34", 6, tcp(sport, 443, 0x18, b"\x16\x03\x01" + b"\x00" * 16))
        )
        records.append((ts, syn))
        records.append((ts + 0.01, synack))
        records.append((ts + 0.02, data))
    return records


def _udp_unusual():
    records = [
        (
            1700000000.0,
            frame(ipv4("10.0.0.10", "10.0.0.53", 17, udp(51000, 5355, dns_query("weird.example")))),
        ),
    ]
    return pcap_bytes(records)


def _mixed():
    records = _tcp_clean_records()
    records.append(
        (
            1700001000.0,
            frame(ipv4("10.0.0.10", "10.0.0.53", 17, udp(51000, 5355, dns_query("weird.example")))),
        )
    )
    return pcap_bytes(records)


def test_tcp_clean_has_no_findings():
    assert _run(pcap_bytes(_tcp_clean_records())).findings == []


def test_udp_unusual_port_is_flagged():
    findings = [f for f in _run(_udp_unusual()).findings if f.detector == "dns-unusual-port"]
    assert len(findings) == 1
    finding = findings[0]
    assert finding.dport == 5355
    assert finding.evidence["port"] == 5355
    assert finding.evidence["queries"] == 1
    assert finding.evidence["qname"] == "weird.example"


def test_mixed_flows_report_only_unusual_one():
    findings = [f.detector for f in _run(_mixed()).findings]
    assert findings == ["dns-unusual-port"]


def test_deterministic_output():
    blob = _udp_unusual()
    a = to_json(_run(blob))
    b = to_json(_run(blob))
    assert a == b
    assert to_dict(_run(blob)) == to_dict(_run(blob))


def test_host_summary_lists_talker():
    data = to_dict(_run(_udp_unusual()))
    assert data["schema_version"] == 7
    hosts = data["hosts"]
    assert len(hosts) == 1
    assert hosts[0]["host"] == "10.0.0.10"
    assert hosts[0]["packets"] == 1
    assert hosts[0]["flows"] == 1
    assert hosts[0]["internal"] is True
