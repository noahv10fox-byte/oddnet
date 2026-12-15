"""Tests for the dns-amplification detector."""

import struct

from oddnet.capture import packets_from_bytes
from oddnet.detectors import Settings, analyze
from oddnet.engine import StreamingAnalyzer
from oddnet.samples import dns_query, dns_response, frame, ipv4, pcap_bytes, udp


def _run(blob):
    return analyze(packets_from_bytes(blob), Settings(min_score=0))


def _name(text):
    out = b""
    for label in text.split("."):
        out += bytes([len(label)]) + label.encode("ascii")
    return out + b"\x00"


def _many_answers(name, count, rdata=b"\x01\x02\x03\x04"):
    header = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, count, 0, 0)
    question = _name(name) + struct.pack("!HH", 1, 1)
    answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, len(rdata)) + rdata
    return header + question + answer * count


def _response_pcap(payload, sport=53, dport=40000, ts=1700000000.0):
    return pcap_bytes([(ts, frame(ipv4("10.0.0.53", "10.0.0.10", 17, udp(sport, dport, payload))))])


def _amplification(findings):
    return [finding for finding in findings if finding.detector == "dns-amplification"]


def test_many_answers_trigger_dns_amplification():
    findings = _amplification(_run(_response_pcap(_many_answers("many.example.com", 10))).findings)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.score == 70
    assert finding.src == "10.0.0.53"
    assert finding.dst == "10.0.0.10"
    assert finding.sport == 53
    assert finding.dport == 40000
    assert finding.proto == "udp"
    assert finding.evidence == {"answers": 10, "answer_bytes": 40}
    assert finding.tags == ["T1071.004"]


def test_large_answer_triggers_dns_amplification():
    payload = dns_response("big.example.com", 1, b"A" * 1024)
    findings = _amplification(_run(_response_pcap(payload)).findings)
    assert len(findings) == 1
    assert findings[0].score == 70
    assert findings[0].evidence == {"answers": 1, "answer_bytes": 1024}


def test_nine_small_answers_are_not_flagged():
    findings = _amplification(_run(_response_pcap(_many_answers("many.example.com", 9))).findings)
    assert findings == []


def test_small_response_is_not_flagged():
    payload = dns_response("small.example.com", 1, b"\x01\x02\x03\x04")
    findings = _amplification(_run(_response_pcap(payload)).findings)
    assert findings == []


def test_dns_query_is_not_flagged():
    records = [
        (1700000000.0, frame(ipv4("10.0.0.10", "10.0.0.53", 17, udp(40000, 53, dns_query("example.com")))))
    ]
    findings = _amplification(_run(pcap_bytes(records)).findings)
    assert findings == []


def test_response_on_non_dns_port_is_not_flagged():
    payload = dns_response("big.example.com", 1, b"A" * 1024)
    findings = _amplification(_run(_response_pcap(payload, sport=5353, dport=5353)).findings)
    assert findings == []


def test_duplicate_responses_on_same_flow_are_reported_once():
    payload = dns_response("big.example.com", 1, b"A" * 1024)
    blob = pcap_bytes(
        [
            (1700000000.0, frame(ipv4("10.0.0.53", "10.0.0.10", 17, udp(53, 40000, payload)))),
            (1700000001.0, frame(ipv4("10.0.0.53", "10.0.0.10", 17, udp(53, 40000, payload)))),
        ]
    )
    findings = _amplification(_run(blob).findings)
    assert len(findings) == 1
    assert findings[0].proto == "udp"


def test_streaming_reports_dns_amplification_once():
    payload = dns_response("big.example.com", 1, b"A" * 1024)
    blob = pcap_bytes(
        [
            (1700000000.0, frame(ipv4("10.0.0.53", "10.0.0.10", 17, udp(53, 40000, payload)))),
            (1700000001.0, frame(ipv4("10.0.0.53", "10.0.0.10", 17, udp(53, 40000, payload)))),
        ]
    )
    analyzer = StreamingAnalyzer(Settings())
    for packet in packets_from_bytes(blob):
        analyzer.feed(packet)
    findings = _amplification(analyzer.finish())
    assert len(findings) == 1
    assert findings[0].score == 70
