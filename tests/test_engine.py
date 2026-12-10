from pathlib import Path

import pytest

from oddnet.capture import packets_from_bytes, read_packets
from oddnet.detectors import Settings, analyze
from oddnet.engine import StreamingAnalyzer
from oddnet.samples import clean_capture, demo_capture

BENCH = Path(__file__).resolve().parents[1] / "bench" / "captures"


def _stream(blob, max_flows=5000):
    analyzer = StreamingAnalyzer(Settings(), max_flows=max_flows)
    for packet in packets_from_bytes(blob):
        analyzer.feed(packet)
    return analyzer


def test_streaming_matches_batch_on_demo():
    batch = analyze(packets_from_bytes(demo_capture()), Settings())
    streamed = _stream(demo_capture())
    assert sorted(f.detector for f in streamed.finish()) == sorted(f.detector for f in batch.findings)


def test_streaming_clean_capture_stays_quiet():
    assert _stream(clean_capture()).finish() == []


def _signature(findings):
    return sorted(
        (item.detector, item.src, item.dst, item.sport, item.dport, item.score) for item in findings
    )


@pytest.mark.parametrize("name", ["arp-storm.pcap", "dns-remoteshell.pcap", "dns_port.pcap", "fix-ssl.pcap"])
def test_streaming_matches_batch_on_bench(name):
    path = BENCH / name
    if not path.exists():
        pytest.skip("bench capture missing; run python bench/run.py")
    packets = list(read_packets(str(path)))
    batch = analyze(packets, Settings())
    analyzer = StreamingAnalyzer(Settings())
    for packet in packets:
        analyzer.feed(packet)
    assert _signature(analyzer.finish()) == _signature(batch.findings)


def test_streaming_matches_batch_on_every_bench_capture():
    if not BENCH.exists():
        pytest.skip("bench captures missing; run python bench/run.py")
    checked = 0
    for path in sorted(BENCH.iterdir()):
        if path.suffix not in (".pcap", ".pcapng", ".cap"):
            continue
        packets = list(read_packets(str(path)))
        batch = analyze(packets, Settings())
        analyzer = StreamingAnalyzer(Settings())
        for packet in packets:
            analyzer.feed(packet)
        assert _signature(analyzer.finish()) == _signature(batch.findings), path.name
        checked += 1
    assert checked > 0


def test_streaming_with_tiny_flow_budget_keeps_findings():
    streamed = _stream(demo_capture(), max_flows=3)
    detectors = {finding.detector for finding in streamed.finish()}
    assert "cleartext-credentials" in detectors
    assert streamed.evicted > 0
