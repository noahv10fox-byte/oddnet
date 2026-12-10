from oddnet.capture import packets_from_bytes
from oddnet.detectors import Settings, analyze
from oddnet.engine import StreamingAnalyzer
from oddnet.samples import clean_capture, demo_capture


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


def test_streaming_with_tiny_flow_budget_keeps_findings():
    streamed = _stream(demo_capture(), max_flows=3)
    detectors = {finding.detector for finding in streamed.finish()}
    assert "cleartext-credentials" in detectors
    assert streamed.evicted > 0
