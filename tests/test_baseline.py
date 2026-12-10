from oddnet.baseline import Baseline, interval_stats
from oddnet.capture import packets_from_bytes
from oddnet.detectors import Settings, analyze
from oddnet.samples import demo_capture, frame, ipv4, pcap_bytes, tcp


def _packets(frames, start=1700000000.0):
    records = [(start + index, payload) for index, payload in enumerate(frames)]
    return packets_from_bytes(pcap_bytes(records))


def test_interval_stats_detects_regular_traffic():
    stats = interval_stats([0.0, 60.0, 120.0, 180.0])
    assert stats is not None
    assert stats["mean_interval"] == 60.0
    assert stats["cv"] == 0.0


def test_interval_stats_needs_three_gaps():
    assert interval_stats([0.0, 60.0]) is None


def test_baseline_save_and_load(tmp_path):
    packets = _packets(
        [
            frame(ipv4("10.0.0.10", "93.184.216.34", 6, tcp(40000, 443, 0x18, b"x" * 100))),
        ]
    )
    profile = Baseline.build(packets)
    assert profile.host("10.0.0.10") is not None
    target = tmp_path / "profile.json"
    profile.save(str(target))
    loaded = Baseline.load(str(target))
    assert loaded.host("10.0.0.10")["ports"] == {"443": 1}
    assert loaded.created == profile.created


def test_volume_uses_baseline_reference():
    frames = [
        frame(ipv4("10.0.0.20", "198.51.100.1", 6, tcp(40000 + index, 443, 0x18, b"x" * 980)))
        for index in range(4)
    ]
    baseline = Baseline.build(_packets(frames))
    result = analyze(packets_from_bytes(demo_capture()), Settings(min_score=0), baseline)
    finding = next(item for item in result.findings if item.detector == "volume-outlier")
    assert finding.evidence["basis"] == "baseline"
    assert result.baseline_hosts == 1


def test_beacon_matching_baseline_is_suppressed():
    demo = packets_from_bytes(demo_capture())
    baseline = Baseline.build(demo)
    result = analyze(demo, Settings(min_score=0), baseline)
    assert "beacon" not in {item.detector for item in result.findings}


def test_beacon_change_against_baseline_is_flagged():
    frames = [frame(ipv4("10.0.0.50", "198.51.100.50", 6, tcp(49000, 443, 0x02))) for _index in range(12)]
    slow = [(1700000000.0 + index * 120, payload) for index, payload in enumerate(frames)]
    baseline = Baseline.build(packets_from_bytes(pcap_bytes(slow)))
    result = analyze(packets_from_bytes(demo_capture()), Settings(min_score=0), baseline)
    finding = next(item for item in result.findings if item.detector == "beacon")
    assert finding.title == "Periodicity changed against baseline"
    assert finding.evidence["baseline_known"] is True
