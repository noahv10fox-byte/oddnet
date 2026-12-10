import json

from oddnet.cli import main
from oddnet.samples import clean_capture, demo_capture, pcap_bytes


def test_stream_mode_reads_a_capture(tmp_path):
    capture = tmp_path / "demo.pcap"
    capture.write_bytes(demo_capture())
    code = main(["analyze", str(capture), "--stream", "--max-flows", "4", "--quiet"])
    assert code == 1


def test_analyze_demo_writes_json_and_exits_one(tmp_path):
    capture = tmp_path / "demo.pcap"
    capture.write_bytes(demo_capture())
    report = tmp_path / "report.json"
    code = main(["analyze", str(capture), "--json", str(report), "--quiet"])
    assert code == 1
    data = json.loads(report.read_text(encoding="utf-8"))
    assert data["capture"]["packets"] > 0
    assert data["tool"]["name"] == "oddnet"
    assert any(finding["detector"] == "arp-spoof" for finding in data["findings"])


def test_clean_capture_exits_zero(tmp_path):
    capture = tmp_path / "clean.pcap"
    capture.write_bytes(clean_capture())
    assert main(["analyze", str(capture), "--quiet"]) == 0


def test_empty_capture_exits_three(tmp_path):
    capture = tmp_path / "empty.pcap"
    capture.write_bytes(pcap_bytes([]))
    assert main(["analyze", str(capture), "--quiet"]) == 3


def test_allow_skips_findings(tmp_path):
    capture = tmp_path / "demo.pcap"
    capture.write_bytes(demo_capture())
    report = tmp_path / "report.json"
    main(["analyze", str(capture), "--json", str(report), "--allow", "10.0.0.66", "--quiet"])
    data = json.loads(report.read_text(encoding="utf-8"))
    assert all(finding["src"] != "10.0.0.66" for finding in data["findings"])


def test_selftest_passes():
    assert main(["selftest"]) == 0


def test_max_packets_stops_with_warning(tmp_path, capsys):
    capture = tmp_path / "demo.pcap"
    capture.write_bytes(demo_capture())
    code = main(["analyze", str(capture), "--max-packets", "5", "--fail-on", "none", "--quiet"])
    assert code == 0
    assert "stopped after 5 packets" in capsys.readouterr().err


def test_demo_writes_file(tmp_path):
    target = tmp_path / "sample.pcap"
    assert main(["demo", "--out", str(target)]) == 0
    assert target.stat().st_size > 0
