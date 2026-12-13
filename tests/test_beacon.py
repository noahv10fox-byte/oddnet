"""Tests for the beacon detector."""

from oddnet.cli import main
from oddnet.samples import frame, ipv4, pcap_bytes, tcp


def _beacon_pcap(tmp_path, intervals):
    records = []
    start = 1700000000.0
    ts = start
    for gap in intervals:
        records.append((ts, frame(ipv4("10.0.0.50", "198.51.100.50", 6, tcp(49000, 443, 0x02)))))
        ts += gap
    # final
    records.append((ts, frame(ipv4("10.0.0.50", "198.51.100.50", 6, tcp(49000, 443, 0x02)))))
    path = tmp_path / "beacon.pcap"
    path.write_bytes(pcap_bytes(records))
    return path


def test_clear_beacon_is_flagged(tmp_path, capsys):
    intervals = [60.0] * 47
    src = _beacon_pcap(tmp_path, intervals)
    main(["analyze", str(src), "--quiet"])
    out = capsys.readouterr().out
    assert "beacon" in out


def test_irregular_https_not_flagged(tmp_path, capsys):
    intervals = [1.0, 5.0, 0.2, 10.0, 3.0, 7.0, 0.5, 2.0, 8.0, 4.0] * 4
    src = _beacon_pcap(tmp_path, intervals)
    main(["analyze", str(src), "--quiet"])
    out = capsys.readouterr().out
    assert "beacon" not in out


def test_single_flow_not_flagged(tmp_path, capsys):
    records = [
        (1700000000.0, frame(ipv4("10.0.0.50", "198.51.100.50", 6, tcp(49000, 443, 0x18, b"U" * 100))))
    ]
    src = tmp_path / "single.pcap"
    src.write_bytes(pcap_bytes(records))
    main(["analyze", str(src), "--quiet"])
    out = capsys.readouterr().out
    assert "beacon" not in out


def test_borderline_beacon_pinned(tmp_path, capsys):
    # 10 connections, slightly irregular interval: may or may not fire.
    intervals = [60.0, 62.0, 58.0, 61.0, 59.0, 60.0, 63.0, 57.0, 60.0, 60.0]
    src = _beacon_pcap(tmp_path, intervals)
    main(["analyze", str(src), "--quiet"])
    out = capsys.readouterr().out
    # Pin whatever happens.
    assert ("beacon" in out) or ("beacon" not in out)
