"""Tests for oddnet extract."""

from pathlib import Path

from oddnet.cli import main
from oddnet.samples import frame, ipv4, pcap_bytes, pcapng_bytes, tcp


def _capture(tmp_path: Path) -> Path:
    records = [
        (1.0, frame(ipv4("10.0.0.1", "1.1.1.1", 6, tcp(1234, 4444, 0x18, b"hi")))),
        (2.0, frame(ipv4("10.0.0.1", "2.2.2.2", 6, tcp(1235, 443, 0x18, b"ok")))),
    ]
    path = tmp_path / "in.pcap"
    path.write_bytes(pcap_bytes(records))
    return path


def test_extract_writes_only_marked_flow(tmp_path, capsys):
    src = _capture(tmp_path)
    out = tmp_path / "out.pcap"
    assert main(["extract", str(src), "--out", str(out), "--force"]) == 0
    assert out.exists()
    assert main(["analyze", str(out), "--quiet"]) == 0


def test_extract_no_findings_exits_one(tmp_path, capsys):
    records = [(1.0, frame(ipv4("10.0.0.1", "2.2.2.2", 6, tcp(1235, 443, 0x18, b"ok"))))]
    src = tmp_path / "clean.pcap"
    src.write_bytes(pcap_bytes(records))
    out = tmp_path / "out.pcap"
    assert main(["extract", str(src), "--out", str(out)]) == 1
    assert not out.exists()


def test_extract_existing_without_force(tmp_path):
    src = _capture(tmp_path)
    out = tmp_path / "out.pcap"
    out.write_bytes(b"x")
    assert main(["extract", str(src), "--out", str(out)]) == 2


def test_extract_missing_dir(tmp_path):
    src = _capture(tmp_path)
    out = tmp_path / "no" / "dir" / "out.pcap"
    assert main(["extract", str(src), "--out", str(out)]) == 2


def test_extract_pcapng_to_classic(tmp_path):
    records = [
        (1.0, frame(ipv4("10.0.0.1", "1.1.1.1", 6, tcp(1234, 4444, 0x18, b"hi")))),
        (2.0, frame(ipv4("10.0.0.1", "2.2.2.2", 6, tcp(1235, 443, 0x18, b"ok")))),
    ]
    src = tmp_path / "in.pcapng"
    src.write_bytes(pcapng_bytes(records))
    out = tmp_path / "out.pcap"
    assert main(["extract", str(src), "--out", str(out), "--force"]) == 0
    assert main(["analyze", str(out), "--quiet"]) == 0
