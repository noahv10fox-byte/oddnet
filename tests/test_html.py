"""Tests for HTML report."""

from oddnet.cli import main
from oddnet.samples import frame, ipv4, pcap_bytes, tcp


def _capture(tmp_path):
    records = [
        (1.0, frame(ipv4("10.0.0.1", "10.0.0.2", 6, tcp(1234, 80, 0x00)))),
        (2.0, frame(ipv4("10.0.0.1", "1.1.1.1", 6, tcp(1235, 4444, 0x18, b"hi")))),
    ]
    path = tmp_path / "in.pcap"
    path.write_bytes(pcap_bytes(records))
    return path


def test_html_two_findings(tmp_path, capsys):
    src = _capture(tmp_path)
    code = main(["analyze", str(src), "--format", "html", "--quiet"])
    out = capsys.readouterr().out
    assert code in (0, 1)
    assert "high 1" in out or "high 1" in out.replace(" ", "")
    assert out.count("<tr>") >= 2
    # no external references
    for token in ("http://", "https://", "src=", "<link"):
        assert token not in out


def test_html_script_escaped(tmp_path, capsys):
    records = [
        (
            1.0,
            frame(
                ipv4(
                    "10.0.0.1",
                    "2.2.2.2",
                    6,
                    tcp(
                        1234,
                        80,
                        0x18,
                        b"GET /<script>alert(1)</script>.exe HTTP/1.1\r\nHost: x\r\nUser-Agent: curl/8.0\r\n\r\n",
                    ),
                )
            ),
        )
    ]
    src = tmp_path / "in.pcap"
    src.write_bytes(pcap_bytes(records))
    main(["analyze", str(src), "--format", "html", "--quiet"])
    out = capsys.readouterr().out
    assert "&lt;script&gt;" in out
    assert "<script>alert" not in out


def test_html_no_findings(tmp_path, capsys):
    records = [
        (
            1.0,
            frame(
                ipv4("10.0.0.1", "2.2.2.2", 6, tcp(1234, 443, 0x18, b"\x16\x03\x01\x00\x10" + b"\x00" * 16))
            ),
        )
    ]
    src = tmp_path / "in.pcap"
    src.write_bytes(pcap_bytes(records))
    main(["analyze", str(src), "--format", "html", "--quiet"])
    out = capsys.readouterr().out
    assert "No findings" in out
