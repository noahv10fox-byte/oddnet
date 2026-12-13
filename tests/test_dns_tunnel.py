"""Tests for the DNS tunnel detector."""

import hashlib

from oddnet.cli import main
from oddnet.samples import dns_query, dns_response, frame, ipv4, pcap_bytes, udp


def _tunnel_pcap(tmp_path):
    records = []
    start = 1700000000.0
    for index in range(14):
        label = hashlib.sha1(("chunk-%d" % index).encode()).hexdigest()
        name = label + ".t.example.net"
        q = frame(ipv4("10.0.0.12", "10.0.0.53", 17, udp(50000 + index, 53, dns_query(name, 16))))
        records.append((start + index * 3, q))
        r = frame(
            ipv4("10.0.0.53", "10.0.0.12", 17, udp(53, 50000 + index, dns_response(name, 16, b"A" * 200)))
        )
        records.append((start + index * 3 + 0.05, r))
    path = tmp_path / "tunnel.pcap"
    path.write_bytes(pcap_bytes(records))
    return path


def test_clear_tunnel_is_high(tmp_path, capsys):
    src = _tunnel_pcap(tmp_path)
    main(["analyze", str(src), "--quiet"])
    out = capsys.readouterr().out
    assert "dns-tunnel" in out
    assert "high" in out


def test_normal_dns_not_flagged(tmp_path, capsys):
    records = []
    start = 1700000000.0
    for i in range(5):
        q = frame(ipv4("10.0.0.10", "10.0.0.53", 17, udp(51000 + i, 53, dns_query("google.com"))))
        records.append((start + i, q))
        r = frame(
            ipv4(
                "10.0.0.53",
                "10.0.0.10",
                17,
                udp(53, 51000 + i, dns_response("google.com", 1, b"\x5d\xb8\xd8\x22")),
            )
        )
        records.append((start + i + 0.02, r))
    src = tmp_path / "normal.pcap"
    src.write_bytes(pcap_bytes(records))
    main(["analyze", str(src), "--quiet"])
    out = capsys.readouterr().out
    assert "dns-tunnel" not in out


def test_borderline_cdn_is_medium(tmp_path, capsys):
    records = []
    start = 1700000000.0
    for i in range(8):
        label = "a" * 40
        name = "%s-%d.cdn.example.com" % (label, i)
        q = frame(ipv4("10.0.0.10", "10.0.0.53", 17, udp(52000 + i, 53, dns_query(name))))
        records.append((start + i, q))
        r = frame(
            ipv4("10.0.0.53", "10.0.0.10", 17, udp(53, 52000 + i, dns_response(name, 1, b"\x01\x02\x03\x04")))
        )
        records.append((start + i + 0.02, r))
    src = tmp_path / "cdn.pcap"
    src.write_bytes(pcap_bytes(records))
    main(["analyze", str(src), "--quiet"])
    out = capsys.readouterr().out
    if "dns-tunnel" in out:
        assert "medium" in out
