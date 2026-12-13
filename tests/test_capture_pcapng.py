"""Extra pcapng coverage."""

import struct

import pytest

from oddnet.capture import CaptureError, packets_from_bytes
from oddnet.detectors import Settings, analyze
from oddnet.report import to_dict
from oddnet.samples import frame, ipv4, pcap_bytes, pcapng_bytes, tcp


def _block(block_type, body):
    padding = b"\x00" * (-len(body) % 4)
    total = 12 + len(body) + len(padding)
    return struct.pack("<II", block_type, total) + body + padding + struct.pack("<I", total)


def _block_be(block_type, body):
    padding = b"\x00" * (-len(body) % 4)
    total = 12 + len(body) + len(padding)
    return struct.pack(">II", block_type, total) + body + padding + struct.pack(">I", total)


def test_pcapng_two_interfaces():
    shb = struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)
    idb = struct.pack("<HHI", 1, 0, 65535)
    data0 = frame(ipv4("10.0.0.1", "10.0.0.2", 6, tcp(1234, 80, 0x02)))
    epb0 = struct.pack("<IIIII", 0, 1700000000, 0, len(data0), len(data0)) + data0
    data1 = frame(ipv4("10.0.0.3", "10.0.0.4", 6, tcp(5678, 80, 0x02)))
    epb1 = struct.pack("<IIIII", 1, 1700000001, 0, len(data1), len(data1)) + data1
    blob = _block(0x0A0D0D0A, shb) + _block(1, idb) + _block(1, idb) + _block(6, epb0) + _block(6, epb1)
    packets = packets_from_bytes(blob)
    assert len(packets) == 2
    assert packets[0].src == "10.0.0.1"
    assert packets[1].src == "10.0.0.3"


def test_pcapng_two_sections():
    record0 = frame(ipv4("10.0.0.1", "10.0.0.2", 6, tcp(1234, 80, 0x02)))
    record1 = frame(ipv4("10.0.0.3", "10.0.0.4", 6, tcp(5678, 80, 0x02)))
    b0 = pcapng_bytes([(1700000000.0, record0)])
    b1 = pcapng_bytes([(1700000001.0, record1)])
    packets = packets_from_bytes(b0 + b1)
    assert len(packets) == 2


def test_pcapng_truncated_raises():
    record = frame(ipv4("10.0.0.1", "10.0.0.2", 6, tcp(1234, 80, 0x02)))
    blob = pcapng_bytes([(1700000000.0, record)])
    with pytest.raises(CaptureError):
        packets_from_bytes(blob[:-5])


def test_pcapng_mixed_endian_raises():
    shb_le = struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)
    shb_be = struct.pack(">IHHq", 0x1A2B3C4D, 1, 0, -1)
    idb = struct.pack("<HHI", 1, 0, 65535)
    blob = _block(0x0A0D0D0A, shb_le) + _block(1, idb) + _block_be(0x0A0D0D0A, shb_be)
    with pytest.raises(CaptureError):
        packets_from_bytes(blob)


def test_pcap_vs_pcapng_json_equal():
    record = frame(ipv4("10.0.0.1", "10.0.0.2", 6, tcp(1234, 80, 0x18, b"GET / HTTP/1.1\r\n")))
    pcap_blob = pcap_bytes([(1700000000.5, record)])
    png_blob = pcapng_bytes([(1700000000.5, record)])
    a = analyze(packets_from_bytes(pcap_blob), Settings())
    b = analyze(packets_from_bytes(png_blob), Settings())
    assert to_dict(a) == to_dict(b)
