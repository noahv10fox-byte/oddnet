from oddnet.report import summarize_destinations


def test_empty() -> None:
    assert summarize_destinations(None) == []
    assert summarize_destinations([]) == []


def test_single_packet() -> None:
    records = [
        {
            "src": "10.0.0.1",
            "dst": "10.0.0.2",
            "packets": 1,
            "bytes": 60,
            "first_seen": 1.0,
            "last_seen": 1.0,
        }
    ]
    out = summarize_destinations(records)
    assert len(out) == 1
    assert out[0]["host"] == "10.0.0.2"
    assert out[0]["packets"] == 1
    assert out[0]["bytes"] == 60


def test_analysis_object() -> None:
    from oddnet.capture import packets_from_bytes
    from oddnet.detectors import Settings, analyze
    from oddnet.report import to_dict
    from oddnet.samples import frame, ipv4, pcap_bytes, tcp

    blob = pcap_bytes(
        [
            (
                1700000000.0,
                frame(ipv4("10.0.0.10", "93.184.216.34", 6, tcp(40000, 443, 0x02))),
            )
        ]
    )
    analysis = analyze(packets_from_bytes(blob), Settings())
    data = to_dict(analysis)
    assert "destinations" in data
    assert len(data["destinations"]) >= 1


def test_invalid_fields_default() -> None:
    records = [
        {
            "src": "a",
            "dst": "b",
            "packets": "z",
            "bytes": "w",
            "first_seen": "bad",
            "last_seen": "bad",
        }
    ]
    out = summarize_destinations(records)
    assert len(out) == 1
    assert out[0]["packets"] == 0
    assert out[0]["bytes"] == 0
    assert out[0]["first_seen"] == 0.0
    assert out[0]["last_seen"] == 0.0
