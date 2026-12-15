from oddnet.report import summarize_protocols


def test_empty() -> None:
    assert summarize_protocols(None) == []
    assert summarize_protocols([]) == []


def test_single_packet() -> None:
    records = [
        {
            "proto": "tcp",
            "packets": 1,
            "bytes": 60,
            "first_seen": 1.0,
            "last_seen": 1.0,
        }
    ]
    out = summarize_protocols(records)
    assert len(out) == 1
    assert out[0]["proto"] == "tcp"
    assert out[0]["packets"] == 1
    assert out[0]["bytes"] == 60
    assert out[0]["duration"] == 0.0


def test_repeated_times() -> None:
    records = [
        {
            "proto": "udp",
            "packets": 2,
            "bytes": 100,
            "first_seen": 5.0,
            "last_seen": 5.0,
        }
    ]
    out = summarize_protocols(records)
    assert out[0]["duration"] == 0.0
    assert out[0]["packets"] == 2


def test_flow_object_input() -> None:
    from oddnet.capture import packets_from_bytes
    from oddnet.detectors import Settings, analyze
    from oddnet.flows import Flow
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
    flows = list(analysis.flows.values())
    assert all(isinstance(f, Flow) for f in flows)
    out = summarize_protocols(flows)
    assert len(out) >= 1
    assert out[0]["proto"] == "tcp"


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
    assert "protocols" in data
    assert len(data["protocols"]) >= 1


def test_invalid_fields_default() -> None:
    records = [
        {
            "proto": "tcp",
            "packets": "z",
            "bytes": "w",
            "first_seen": "bad",
            "last_seen": "bad",
        }
    ]
    out = summarize_protocols(records)
    assert len(out) == 1
    assert out[0]["packets"] == 0
    assert out[0]["bytes"] == 0
    assert out[0]["first_seen"] == 0.0
    assert out[0]["last_seen"] == 0.0
    assert out[0]["duration"] == 0.0
