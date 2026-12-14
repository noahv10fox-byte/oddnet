from oddnet.report import summarize_conversations


def test_empty() -> None:
    assert summarize_conversations(None) == []
    assert summarize_conversations([]) == []


def test_single_packet() -> None:
    records = [
        {
            "src": "10.0.0.1",
            "dst": "10.0.0.2",
            "sport": 1234,
            "dport": 80,
            "proto": "tcp",
            "packets": 1,
            "bytes": 60,
            "first_seen": 1.0,
            "last_seen": 1.0,
            "tcp_flags": 2,
            "incomplete": True,
        }
    ]
    out = summarize_conversations(records)
    assert len(out) == 1
    assert out[0]["one_way"] is True
    assert out[0]["duration"] == 0.0
    assert out[0]["incomplete"] is True


def test_repeated_times() -> None:
    records = [
        {
            "src": "a",
            "dst": "b",
            "sport": 1,
            "dport": 2,
            "proto": "tcp",
            "packets": 2,
            "bytes": 100,
            "first_seen": 5.0,
            "last_seen": 5.0,
            "tcp_flags": 0,
            "incomplete": False,
        }
    ]
    out = summarize_conversations(records)
    assert out[0]["duration"] == 0.0
    assert out[0]["packets"] == 2


def test_flow_without_close_still_listed() -> None:
    records = [
        {
            "src": "x",
            "dst": "y",
            "sport": 10,
            "dport": 20,
            "proto": "udp",
            "packets": 3,
            "bytes": 300,
            "first_seen": 1.0,
            "last_seen": 2.0,
            "tcp_flags": 0,
            "incomplete": False,
        }
    ]
    out = summarize_conversations(records)
    assert len(out) == 1
    assert out[0]["one_way"] is True


def test_merges_both_directions() -> None:
    records = [
        {
            "src": "a",
            "dst": "b",
            "sport": 1,
            "dport": 2,
            "proto": "tcp",
            "packets": 1,
            "bytes": 10,
            "first_seen": 1.0,
            "last_seen": 2.0,
            "tcp_flags": 0,
            "incomplete": False,
        },
        {
            "src": "b",
            "dst": "a",
            "sport": 2,
            "dport": 1,
            "proto": "tcp",
            "packets": 1,
            "bytes": 5,
            "first_seen": 1.5,
            "last_seen": 2.5,
            "tcp_flags": 0,
            "incomplete": False,
        },
    ]
    out = summarize_conversations(records)
    assert len(out) == 1
    assert out[0]["one_way"] is False
    assert out[0]["packets"] == 2
    assert out[0]["bytes"] == 15
    assert out[0]["flows"] == 2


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
    assert "conversations" in data
    assert len(data["conversations"]) >= 1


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
    out = summarize_conversations(flows)
    assert len(out) >= 1


def test_invalid_fields_default() -> None:
    records = [
        {
            "src": "a",
            "dst": "b",
            "sport": "x",
            "dport": "y",
            "proto": "tcp",
            "packets": "z",
            "bytes": "w",
            "first_seen": "bad",
            "last_seen": "bad",
            "tcp_flags": "bad",
            "incomplete": "bad",
        }
    ]
    out = summarize_conversations(records)
    assert len(out) == 1
    assert out[0]["sport"] if "sport" in out[0] else True
    assert out[0]["packets"] == 0
    assert out[0]["bytes"] == 0
    assert out[0]["first_seen"] == 0.0
    assert out[0]["last_seen"] == 0.0
    assert out[0]["tcp_flags"] == 0
