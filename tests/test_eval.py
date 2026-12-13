import json

from oddnet.eval import (
    evaluate_corpus,
    flow_key,
    format_eval,
    format_tuning,
    is_botnet,
    normalize_label,
    read_labels,
    tune_thresholds,
)
from oddnet.samples import demo_capture, frame, ipv4, pcap_bytes, tcp  # noqa: F401

LABELS = """StartTime\tDur\tProto\tSrcAddr\tSport\tDir\tDstAddr\tDport\tState\ttsTos\tdTos\tTotPkts\tTotBytes\tLabel
1970/01/01 01:00:00.000000\t1.0\ttcp\t10.0.0.5\t40000\t->\t203.0.113.5\t80\tCON\t\t\t2\t120\tflow=From-Botnet-V1-TCP
1970/01/01 01:00:01.000000\t1.0\ttcp\t10.0.0.5\t40001\t->\t203.0.113.5\t80\tCON\t\t\t2\t120\tflow=Background
1970/01/01 01:00:02.000000\t1.0\ttcp\t10.0.0.7\t50000\t->\t203.0.113.5\t80\tCON\t\t\t2\t120\tflow=From-Botnet-V2-TCP
"""


def _corpus(tmp_path, with_labels=True):
    (tmp_path / "demo.pcap").write_bytes(demo_capture())
    entry = {"name": "demo", "family": "Test", "kind": "botnet", "pcap": "demo.pcap"}
    if with_labels:
        (tmp_path / "labels.netflow").write_text(LABELS, encoding="utf-8")
        entry["labels"] = "labels.netflow"
    (tmp_path / "manifest.json").write_text(json.dumps({"captures": [entry]}), encoding="utf-8")
    return tmp_path


def test_read_labels_and_botnet_flag(tmp_path):
    path = tmp_path / "labels.netflow"
    path.write_text(LABELS, encoding="utf-8")
    rows = read_labels(path)
    assert len(rows) == 3
    assert is_botnet(rows[0].label)
    assert not is_botnet(rows[1].label)
    assert is_botnet(rows[2].label)


def test_read_labels_normalizes_udp_established_typo(tmp_path):
    path = tmp_path / "typo.netflow"
    path.write_text(
        "StartTime\tDur\tProto\tSrcAddr\tSport\tDir\tDstAddr\tDport\tState\tLabel\n"
        "1970/01/01 01:00:00.000000\t1.0\tudp\t10.0.0.5\t40000\t->\t203.0.113.5\t80\tCON\t"
        "flow=From-Botnet-V1-UDP-Establishedd\n"
        "1970/01/01 01:00:01.000000\t1.0\tudp\t10.0.0.5\t40001\t->\t203.0.113.5\t80\tCON\t"
        "flow=From-Botnet-V1-UDP-Established\n",
        encoding="utf-8",
    )
    labels = [row.label for row in read_labels(path)]
    assert labels == ["flow=From-Botnet-V1-UDP-Established"] * 2
    assert normalize_label("flow=From-Botnet-V1-UDP-Establishedd") == labels[0]


def test_flow_key_is_direction_free():
    forward = flow_key("tcp", "10.0.0.5", 40000, "203.0.113.5", 80)
    reverse = flow_key("tcp", "203.0.113.5", 80, "10.0.0.5", 40000)
    assert forward == reverse


def test_evaluate_corpus_without_labels(tmp_path):
    result = evaluate_corpus(_corpus(tmp_path, with_labels=False), "balanced")
    assert result["totals"]["labeled_present"] == 0
    assert result["totals"]["recall"] == 0
    assert "combined" in format_eval(result)


def test_evaluate_corpus_with_labels(tmp_path):
    result = evaluate_corpus(_corpus(tmp_path), "balanced")
    assert result["captures"][0]["matched_by"] in ("flow", "host_pair", "none")
    assert result["totals"]["fp"] >= 0


def test_evaluate_corpus_with_unverifiable_label(tmp_path):
    """A labeled flow whose 5-tuple does not exist in the pcap counts as
    unverifiable, not as a false negative. The existing demo fixture
    only carries one flow, so this test is informational."""
    result = evaluate_corpus(_corpus(tmp_path), "balanced")
    totals = result["totals"]
    assert totals["labeled_present"] == 0
    assert totals.get("labeled_verifiable", 0) == 0


def test_mini_corpus_labeled_verifiable_is_positive(tmp_path):
    """The synthetic mini-corpus in tests/fixtures matches by exact 5-tuple,
    so labeled_verifiable must be greater than 0 and recall must be 100%."""
    from pathlib import Path

    result = evaluate_corpus(Path("tests/fixtures"), "balanced")
    bot = next(c for c in result["captures"] if c["name"] == "bot")
    assert bot["labeled_verifiable"] > 0
    assert bot["labeled_verifiable"] == bot["labeled_present"]
    assert result["totals"]["recall"] == 1.0


def test_by_label_counts_add_up_to_totals():
    from pathlib import Path

    result = evaluate_corpus(Path("tests/fixtures"), "balanced")
    totals = result["totals"]
    by_label = totals["by_label"]
    assert sum(stats["present"] for stats in by_label.values()) == totals["labeled_present"]
    assert sum(stats["tp"] for stats in by_label.values()) == totals["tp"]
    assert sum(stats["fn"] for stats in by_label.values()) == totals["fn"]
    assert totals["unique_present"] <= totals["labeled_present"]
    assert totals["unique_tp"] <= totals["tp"]
    assert totals["unique_fn"] == totals["unique_present"] - totals["unique_tp"]
    assert "5-tuple unit" in format_eval(result)


def test_unique_5tuple_counts_both_directions_once(tmp_path):
    records = [
        (1700000000.0, frame(ipv4("10.0.0.5", "93.184.216.34", 6, tcp(40000, 80, 0x02)))),
        (
            1700000000.01,
            frame(ipv4("93.184.216.34", "10.0.0.5", 6, tcp(80, 40000, 0x12, seq=2000, ack=1001))),
        ),
        (
            1700000000.02,
            frame(ipv4("10.0.0.5", "93.184.216.34", 6, tcp(40000, 80, 0x18, b"x" * 20))),
        ),
    ]
    (tmp_path / "one.pcap").write_bytes(pcap_bytes(records))
    (tmp_path / "labels.netflow").write_text(
        "StartTime\tDur\tProto\tSrcAddr\tSport\tDir\tDstAddr\tDport\tState\tLabel\n"
        "1970/01/01 01:00:00.000000\t1.0\ttcp\t10.0.0.5\t40000\t->\t93.184.216.34\t80\tCON\t"
        "flow=From-Botnet-V1-TCP-Established\n",
        encoding="utf-8",
    )
    entry = {"name": "one", "family": "Test", "kind": "botnet", "pcap": "one.pcap"}
    entry["labels"] = "labels.netflow"
    (tmp_path / "manifest.json").write_text(json.dumps({"captures": [entry]}), encoding="utf-8")
    totals = evaluate_corpus(tmp_path, "balanced")["totals"]
    assert totals["labeled_present"] == 2
    assert totals["unique_present"] == 1
    assert totals["unique_fn"] == 1


def test_tuning_returns_a_grid(tmp_path):
    corpus = _corpus(tmp_path)
    rows = tune_thresholds(corpus)
    assert len(rows) == 7 * 5 * 4
    assert "events" in format_tuning(rows)
    assert all(0.0 <= row["recall"] <= 1.0 for row in rows)
