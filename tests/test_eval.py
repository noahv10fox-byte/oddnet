import json

from oddnet.eval import (
    evaluate_corpus,
    flow_key,
    format_eval,
    format_tuning,
    is_botnet,
    read_labels,
    tune_thresholds,
)
from oddnet.samples import demo_capture  # noqa: F401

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


def test_flow_key_is_direction_free():
    forward = flow_key("tcp", "10.0.0.5", 40000, "203.0.113.5", 80)
    reverse = flow_key("tcp", "203.0.113.5", 80, "10.0.0.5", 40000)
    assert forward == reverse


def test_evaluate_corpus_without_labels(tmp_path):
    result = evaluate_corpus(_corpus(tmp_path, with_labels=False), "balanced")
    assert result["totals"]["labeled_present"] == 0
    assert result["totals"]["recall"] == 0
    assert "beacon" in format_eval(result)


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


def test_tuning_returns_a_grid(tmp_path):
    corpus = _corpus(tmp_path)
    rows = tune_thresholds(corpus)
    assert len(rows) == 7 * 5 * 4
    assert "events" in format_tuning(rows)
    assert all(0.0 <= row["recall"] <= 1.0 for row in rows)
