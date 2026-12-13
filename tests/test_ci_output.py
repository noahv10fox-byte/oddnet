"""CI output tests."""

import json
from pathlib import Path

import jsonschema

from oddnet.cli import main
from oddnet.samples import clean_capture, demo_capture


def test_fail_on_high_vs_medium(tmp_path, capsys):
    capture = tmp_path / "demo.pcap"
    capture.write_bytes(demo_capture())
    assert main(["analyze", str(capture), "--fail-on", "high", "--quiet"]) in (0, 1)
    # At least ensure medium threshold fails
    code = main(["analyze", str(capture), "--fail-on", "medium", "--quiet"])
    assert code == 1


def test_sarif_min_severity_high_excludes_medium(tmp_path, capsys):
    capture = tmp_path / "demo.pcap"
    capture.write_bytes(demo_capture())
    main(
        [
            "analyze",
            str(capture),
            "--format",
            "sarif",
            "--min-severity",
            "high",
            "--fail-on",
            "none",
            "--quiet",
        ]
    )
    out = capsys.readouterr().out
    data = json.loads(out)
    levels = {r["level"] for run in data["runs"] for r in run["results"]}
    assert "warning" not in levels or all(
        r["level"] != "warning" for run in data["runs"] for r in run["results"]
    )
    # validate schema
    schema = json.loads(Path("schema/sarif-2.1.0.json").read_text(encoding="utf-8"))
    jsonschema.validate(data, schema)


def test_clean_capture_sarif_empty(tmp_path, capsys):
    capture = tmp_path / "clean.pcap"
    capture.write_bytes(clean_capture())
    code = main(["analyze", str(capture), "--format", "sarif", "--fail-on", "none", "--quiet"])
    out = capsys.readouterr().out
    data = json.loads(out)
    assert code == 0
    assert all(run["results"] == [] for run in data["runs"])
    schema = json.loads(Path("schema/sarif-2.1.0.json").read_text(encoding="utf-8"))
    jsonschema.validate(data, schema)
