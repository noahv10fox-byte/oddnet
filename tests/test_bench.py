import json
from pathlib import Path

import pytest

from oddnet.capture import packets_from_bytes, read_packets
from oddnet.detectors import Settings, analyze
from oddnet.samples import demo_capture

BENCH = Path(__file__).resolve().parents[1] / "bench"
CAPTURES = BENCH / "captures"
EXPECTED = json.loads((BENCH / "expected.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("name", sorted(name for name in EXPECTED if name != "demo.pcap"))
def test_bench_capture_detectors(name):
    path = CAPTURES / name
    if not path.exists():
        pytest.skip("bench capture missing; run python bench/run.py")
    packets = list(read_packets(str(path)))
    result = analyze(packets, Settings())
    got = sorted({finding.detector for finding in result.findings})
    assert got == sorted(EXPECTED[name]["detectors"])


def test_demo_capture_detectors():
    result = analyze(packets_from_bytes(demo_capture()), Settings())
    got = sorted({finding.detector for finding in result.findings})
    assert got == sorted(EXPECTED["demo.pcap"]["detectors"])


def test_every_bench_capture_has_expectation():
    manifest = json.loads((BENCH / "manifest.json").read_text(encoding="utf-8"))
    names = {entry["name"] for entry in manifest["captures"]}
    assert names <= set(EXPECTED)
