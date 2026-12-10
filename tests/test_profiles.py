import json
from pathlib import Path

import pytest

from oddnet.capture import read_packets
from oddnet.config import PROFILES, settings_for
from oddnet.detectors import DETECTOR_NAMES, analyze

BENCH = Path(__file__).resolve().parents[1] / "bench"
CAPTURES = BENCH / "captures"
CLEAN = ["dns.cap", "http_gzip.cap", "http_redirects.pcapng", "http2-16-ssl.pcapng", "dhcp.pcap"]
EXPECTED_FALSE_POSITIVES = {"strict": 0, "balanced": 0, "sensitive": 0}


def test_profiles_exist():
    assert PROFILES == ("strict", "balanced", "sensitive")


def test_unknown_profile_raises():
    with pytest.raises(ValueError):
        settings_for("paranoid")


@pytest.mark.parametrize("profile", PROFILES)
def test_clean_corpus_false_positives(profile):
    missing = [name for name in CLEAN if not (CAPTURES / name).exists()]
    if missing:
        pytest.skip("bench captures missing; run python bench/run.py")
    settings = settings_for(profile)
    false_positives = 0
    for name in CLEAN:
        packets = list(read_packets(str(CAPTURES / name)))
        false_positives += len(analyze(packets, settings).findings)
    assert false_positives == EXPECTED_FALSE_POSITIVES[profile]


def test_every_detector_is_in_the_bench_registry():
    registry = json.loads((BENCH / "detectors.json").read_text(encoding="utf-8"))
    assert set(registry) == set(DETECTOR_NAMES)
    expected = json.loads((BENCH / "expected.json").read_text(encoding="utf-8"))
    for name, capture in registry.items():
        assert capture in expected, "%s points to a missing capture" % name
        assert name in expected[capture]["detectors"], "%s is not expected on %s" % (name, capture)
