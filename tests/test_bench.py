"""Performance guard for oddnet analysis."""

import importlib.util
import os
import tempfile
import time

from oddnet.capture import read_packets
from oddnet.detectors import Settings, analyze


def _perf_module():
    path = os.path.join(os.path.dirname(__file__), "..", "bench", "perf.py")
    spec = importlib.util.spec_from_file_location("perf", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_large_capture_analysis_stays_under_ten_seconds():
    perf = _perf_module()
    records = perf.build_records(20000)
    blob = perf.pcap_bytes(records)
    handle = tempfile.NamedTemporaryFile(suffix=".pcap", delete=False)
    handle.write(blob)
    handle.close()
    try:
        packets = list(read_packets(handle.name))
        start = time.perf_counter()
        analyze(packets, Settings())
        elapsed = time.perf_counter() - start
    finally:
        os.unlink(handle.name)
    assert elapsed < 10.0
