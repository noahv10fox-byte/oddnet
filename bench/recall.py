"""Download the malware and DNS-tunnel captures and print the detector set.

    python bench/recall.py
    python bench/recall.py --sensitive

Files go to bench/recall-captures/ (gitignored).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import urllib.request
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent
TARGET = ROOT / "recall-captures"


def digest(path: Path) -> str:
    sha = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            sha.update(chunk)
    return sha.hexdigest()


def fetch(entry: dict) -> Path:
    TARGET.mkdir(parents=True, exist_ok=True)
    path = TARGET / entry["name"]
    if path.exists() and digest(path) == entry["sha256"]:
        return path
    request = urllib.request.Request(entry["url"], headers={"User-Agent": "oddnet-recall/0.1"})
    with urllib.request.urlopen(request, timeout=120) as response:
        path.write_bytes(response.read())
    if digest(path) != entry["sha256"]:
        raise ValueError("sha256 mismatch for %s" % entry["name"])
    return path


def main() -> int:
    parser = argparse.ArgumentParser(description="Measure detector output on real malware captures.")
    parser.add_argument("--sensitive", action="store_true", help="use the sensitive profile")
    args = parser.parse_args()

    from oddnet.capture import read_packets
    from oddnet.config import settings_for
    from oddnet.detectors import analyze

    manifest = json.loads((ROOT / "recall.json").read_text(encoding="utf-8"))
    settings = settings_for("sensitive" if args.sensitive else "balanced")
    print("profile: %s" % ("sensitive" if args.sensitive else "balanced"))
    for entry in manifest["captures"]:
        path = fetch(entry)
        packets = list(read_packets(str(path)))
        result = analyze(packets, settings)
        counts = Counter(finding.detector for finding in result.findings)
        print("%-20s %-10s %7d pkts  %s" % (entry["name"], entry["kind"], len(packets), dict(counts)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
