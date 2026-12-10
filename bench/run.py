"""Run the public-capture regression set.

The captures are not in git. This script downloads any missing file, checks its
SHA-256, analyzes it and compares the detector set with expected.json.

    python bench/run.py
    python bench/run.py --download-only
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import urllib.request
from pathlib import Path
from typing import List, Tuple

ROOT = Path(__file__).resolve().parent
CAPTURES = ROOT / "captures"


def load(name: str) -> dict:
    with open(ROOT / name, encoding="utf-8") as handle:
        return json.load(handle)


def digest(path: Path) -> str:
    sha = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            sha.update(chunk)
    return sha.hexdigest()


def download(entry: dict, base_url: str) -> Path:
    CAPTURES.mkdir(parents=True, exist_ok=True)
    target = CAPTURES / entry["name"]
    request = urllib.request.Request(base_url + entry["name"], headers={"User-Agent": "oddnet-bench/0.1"})
    with urllib.request.urlopen(request, timeout=60) as response:
        target.write_bytes(response.read())
    return target


def analyze_capture(path: Path) -> List[str]:
    from oddnet.capture import read_packets
    from oddnet.detectors import Settings, analyze

    packets = list(read_packets(str(path)))
    result = analyze(packets, Settings())
    return sorted({finding.detector for finding in result.findings})


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the oddnet regression captures.")
    parser.add_argument("--download-only", action="store_true", help="fetch captures, do not analyze")
    args = parser.parse_args()

    manifest = load("manifest.json")
    expected = load("expected.json")
    base_url = manifest["base_url"]
    failures = 0
    rows: List[Tuple[str, str, str, str]] = []

    for entry in manifest["captures"]:
        name = entry["name"]
        path = CAPTURES / name
        if not path.exists():
            print("downloading %s" % name)
            try:
                path = download(entry, base_url)
            except OSError as exc:
                rows.append((name, "missing", "-", str(exc)))
                failures += 1
                continue
        actual_hash = digest(path)
        if actual_hash != entry["sha256"]:
            rows.append((name, "hash mismatch", "-", actual_hash[:12]))
            failures += 1
            continue
        if args.download_only:
            rows.append((name, "downloaded", "-", "ok"))
            continue
        want = sorted(expected[name]["detectors"])
        try:
            got = analyze_capture(path)
        except Exception as exc:  # noqa: BLE001 - a crash is a failed check
            rows.append((name, "error", "-", repr(exc)))
            failures += 1
            continue
        status = "ok" if got == want else "CHANGED"
        if got != want:
            failures += 1
        rows.append((name, status, ", ".join(want) or "-", ", ".join(got) or "-"))

    width = max(len(row[0]) for row in rows) if rows else 4
    for name, status, want, got in rows:
        print("%-*s  %-14s  want: %-26s  got: %s" % (width, name, status, want, got))
    print("\n%d capture(s), %d failure(s)" % (len(rows), failures))
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
