"""Build a local labeled corpus for `oddnet eval`.

    python bench/corpus.py --out /c/tmp/oddnet-corpus

Downloads public captures and their CTU flow labels. Not committed.
"""

from __future__ import annotations

import argparse
import json
import urllib.request
from pathlib import Path

CTU = "https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-%d/%s"
CAPTURES = [
    ("ctu9a", "9", "2013-08-20_captureWin5", "Neris", "botnet"),
    ("ctu2", "2", "2013-08-20_capture-win2", "Neris", "botnet"),
    ("ctu14", "14", "2013-10-18_capture-win15", "Neris", "botnet"),
    ("ctu22", "22", "2013-11-06_capture-win8", "Neris", "botnet"),
    ("ctu23", "23", "2013-11-06_capture-win12", "Neris", "botnet"),
]
FAMILIES = [
    (
        "trickbot",
        "https://github.com/jstrosch/malware-samples/raw/master/binaries/trickbot/2020/May/samples_pcap.zip",
        "Trickbot",
    ),
    (
        "njrat",
        "https://raw.githubusercontent.com/chiraanth/njrat-analysis/master/data/wireshark_njrat.pcapng",
        "njRAT",
    ),
]


def fetch(url: str, path: Path) -> None:
    if path.exists() and path.stat().st_size:
        return
    print("download %s" % url)
    request = urllib.request.Request(url, headers={"User-Agent": "oddnet-corpus/0.1"})
    with urllib.request.urlopen(request, timeout=180) as response:
        path.write_bytes(response.read())


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    root = Path(args.out)
    labels = root / "labels"
    labels.mkdir(parents=True, exist_ok=True)
    entries = []
    for name, botnet, capture, family, kind in CAPTURES:
        pcap = root / (name + ".pcap")
        fetch(CTU % (int(botnet), capture + ".pcap"), pcap)
        label = labels / (name + ".netflow")
        fetch(CTU % (int(botnet), capture + ".netflow"), label)
        entries.append(
            {
                "name": name,
                "family": family,
                "kind": kind,
                "pcap": pcap.name,
                "labels": "labels/" + label.name,
            }
        )
    for name, url, family in FAMILIES:
        suffix = ".pcapng" if url.endswith(".pcapng") else ".zip"
        target = root / (name + suffix)
        fetch(url, target)
        if suffix == ".zip":
            import zipfile

            with zipfile.ZipFile(target) as archive:
                member = next(item for item in archive.namelist() if item.endswith(".pcap"))
                archive.extract(member, root, pwd=b"infected")
            pcap = root / Path(member).name
        else:
            pcap = root / (name + ".pcap")
            target.rename(pcap)
        entries.append({"name": name, "family": family, "kind": "botnet", "pcap": pcap.name})
    (root / "manifest.json").write_text(json.dumps({"captures": entries}, indent=2), encoding="utf-8")
    print("wrote %s with %d captures" % (root / "manifest.json", len(entries)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
