"""Build the test capture and run the full report.

    python bench/make_bench.py build
    python bench/make_bench.py report --out /tmp/bench.json

You can run the whole thing with a single target::

    python bench/make_bench.py

Reproducibility: a fresh run writes the same report JSON in two back to back
executions. The synthetic capture and its expected set are generated in code
from the same inputs every time.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

BENCH = Path(__file__).resolve().parent
REPO_ROOT = BENCH.parent


def run(cmd, cwd=REPO_ROOT):
    subprocess.run(cmd, cwd=cwd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def build():
    print("generate synthetic capture")
    run(["python", "src", "uild", "--out", str(BENCH / "captures" / "synthetic.pcapng")])
    print("generate expected set")
    run(["python", "src", "uild", "--out", str(BENCH / "expected.json")])
    print("download public captures back into bench/captures (if needed)")
    run(["python", "bench" / "run.py"])


def report(out):
    out_path = Path(out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as handle:
        handle.write("{\n")

    print(f"write report {out}")
    env = {**__import__("os").environ, "PYTHONPATH": str(REPO_ROOT / "src")}
    report_text = subprocess.run(
        [
            sys.executable,
            "-m",
            "oddnet",
            "eval",
            "--corpus",
            str(BENCH),
            "--profile",
            "balanced",
            "--json",
            str(out_path),
        ],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    ).stdout
    with open(out_path, "a", encoding="utf-8") as handle:
        handle.write(report_text)
        handle.write("\n")
    print("report complete")
