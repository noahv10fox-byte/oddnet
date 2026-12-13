# AGENTS.md

Notes for an automated agent that works on this repo.

`oddnet` reads a packet capture, groups packets into flows, reassembles TCP
streams and IP fragments, and ranks unusual traffic. It is passive and offline.
It must never open a socket, send traffic or execute code from a capture.

## Commands

Run from the repository root. On Windows use Git Bash, not `cmd.exe`.

```sh
python -m pip install -e ".[dev]"
python -m pytest -q
python -m pytest --cov=oddnet --cov-report=term-missing
python -m ruff check .
python -m ruff format --check .
python -m mypy
oddnet selftest
python bench/run.py
```

If the package is not installed, use `PYTHONPATH=src python -m oddnet ...`.

## Conventions

- Python 3.9 or newer. Standard library only. No new runtime dependency.
- Keep `src/oddnet` free of I/O except reading a capture, reading or writing a
  baseline, and writing a report.
- A detector takes packets or flows and returns a list of `Finding`. Keep it
  pure and deterministic.
- Scores are 0 to 100. 75+ is high, 55+ is medium, the rest is low. Do not
  raise a score to make a test pass.
- Evidence must be JSON-safe. Never put a password or token in evidence; write
  `<redacted>`.
- Line length is 110. Ruff enforces imports and unused names.
- Tests build captures in memory with helpers from `oddnet.samples`. Do not add
  binary fixtures unless there is no other way.
- Assert the detector name and the evidence, not only a score.

## Traps

- No large binary captures in git. `bench/captures/` and `examples/*.pcap` are
  ignored; `bench/run.py` downloads the public files.
- The bench captures are small, public Wireshark samples. They are not malware.
- Do not assert wall time. Timing tests are not deterministic.
- A clean report is not proof of a clean capture. Do not describe it as such.
- `oddnet analyze` exits 1 when a finding reaches `--fail-on` (default high).
  Pass `--fail-on none` in scripts that only want the text.
- The CTU recall numbers use the local corpus from `bench/corpus.py`. The
  captures and labels are not committed.

## Files

```text
src/oddnet/capture.py     pcap/pcapng, Ethernet, IP, TCP/UDP, fragments
src/oddnet/flows.py       flow grouping and stream building
src/oddnet/detectors.py   detectors, scoring and analyze()
src/oddnet/eval.py        labeled-corpus recall and precision
src/oddnet/report.py      text, JSON and Markdown output
src/oddnet/cli.py         argparse entry point
bench/                    public captures, expected results, perf script
```
