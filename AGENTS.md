# AGENTS.md

Notes for an automated agent that works on this repo.

## What this project is

`oddnet` reads a packet capture, groups packets into flows, reassembles TCP
streams and IP fragments, and ranks unusual traffic. It is a passive, offline
tool. It must never open a socket, send traffic or execute code from a capture.

## Commands that work

Run from the repository root. On Windows use Git Bash, not `cmd.exe`.

```sh
# Install with dev tools
python -m pip install -e ".[dev]"

# Tests
python -m pytest -q

# Tests with the coverage gate (80%)
python -m pytest --cov=oddnet --cov-report=term-missing

# Lint and format
python -m ruff check .
python -m ruff format --check .

# Types
python -m mypy

# Built-in check: every detector fires, a clean capture stays quiet
oddnet selftest

# Demo capture (writes examples/suspicious.pcap, which is gitignored)
oddnet demo --out examples/suspicious.pcap
oddnet analyze examples/suspicious.pcap

# Public-capture regression set (needs network on the first run)
python bench/run.py

# Throughput and memory
python bench/perf.py --packets 50000
```

If the package is not installed, prefix commands with `PYTHONPATH=src`, for
example `PYTHONPATH=src python -m oddnet selftest`.

## Code conventions

- Python 3.9 or newer. Standard library only. No new runtime dependency.
- Keep `src/oddnet` free of I/O except: reading a capture, reading or writing a
  baseline, and writing a report.
- A detector is a function that takes packets or flows and returns a list of
  `Finding`. Keep it pure and deterministic.
- Scores are integers from 0 to 100. 75+ is high, 55+ is medium, the rest is
  low. Do not raise a score to make a test pass.
- Evidence values must be JSON-safe: strings, numbers, booleans, lists.
- Never put a password or a token in evidence. Write `<redacted>`.
- Line length is 110. Ruff enforces imports and unused names.
- Tests build captures in memory with helpers from `oddnet.samples`. Do not
  add binary fixtures unless there is no other way.
- When a test asserts a score, keep the assertion meaningful: assert the
  detector name and the evidence, not only a number.

## Traps

- No large binary captures in git. `bench/captures/` and `examples/*.pcap` are
  ignored; `bench/run.py` downloads the public files.
- The bench captures come from the Wireshark sample wiki. They are small,
  public and mostly benign. They are not malware.
- Timestamps and timing tests are not deterministic. Do not assert wall time.
- `--max-packets` defaults to 1,000,000. A test that needs more must say so.
- A clean report is not proof of a clean capture. Do not describe it as such
  in docs or output.
- The parser accepts truncated frames. A short capture is valid, not an error.
- `oddnet analyze` exits 1 when a finding reaches `--fail-on` (default high).
  In scripts, pass `--fail-on none` when you only want the text.

## Files that matter

```text
src/oddnet/capture.py     pcap/pcapng, Ethernet, IP, TCP/UDP, fragments
src/oddnet/stream.py      TCP segment reassembly
src/oddnet/flows.py       flow grouping and stream building
src/oddnet/dns.py         DNS message parser
src/oddnet/detectors.py   all detectors, scoring and the analyze() entry point
src/oddnet/baseline.py    per-host profile
src/oddnet/report.py      text, JSON and Markdown output
src/oddnet/cli.py         argparse entry point
bench/                    public captures, expected results, perf script
```
