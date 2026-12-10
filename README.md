# oddnet

![oddnet output](docs/demo.png)

**Find unusual traffic in packet captures.**

`oddnet` reads a `.pcap` or `.pcapng` file, reassembles TCP streams and IP
fragments, and ranks the things that look odd: logins in cleartext, DNS that
looks like a tunnel, port scans, ARP conflicts, backdoor ports, beaconing,
large uploads and more.

It uses only the Python standard library. It opens no sockets and sends no
packets. Every run is repeatable: the same file gives the same report.

## What it detects

| Detector | What it flags | Score |
| --- | --- | --- |
| `port-mismatch` | HTTP on 443, TLS on 80, TLS on an odd port, SSH outside 22 | 30-65 |
| `dns-tunnel` | Long or high-entropy labels, many subdomains, TXT/NULL queries, large answers | 55-100 |
| `dns-unusual-port` | A DNS message on a port other than 53 | 70 |
| `dns-nxdomain` | A burst of NXDOMAIN answers to one client (DGA-like) | 70-80 |
| `scan` | One host sends SYN to many ports or many hosts, with few answers | 55-95 |
| `arp-spoof` | One IP claimed by two or more MAC addresses | 85 |
| `arp-flood` | Most ARP packets in the capture come from one MAC | 60-70 |
| `cleartext-credentials` | HTTP Basic auth, HTTP password fields, FTP USER/PASS | 60-70 |
| `cleartext-protocol` | Telnet, FTP, SMTP, POP3, IMAP, rlogin without TLS | 45-60 |
| `suspicious-port` | Traffic to ports used by backdoors, IRC bots, Tor and SOCKS | 60-70 |
| `tcp-anomaly` | NULL scan, XMAS scan, SYN+FIN packets | 75-80 |
| `http-anomaly` | Executable download, scripted client, request to a bare IP | 45-70 |
| `tls-anomaly` | ClientHello without SNI, SNI that is an IP address or random text | 55-65 |
| `beacon` | Regular TCP connections to one destination (low jitter) | 55-70 |
| `volume-outlier` | A flow far larger than the host baseline or the median | 55-95 |
| `icmp-tunnel` | Many large ICMP packets to one destination | 60-90 |

Scores map to confidence: 75 or more is `high`, 55 or more is `medium`, the
rest is `low`.

## What it does not see

No tool detects everything. `oddnet` sees packet headers and cleartext
payloads. It cannot see:

- The contents of TLS, SSH or other encrypted sessions.
- Files, memory, processes or registry changes on a host.
- Malware that uses a covert channel the detectors do not model.
- Attacks that only appear over weeks of baseline traffic. The baseline is
  per host and per capture; it does not learn on its own.

## What an empty report means

An empty report means **nothing matched these 16 checks**. It does **not**
mean the capture is clean.

```text
$ oddnet analyze quiet.pcap
No findings above the score threshold.
```

Read it as: "no rule fired on this file". It does not prove that the hosts are
clean, that the traffic is benign, or that no data left the network. Common
reasons for an empty report:

- The traffic is encrypted and nothing looked unusual in the headers.
- The attack is new, or it is small enough to stay under every threshold.
- The capture is short. Beaconing needs 10 connections; scans need 10 ports
  or hosts; a baseline needs a long, normal capture.
- The capture was truncated by `--max-packets` (the tool warns on stderr).

Treat the report as a list of leads, never as a verdict.

## Install

```sh
python -m pip install .
```

Python 3.9 or newer. No runtime dependencies.

## Usage

```sh
# Analyze one capture
oddnet analyze capture.pcap

# Several captures, JSON and Markdown reports
oddnet analyze day1.pcap day2.pcapng --json out.json --markdown out.md

# CI gate: fail on medium or higher
oddnet analyze capture.pcap --fail-on medium

# Hide noise from a busy subnet
oddnet analyze capture.pcap --allow 10.0.0.0/8 --allow 192.168.1.10

# Show the top 5 only, and stop after 200k packets
oddnet analyze capture.pcap --top 5 --max-packets 200000

# Tune the scanners
oddnet analyze capture.pcap --scan-ports 20 --scan-hosts 25

# Pick a threshold profile (strict, balanced, sensitive)
oddnet analyze capture.pcap --profile sensitive

# Bounded memory on a huge pcapng: 5,000 live flows, LRU eviction
oddnet analyze huge.pcapng --stream --max-flows 5000

# Baseline: learn what is normal, then compare new traffic to it
oddnet baseline clean-day.pcap --out profile.json
oddnet analyze new-day.pcap --baseline profile.json

# Score a labeled corpus: recall and precision per detector and profile
oddnet eval --corpus /tmp/oddnet-corpus --profile all --tune

# Check the install and every detector
oddnet selftest

# Write a synthetic capture with known anomalies, then analyze it
oddnet demo --out suspicious.pcap && oddnet analyze suspicious.pcap
```

### Streaming

`--stream` reads one packet at a time and keeps per-flow state only. After
`--max-flows` live flows (default 5,000) the least recently used flow is
scored and dropped, so memory stays bounded on a multi-gigabyte capture. A
synthetic 1.09 GB pcapng with 700,000 short flows peaks at 14.3 MB, inside a
64 MB budget; the
numbers are in [bench/RESULTS.md](bench/RESULTS.md). Streaming keeps the same
detectors, with two differences: TCP streams are merged in arrival order, and
the median flow size for `volume-outlier` is sampled when a capture has more
than 200,000 flows. Scan, beacon and DNS aggregates keep at most 10,000
sources or domains; a capture with more distinct sources than that loses the
aggregates for the extra sources in streaming mode.

### Baseline scoring

Without a baseline, a large flow is compared with the median flow in the same
capture. With one, it is compared with the same host's average flow, and a
known periodic destination stops scoring unless its interval changes.

| Case | Reference | Minimum ratio | Score |
| --- | --- | --- | --- |
| Host in baseline | host `bytes / flows` | 4 | 55 + 10/10/10/5 |
| Host not in baseline | median flow bytes | `--volume-ratio` (10) | 55 + 10/10/10/5 |

A flow below 250 KB never scores as a volume outlier. Periodicity needs 10
connections, a mean interval of 5 seconds or more, and a CV of 0.2 or less.
The full weights are in [docs/baseline.md](docs/baseline.md).

### Profiles

All thresholds live in `src/oddnet/config.py`. `balanced` is the default.

| Profile | min score | scan | beacon | DNS tunnel | clean-corpus false positives |
| --- | --- | --- | --- | --- | --- |
| `strict` | 60 | 15 ports/hosts | 12 events, CV 0.2 | 12 subdomains, 35-char labels | 0 |
| `balanced` | 40 | 10 ports/hosts | 10 events, CV 0.2 | 10 subdomains, 30-char labels | 0 |
| `sensitive` | 40 | 6 ports/hosts | 6 events, CV 0.3, 1 s | 5 subdomains, 25-char labels | 0 |

False positives are measured on the five clean Wireshark captures in
`bench/captures`; `tests/test_profiles.py` fails if a profile drifts. Real
malware recall is in [RECALL.md](RECALL.md): on labelled CTU flows `beacon`
reaches 3.8 % flow-level recall at `balanced` and 4.3 % at `sensitive`, and
`dns-tunnel` finds 2 of 2 tunnels.

### Incomplete flows

A TCP flow with a missing segment, a cap hit or lost segments is marked
`flow_incomplete`. Its findings are still reported, with one confidence level
less (a 60 becomes low, not medium) and `incomplete_reason` plus `lost_bytes`
in the evidence. A gap never hides a finding silently; it only lowers it.

## Output

- Text table on stdout.
- `--json` writes a machine-readable report with evidence and a stable
  fingerprint per finding.
- `--markdown` writes a table for a ticket or a pull request.

Exit codes:

| Code | Meaning |
| --- | --- |
| `0` | No finding reached `--fail-on` |
| `1` | At least one finding reached `--fail-on` |
| `2` | Bad arguments, an unreadable capture or a bad baseline |
| `3` | The capture parsed no packets |

## How it works

1. **Read**: pcap and pcapng, Ethernet, VLAN (802.1Q), IPv4, IPv6, TCP, UDP,
   ICMP and ARP. IPv4 and IPv6 fragments are reassembled before decoding.
2. **Group**: packets become directional flows. TCP segments are reordered and
   merged, so a header or login split over segments is still seen.
3. **Detect**: each detector looks at packets, flows or reassembled streams.
4. **Rank**: findings get a score, are de-duplicated per flow, and are sorted.

## Precision and performance

The regression set in `bench/` runs public Wireshark captures and compares the
detector set with `bench/expected.json`:

```sh
python bench/run.py
```

Results and known false positives are in [PRECISION.md](PRECISION.md).

```sh
python bench/perf.py --packets 100000
```

On a Windows 11 machine with Python 3.10, a 19.2 MB synthetic capture with
100,000 packets took 2.14 s in total: 8.9 MB/s, with 3.7 MB of peak Python
allocations. Real captures with many streams are slower per byte.

`--max-packets` defaults to 1,000,000. When the limit is reached the tool
stops and prints a warning on stderr, so a huge file cannot eat all RAM
without notice.

## Limits

- **No live capture, no streaming.** The file must fit in memory.
- **Encrypted payloads are opaque.** TLS, SSH and VPN contents are invisible.
- **No host telemetry.** Memory, disk, processes and registry are out of scope.
- **No long-term learning.** A baseline is a snapshot; it does not update
  itself and it cannot see multi-week drift.
- **Heuristic scoring.** A high score is a lead, not proof.
- **TCP reassembly stops at gaps.** A credential split around a missing
  segment can be missed.
- **Base domains use a short public-suffix list**, so some domains group
  incorrectly.
- **Unusual link types are skipped**; Ethernet and raw IP are supported.

## Development

```sh
python -m pip install -e ".[dev]"
python -m pytest -q
python -m pytest --cov=oddnet --cov-report=term-missing
python -m ruff check .
python -m ruff format --check .
python -m mypy
```

See [AGENTS.md](AGENTS.md) for commands, conventions and repo traps.

## License

MIT. See [LICENSE](LICENSE).
