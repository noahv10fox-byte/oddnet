# oddnet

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
| `dns-tunnel` | Long or high-entropy labels, many subdomains, TXT/NULL queries, large answers, high TXT ratio | 55-100 |
| `dns-unusual-port` | A DNS message on a port other than 53 | 70 |
| `dns-nxdomain` | A burst of NXDOMAIN answers to one client (DGA-like) | 70-80 |
| `dns-amplification` | A DNS response with 10 or more answers, or one answer of 1024 bytes or more | 70 |
| `scan` | One host sends SYN to many ports or many hosts, with few answers | 55-95 |
| `arp-spoof` | One IP claimed by two or more MAC addresses | 85 |
| `arp-flood` | Most ARP packets in the capture come from one MAC | 60-70 |
| `cleartext-credentials` | Cleartext logins in HTTP headers or bodies, FTP login commands | 60-70 |
| `cleartext-protocol` | Telnet, FTP, SMTP, POP3, IMAP, rlogin without TLS | 45-60 |
| `suspicious-port` | Traffic to ports used by backdoors, IRC bots, Tor and SOCKS | 60-70 |
| `tcp-anomaly` | NULL scan, XMAS scan, SYN+FIN packets | 75-80 |
| `http-anomaly` | Executable download, scripted client, request to a bare IP | 45-70 |
| `tls-anomaly` | ClientHello without SNI, SNI that is an IP address or random text | 55-65 |
| `beacon` | Regular TCP connections to one destination | 55-70 |
| `tcp-estab-repeat` | Many small completed TCP flows to one external host | 60 |
| `tcp-attempt-repeat` | Many failed TCP handshakes to one external host | 60 |
| `volume-outlier` | A flow far larger than the host baseline or the median | 55-95 |
| `icmp-tunnel` | Many large ICMP packets to one destination | 60-90 |
| `udp-flood` | 100 or more UDP packets from one source to one destination | 60-90 |

Scores map to confidence: 75 or more is `high`, 55 or more is `medium`, the
rest is `low`.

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

## Example output

This is the text output for the CTU Botnet-2 capture (`ctu2.pcap`) with
`--top 5 --fail-on none`:

```text
packets: 18522  flows: 1526  data: 2979.8 KB  window: 1970-01-01 00:00:06Z -> 1970-01-04 19:14:50Z
findings: 10 (high 1, medium 9, low 0)

SCORE  CONF    DETECTOR          FLOW                                         EVIDENCE
-----  ------  ----------------  -------------------------------------------  -----------------------------------------------
90     high    volume-outlier    fe80::6dd3:1409:3456:8562 -> ff02::1:2:547   bytes=711480, packets=5390, reference_bytes=473
70     medium  dns-unusual-port  10.0.2.16 -> 224.0.0.252:5355                port=5355, queries=4, qname=wpad
70     medium  dns-unusual-port  fe80::6dd3:1409:3456:8562 -> ff02::1:3:5355  port=5355, queries=4, qname=wpad
62     medium  icmp-tunnel       111.242.171.190 -> 10.0.2.16                packets=29, avg_payload=186
60     medium  arp-flood         08:00:27:5b:df:e1 -> broadcast               arp=268, total_arp=533, gratuitous=0

showing 5 of 10 findings
```

An empty report means nothing matched these 19 checks, not that the capture
is clean. The traffic may be encrypted, the attack may be new, or the capture
may be short. Treat the report as a list of leads, never as a verdict.

### Streaming

`--stream` reads one packet at a time and keeps per-flow state only. After
`--max-flows` live flows (default 5,000) the least recently used flow is
scored and dropped, so memory stays bounded on a multi-gigabyte capture. Scan,
beacon and DNS aggregates keep at most 10,000 sources or domains; extra
sources lose their aggregates in streaming mode.

### Baseline scoring

With a baseline a large flow is compared with the same host's average flow;
without one it is compared with the median flow in the capture. Periodicity
needs 10 connections, a mean interval of 5 seconds or more and a CV of 0.2 or
less. The full weights are in [docs/baseline.md](docs/baseline.md).

### Profiles

All thresholds live in `src/oddnet/config.py`. `balanced` is the default.

| Profile | min score | scan | beacon | DNS tunnel |
| --- | --- | --- | --- | --- |
| `strict` | 60 | 15 ports/hosts | 12 events, CV 0.2 | 12 subdomains, 35-char labels |
| `balanced` | 40 | 10 ports/hosts | 10 events, CV 0.2 | 10 subdomains, 30-char labels |
| `sensitive` | 40 | 6 ports/hosts | 6 events, CV 0.3, 1 s | 5 subdomains, 25-char labels |

### Incomplete flows

A TCP flow with a missing segment or lost segments is marked `flow_incomplete`.
Its findings are still reported, with one confidence level less and
`incomplete_reason` plus `lost_bytes` in the evidence.

## Output

- Text table on stdout.
- `--json` writes a machine-readable report with evidence and a stable
  fingerprint per finding.
- `--markdown` writes a table for a ticket or a pull request.
- `--format html --out informe.html` writes a self-contained HTML report.

Example JSON (truncated):

```json
{
  "schema_version": 7,
  "tool": { "name": "oddnet", "version": "0.16.0" },
  "capture": { "packets": 292, "flows": 151, "bytes": 1222710 },
  "counts": { "high": 3, "medium": 15, "low": 0 },
  "hosts": [
    { "host": "10.0.0.10", "packets": 120, "bytes": 48000, "flows": 12, "internal": true }
  ],
  "conversations": [
    { "src": "10.0.0.10", "dst": "93.184.216.34", "proto": "tcp", "packets": 3, "bytes": 120, "flows": 1, "duration": 0.02, "one_way": true }
  ],
  "protocols": [
    { "proto": "tcp", "packets": 3, "bytes": 120, "flows": 1, "duration": 0.02 }
  ],
  "destinations": [
    { "host": "93.184.216.34", "packets": 3, "bytes": 120, "flows": 1, "internal": false }
  ],
  "findings": [
    {
      "detector": "dns-tunnel",
      "title": "DNS traffic that looks like a tunnel",
      "score": 90,
      "confidence": "high",
      "fingerprint": "...",
      "src": "10.0.0.12",
      "dst": "example.net",
      "sport": 0,
      "dport": 53,
      "proto": "udp",
      "evidence": { "base_domain": "example.net", "queries": 14 },
      "tags": ["T1071.004", "T1048.003"],
      "first_seen": 0.0,
      "last_seen": 0.0,
      "flow_incomplete": false
    }
  ]
}
```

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

## Input formats

`oddnet` detects the format by the file header, not by the extension:

- `.pcap` (microseconds and nanoseconds, little and big endian).
- `.pcapng` (Section Header, Interface Description and Enhanced Packet Block;
  several interfaces and sections per file).
- `.gz` files that contain a pcap or pcapng.

Live capture, other analyzer formats, and pcapng files that mix byte orders
are not accepted; oddnet reports the error and exits with code 2.

## Limits

- **No live capture, no streaming.** The file must fit in memory.
- **Encrypted payloads are opaque.** TLS, SSH and VPN contents are invisible.
- **No host telemetry.** Memory, disk, processes and registry are out of scope.
- **No long-term learning.** A baseline is a snapshot; it does not update
  itself and it cannot see multi-week drift.
- **Heuristic scoring.** A high score is a lead, not proof.
- **TCP reassembly stops at gaps.** A login split around a missing segment
  can be missed.
- **Base domains use a short public-suffix list**, so some domains group
  incorrectly.
- **Unusual link types are skipped**; Ethernet and raw IP are supported.
- **A pcapng file that mixes little and big endian is not read**; oddnet
  reports the error and exits with code 2.
- **IPv6 extension headers beyond the basic ones are not followed**; the flow
  is left without TCP/UDP ports and produces no finding for those protocols.
- **DNS amplification is only a heuristic**: it flags many or large answers,
  including legitimate large TXT or DNSSEC responses. Check the queried name
  and the source before acting on it.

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
