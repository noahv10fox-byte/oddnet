# oddnet

**Find unusual traffic in packet captures.**

`oddnet` reads a `.pcap` or `.pcapng` file, groups packets into flows, and
ranks the things that look odd: logins in cleartext, DNS that looks like a
tunnel, port scans, ARP conflicts, backdoor ports, beaconing, large uploads and
more.

It uses only the Python standard library. It opens no sockets and sends no
packets. Every run is repeatable: the same file gives the same report.

```text
$ oddnet analyze examples/suspicious.pcap
packets: 280  flows: 139  data: 1193.6 KB  window: 2023-11-14 22:13:20Z -> 2023-11-14 22:19:10Z
findings: 16 (high 3, medium 13, low 0)

SCORE  CONF    DETECTOR               FLOW                             EVIDENCE
-----  ------  ---------------------  -------------------------------  --------------------------
90     high    dns-tunnel             10.0.0.12 -> example.net:53      unique_subdomains=14
85     high    arp-spoof              10.0.0.1 -> 10.0.0.1             macs=02:...:0a/02:...:0b
80     high    tcp-anomaly            10.0.0.70 -> 10.0.0.7            packets=1
70     medium  cleartext-credentials  10.0.0.11 -> 203.0.113.10:443    kind=HTTP Basic auth
70     medium  scan                   10.0.0.66 -> 10.0.0.5            distinct_ports=30
65     medium  beacon                 10.0.0.50 -> 198.51.100.50:443   mean_interval=30.0, cv=0.0
```

## Scope

`oddnet` is a defensive, offline tool.

- It reads files you point it at. It does not capture live traffic.
- It does not modify packets or files other than the report you ask for.
- Findings are hints for a human to check. They are not proof of an attack.

## What it detects

| Detector | What it flags | Score |
| --- | --- | --- |
| `port-mismatch` | HTTP on 443, TLS on 80, SSH outside 22, HTTP on odd ports | 30-65 |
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
| `beacon` | Regular TCP connections to one destination (low jitter) | 55-65 |
| `volume-outlier` | A flow far larger than the median, or a big one-way upload | 60-95 |
| `icmp-tunnel` | Many large ICMP packets to one destination | 60-90 |

Scores map to confidence: 75 or more is `high`, 55 or more is `medium`, the
rest is `low`.

## What it does not detect

No tool detects everything. `oddnet` sees packet headers and cleartext
payloads. It cannot see:

- The contents of TLS, SSH or other encrypted sessions.
- Files, memory or registry changes on a host.
- Malware that uses a covert channel the detectors do not model.
- Attacks that only appear over weeks of baseline traffic (there is no
  learning phase; use logs with `beacon-hunter` for that).

A quiet report means "nothing matched these 16 checks", not "this capture is
clean".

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

# Show the top 5 only
oddnet analyze capture.pcap --top 5

# Tune the scanners
oddnet analyze capture.pcap --scan-ports 20 --scan-hosts 25

# Check the install and every detector
oddnet selftest

# Write a synthetic capture with known anomalies, then analyze it
oddnet demo --out suspicious.pcap && oddnet analyze suspicious.pcap
```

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
| `2` | Bad arguments or an unreadable capture |
| `3` | The capture parsed no packets |

## How it works

1. **Read**: a small pcap and pcapng reader parses Ethernet, VLAN, IPv4, IPv6,
   TCP, UDP, ICMP and ARP.
2. **Group**: packets become directional flows with byte counts, TCP flags and
   payload samples.
3. **Detect**: each detector looks at flows or packets and returns findings
   with evidence.
4. **Rank**: findings get a score, are de-duplicated per flow, and are sorted.

## Validation

The tests build captures in memory, so they need no sample files.
`oddnet selftest` proves that every detector fires on a synthetic capture and
that a clean capture produces no findings.

The tool was also run against these public Wireshark sample captures:

| Capture | Result |
| --- | --- |
| `dns.cap` | no findings (normal DNS) |
| `http_gzip.cap` | no findings |
| `http_redirects.pcapng` | no findings |
| `http2-16-ssl.pcapng` | no findings |
| `dhcp.pcap` | no findings |
| `arp-storm.pcap` | `arp-flood` (622 ARP packets, one MAC) |
| `dns-remoteshell.pcap` | `cleartext-protocol` (Telnet) |
| `dns_port.pcap` | `dns-unusual-port` (DNS on UDP 65333) |
| `fix-ssl.pcap` | `tls-anomaly` (ClientHello without SNI) |

## Limits

- No live capture and no streaming. It reads files.
- No TCP reassembly. A credential split over two segments can be missed.
- Base domains use a short public-suffix list, not the full list.
- Scores are heuristics. Tune the thresholds, then read the evidence.
- pcapng timestamp options are read, but unusual link types are skipped.

## Development

```sh
python -m pip install -e ".[dev]"
python -m pytest -q
python -m ruff check .
```

## License

MIT. See [LICENSE](LICENSE).
