# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [0.21.0] - 2026-12-16

### Fixed
- Hardened IPv4/IPv6 total-length handling and TCP data-offset validation in capture.

## [0.20.0] - 2026-12-16

### Fixed
- Removed a dead undefined-name expression in TCP SYN handling.
- TCP DNS reassembly now skips zero-length messages instead of stopping.

## [0.19.0] - 2026-12-16

### Fixed
- TCP DNS reassembly now parses every DNS message in a stream (pipelined or
  concatenated messages), instead of only the first one.

## [0.18.0] - 2026-12-16

### Changed
- Rebuilt `detectors.py` (was corrupted) and restored clean detection pipeline.
- `StreamingAnalyzer` now reassembles DNS-over-TCP on any port, improving
  `dns-unusual-port` coverage.

## [0.17.0] - 2026-12-16

### Added

- `udp-flood` detector: a single source sending 100 or more UDP packets to
  one destination is flagged, catching UDP floods and amplification-style
  traffic. Low-volume UDP stays quiet.
- 20 checks in total (was 19).

## [0.16.0] - 2026-12-16

### Added

- `dns-amplification` detector: a DNS response on port 53 with 10 or more
  answers or at least 1024 answer bytes is flagged with score 70, catching
  amplification and oversized DNS replies. Small responses, queries and
  traffic on other ports are ignored.
- 19 checks in total (was 18).

## [0.15.0] - 2026-12-16

### Added

- Per-protocol traffic summary (`protocols`) in the JSON report.
- Per-destination host summary (`destinations`) in the JSON report.
- Public `summarize_protocols`, `summarize_hosts` and `summarize_destinations` helpers.
- `schema_version` 7 in JSON output.

## [0.14.0] - 2026-12-16

### Added

- Per-conversation traffic summary (`conversations`) in the JSON report, merging
  both directions of a host pair and flagging one-way conversations.
- `schema_version` 6 in JSON output.
- `summarize_conversations` helper for normalized conversation records.

## [0.13.0] - 2026-12-16

### Added

- Per-flow traffic summary (`flows`) in the JSON report, including one-way detection.
- `schema_version` 5 in JSON output.
- `summarize_flows` helper for normalized flow records.

## [0.12.0] - 2026-12-13

### Added

- Per-port traffic summary (`ports`) in the JSON report, sorted by bytes.
- `schema_version` 4 in JSON output.
- `summarize_ports` helper for normalized port records.

## [0.11.0] - 2026-12-13

### Added

- Per-host traffic summary (`hosts`) in the JSON report, sorted by bytes.
- `schema_version` 3 in JSON output.

## [0.10.0] - 2026-12-13

### Added

- Beacon signals: interval regularity, connection count, size homogeneity, repeated destination.
- Evidence fields interval_cv, conns, size_cv.

## [0.9.0] - 2026-12-13

### Added

- New DNS tunnel signals: average label length, labels per query, TXT/NULL ratio.
- schema_version 2 in JSON output.

## [0.8.0] - 2026-12-13

### Added

- `--format html` self-contained report.
- `--out` to write the HTML report to a file.

## [0.7.0] - 2026-12-13

### Added

- `oddnet extract` command to write a pcap with only suspicious flows.
- pcapng input produces classic pcap output.

## [0.6.0] - 2026-12-13

### Added

- `--format sarif` with SARIF 2.1.0 output and bundled schema.
- `--min-severity` to filter printed findings.
- README section "Uso en CI" with GitHub Actions example and exit code table.

## [0.5.0] - 2026-12-13

### Added

- IPv6 header decoding (fixed 40-byte header, canonical addresses).
- Basic IPv6 extension headers (Hop-by-Hop, Routing, Fragment, Destination
  Options) are followed.
- IPv6 TCP/UDP flows pass through the same detectors as IPv4.
- ICMPv6 is treated as not analyzable and produces no findings.
- Tests for IPv6 TCP, UDP, extension header and canonical addresses.

## [0.4.0] - 2026-12-13

### Added

- Reading of pcapng captures (Section Header, Interface Description and
  Enhanced Packet Block), little and big endian, with mixed-endian detection.
- Tests for single-block, two-interface, two-section and truncated pcapng.
- Equivalence test: same traffic in pcap and pcapng gives identical JSON.
- README section "Formatos de entrada".

## [0.3.0] - 2026-12-13

### Added

- Complete package metadata (classifiers, project URLs, license expression).
- Concrete response tests for clean TCP, unusual UDP port, mixed flows and determinism.
- Performance guard test (analysis under 10 seconds on a synthetic capture).
- Release workflow triggered by `v*` tags.
- `PENDING_PUSH.md` and release notes.

## [0.1.0] - 2026-12-10

### Added

- Passive pcap and pcapng reader with Ethernet, VLAN (802.1Q), IPv4, IPv6,
  TCP, UDP, ICMP and ARP.
- IPv4 and IPv6 fragment reassembly.
- TCP stream reassembly, so a header or login split over segments is detected.
  Incomplete flows are marked `flow_incomplete` (gap, byte cap or dropped
  segments) and keep their findings at one confidence level less.
- Bounded streaming mode (`--stream`, `--max-flows`) with LRU eviction.
- Threshold profiles `strict`, `balanced` and `sensitive` in `config.py`,
  with a false-positive test on the clean corpus.
- `bench/detectors.json` maps every detector to a capture in
  `bench/expected.json`; a detector without an entry fails CI.
- `oddnet eval --corpus DIR`: flow-level recall and precision per detector
  and profile, plus a `--tune` sweep of the beacon thresholds.
- Streaming reuses `stream.reassemble_ex`, so batch and `--stream` share the
  same reassembly; a test compares both paths on every bench capture.
- RECALL.md with measured flow-level malware recall and the false negatives
  explained one by one.
- DNS over TCP, with the two-byte length prefix.
- 16 detectors: port mismatch, DNS on a non-standard port,
  NXDOMAIN burst, scan, ARP spoof, ARP flood, cleartext credentials, cleartext
  protocol, suspicious port, TCP flag anomaly, HTTP anomaly, TLS anomaly,
  beacon, volume outlier and ICMP tunnel.
- Per-host baseline profiles (`oddnet baseline`, `--baseline`). Volume and
  beacon scoring use the host history instead of the global median.
- JSON, Markdown and text reports with a stable fingerprint per finding.
- `bench/` regression set on public Wireshark captures, with expected results.
- `bench/perf.py` for throughput and memory.
- Packet limit with a warning (`--max-packets`, default 1,000,000).
- CI: ruff, ruff format, mypy, pytest with 80% coverage, selftest.

### Changed

- Weak signals no longer score alone: a bare-IP HTTP Host adds points to
  another signal instead of raising a finding.
- TLS detection needs a valid handshake byte, so binary payloads are not
  misread as TLS.
- The DNS parser rejects names with non-DNS characters, which removes false
  positives from random payloads.
- `--fail-on none` no longer raises `KeyError`.

### Known limits

- No live capture.
- Encrypted payloads are opaque.
- Baseline periodicity needs at least 10 connections per destination.
