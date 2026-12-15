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
| `dns-tunnel` | Long or high-entropy labels, many subdomains, TXT/NULL queries, large answers, long average label, labels per query, high TXT ratio | 55-100 |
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
| `beacon` | Regular TCP connections to one destination (low jitter, size homogeneity, repeated destination) | 55-70 |
| `tcp-estab-repeat` | Many small completed TCP flows to one external host | 60 |
| `tcp-attempt-repeat` | Many failed TCP handshakes to one external host | 60 |
| `volume-outlier` | A flow far larger than the host baseline or the median | 55-95 |
| `icmp-tunnel` | Many large ICMP packets to one destination | 60-90 |
| `dns-amplification` | DNS response with many or large answers | 70 |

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

An empty report means **nothing matched these 19 checks**. It does **not**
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

## Ejemplo real

This is the text output for the CTU Botnet-2 capture (`ctu2.pcap`) from the
local corpus in [RECALL.md](RECALL.md). The command was:

```sh
oddnet analyze /tmp/oddnet-corpus/ctu2.pcap --top 5 --fail-on none
```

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

The capture also has two `tcp-estab-repeat` findings and three
`tcp-attempt-repeat` findings. They are below the top 5. The full run is in
[RECALL.md](RECALL.md).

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
malware recall is in [RECALL.md](RECALL.md): on labelled CTU flows the TCP
repeat detectors reach 96.62 % flow-level recall at `balanced` with 100 %
precision, and `dns-tunnel` finds 2 of 2 tunnels.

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

- JSON now includes a `conversations` summary: one entry per host pair, merging
  both directions, with `one_way` set when only one side spoke.

Example JSON (truncated):

```json
{
  "schema_version": 7,
  "tool": { "name": "oddnet", "version": "0.15.0" },
  "capture": { "packets": 292, "flows": 151, "bytes": 1222710 },
  "counts": { "high": 3, "medium": 15, "low": 0 },
  "hosts": [
    { "host": "10.0.0.10", "packets": 120, "bytes": 48000, "flows": 12, "internal": true }
  ],
  "ports": [
    { "host": "10.0.0.53", "port": 5355, "proto": "udp", "packets": 1, "bytes": 120, "flows": 1 }
  ],
  "flows": [
    { "src": "10.0.0.10", "dst": "93.184.216.34", "sport": 40000, "dport": 443, "proto": "tcp", "packets": 3, "bytes": 120, "duration": 0.02, "one_way": true }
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

## IPv6

`oddnet` lee cabeceras IPv6 de 40 bytes y extrae version, clase de trafico,
longitud de carga, siguiente cabecera, limite de saltos y direcciones origen y
destino en forma canonica (minusculas y comprimidas, por ejemplo `::1` y
`2001:db8::1`).

Cabeceras de extension: se siguen las basicas (Hop-by-Hop, Routing, Fragment,
Destination Options) y se decodifica el protocolo que queda por encima. Un
flujo IPv6 con TCP o UDP por encima pasa por los mismos detectores que en
IPv4. Un flujo ICMPv6 se trata como no analizable y no genera hallazgos.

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

On a Windows 11 machine with Python 3.10, a 9.6 MB synthetic capture with
50,000 packets took 7.04 s in total (0.56 s read, 6.48 s analyze): 1.4 MB/s,
with 2.9 MB of peak Python allocations. Real captures with many streams are
slower per byte.

`--max-packets` defaults to 1,000,000. When the limit is reached the tool
stops and prints a warning on stderr, so a huge file cannot eat all RAM
without notice.

## Formatos de entrada

`oddnet` detecta el formato por la firma del fichero, no por la extension.

- `.pcap` (microsegundos y nanosegundos, little y big endian).
- `.pcapng` (Section Header, Interface Description y Enhanced Packet Block;
  little y big endian). Varios interfaces y varias secciones en un mismo
  fichero.
- Ficheros `.gz` con un pcap o pcapng dentro.

No se aceptan: capturas en vivo, formatos de otros analizadores ni bloques
pcapng que mezclen ordenes de bytes distintos en el mismo fichero (en ese
caso oddnet avisa y sale con codigo 2). Las interfaces sin bloque de
descripcion de interfaz o sin resolucion de tiempo se tratan con la
resolucion por defecto.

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
- **A pcapng file that mixes little and big endian is not read**; oddnet
  reports the error and exits with code 2.
- **IPv6 extension headers beyond the basic ones are not followed**; the flow
  is left without TCP/UDP ports and produces no finding for those protocols.

### What the CTU run misses

The final CTU run leaves 108 false negatives in the two-direction unit (54 in
the 5-tuple unit). They are not random:

- **Single flows.** `ctu14` has four destinations with one flow each. A
  repetition rule cannot flag one connection without flagging normal traffic.
- **Small groups, including large downloads.** `ctu9a`, `ctu22` and `ctu23`
  have groups of 1 to 5 flows. Some carry 4 KB to 160 KB from the server; the
  detector measures the client request, so the download size is not the
  blocker. The blocker is the minimum of 6 flows. The clean synthetic capture
  has exactly 5 connections to one host, so lowering the minimum would add a
  false positive.
- **Large client requests.** One `ctu2` flow sends more than 2,000 bytes from
  the client, over the small-request limit.

UDP labels are not measured. Both recall detectors are TCP-only, so the
`...UDP-Established` and `...UDP-Attempt` rows stay out of the denominator.

## Publicar una version

1. Sube `version` en `pyproject.toml` y `src/oddnet/__init__.py` (y el CHANGELOG).
2. Commit: `git commit -am "Release vX.Y.Z"`.
3. Tag: `git tag vX.Y.Z`.
4. Push del tag: `git push origin vX.Y.Z`.

El workflow `.github/workflows/release.yml` se dispara con el tag, comprueba que la
version del tag coincide con la de `pyproject.toml`, construye wheel y sdist con
`python -m build` y los sube a la release con `GITHUB_TOKEN`.

## Uso en CI

Ejemplo de workflow de GitHub Actions:

```yaml
name: oddnet
on: [push, pull_request]
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.11"
      - run: python -m pip install oddnet
      - run: oddnet analyze capture.pcap --format sarif --min-severity medium --fail-on high > results.sarif
      - uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: results.sarif
```

El workflow sube el SARIF con `upload-sarif` y falla si hay hallazgos altos
(gracias a `--fail-on high`).

Tabla de exit codes:

| Codigo | Significado |
| --- | --- |
| 0 | Ningun hallazgo alcanza `--fail-on` |
| 1 | Al menos un hallazgo alcanza `--fail-on` |
| 2 | Argumentos incorrectos, captura ilegible o baseline malo |
| 3 | La captura no produjo paquetes |

## extract

`oddnet extract <pcap> --out <salida.pcap>` escribe un pcap nuevo con solo los
paquetes de los flujos que dispararon algun hallazgo. Opciones: `--min-severity`
y `--only <detector>`. Si no hay hallazgos, no escribe fichero, lo dice y sale 1.
Si el fichero de salida existe, no lo pisa sin `--force`.

Ejemplo:

```bash
oddnet extract captura.pcap --out sospechoso.pcap --min-severity medium --force
```

Limites: con entrada pcapng la salida sale en pcap clasico. Ruta de salida en
carpeta inexistente o sin permisos de escritura da mensaje claro y exit 2.

## Informe HTML

`oddnet analyze captura.pcap --format html --out informe.html` genera un
fichero HTML autocontenido (sin CSS ni JS externos, sin red) que se abre con
doble clic. Incluye resumen, tabla de hallazgos y tabla de flujos no
analizables con su motivo. Sin hallazgos, el informe lo dice con claridad.

Ejemplo de salida (texto):

```
<!DOCTYPE html>
<html>
  <head><meta charset="utf-8"><title>oddnet report</title></head>
  <body>
    <h1>oddnet report</h1>
    <p>Packets: 10 | Flows: 2 | Findings: 1 (high 0, medium 1, low 0)</p>
    <h2>Findings</h2>
    <table>...</table>
  </body>
</html>
```

Limites: el informe escapa todo texto del trafico; un pcap con texto raro no
rompe el HTML ni inyecta etiquetas.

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
