# Recall on real malware traffic

This file records what `oddnet` 0.1.0 measures on public captures with known
malware. The captures and label files are not committed. Build the corpus and
repeat every number with:

```sh
python bench/corpus.py --out /tmp/oddnet-corpus
oddnet eval --corpus /tmp/oddnet-corpus --profile all --tune
```

## Corpus and ground truth

| Capture | Source | Family | Labels |
| --- | --- | --- | --- |
| `ctu2.pcap` | CTU Botnet-2 `2013-08-20_capture-win2` | Neris | `.netflow`, 7,838 botnet flows |
| `ctu9a.pcap` | CTU Botnet-9 `2013-08-20_captureWin5` | Neris | `.netflow`, 32 botnet flows |
| `ctu14.pcap` | CTU Botnet-14 `2013-10-18_capture-win15` | Neris | `.netflow`, 19 botnet flows |
| `ctu22.pcap` | CTU Botnet-22 `2013-11-06_capture-win8` | Neris | `.netflow`, 76 botnet flows |
| `ctu23.pcap` | CTU Botnet-23 `2013-11-06_capture-win12` | Neris | `.netflow`, 974 botnet flows |
| `trickbot.pcap` | jstrosch/malware-samples, 12 h with beacons | Trickbot | none |
| `trickbot-ctu.pcap` | CTU Botnet-324-1 `2018-01-30_win13` | Trickbot | none (label column empty) |
| `dridex-ctu.pcap` | CTU Botnet-274-1 `2017-04-24_win13` | Dridex | none (label column empty) |
| `njrat.pcapng` | chiraanth/njrat-analysis, lab capture | njRAT | none |
| `dns.cap`, `http_gzip.cap`, `http_redirects.pcapng`, `http2-16-ssl.pcapng`, `dhcp.pcap` | Wireshark sample captures | clean | none |

The CTU `.netflow` files label every flow of the full capture. The pcap is a
chunk of that capture, and its ephemeral ports often differ from the Argus
flows. The evaluation therefore first matches on the 5-tuple and falls back to
the host pair when the 5-tuple set is empty. Both cases are reported.

## Flow-level results

Recall here counts TCP flows, not captures. A flow is a true positive when its
connection group `(client, server, port)` has a `beacon` finding. Precision is
over flagged connection groups.

| Profile | TP flows | FN flows | Recall | Precision |
| --- | --- | --- | --- | --- |
| `strict` | 34 | 3,166 | **1.1 %** | 100 % (0 FP) |
| `balanced` | 122 | 3,078 | **3.8 %** | 100 % (0 FP) |
| `sensitive` | 136 | 3,064 | **4.3 %** | 97 % (4 groups) |

The 4 sensitive "false positives" are 2 groups in the Trickbot capture and 2
in the Dridex capture. Those captures have no labels, so they count as false
positives by construction; the same groups are the detections listed below.
On the 5 clean captures `sensitive` gives 0 false positives.

The previous capture-level number was 33 % (2 of 6 captures). The flow-level
number is **3.8 %** at `balanced` and **4.3 %** at `sensitive`: the capture-level
figure counted a whole capture as a hit when one finding existed anywhere in
it.

Most misses are not threshold failures. They are C2 groups that the pcap chunk
does not contain, or groups with bursty HTTP timing. The table below lists every
C2 group (at least 10 labelled flows) that is present in the pcap:

| Capture | Server:port | Connections in pcap | Mean gap (s) | CV | Flagged |
| --- | --- | --- | --- | --- | --- |
| `ctu2` | 173.194.70.106:80 | 313 | 1,047.5 | 0.88 | no |
| `ctu9a` | 94.127.78.125:80 | 7 | 4.8 | 0.25 | no |
| `ctu22` | 194.71.107.27:443 | 13 | 5.7 | 3.20 | no |
| `ctu22` | 46.246.120.230:443 | 5 | 0.0 | 1.18 | no |
| `ctu23` | 37.19.5.31:80 | 285 | 1,768.8 | 5.04 | no |
| `ctu23` | 37.19.5.10:80 | 248 | 1,596.5 | 3.80 | no |
| `ctu23` | 37.19.5.82:80 | 165 | 3,282.7 | 9.38 | no |
| `ctu23` | 37.19.5.65:80 | 44 | 13,901.1 | 0.17 | yes |
| `ctu23` | 37.19.5.22:80 | 17 | 36,009.0 | 0.00 | yes |

Flow-level recall on these groups is 2 of 9 (22 %) at `balanced`. The label
file has 38 C2 groups with at least 10 flows; 29 of them are absent from the
pcap chunk, so no detector can see them in that file. At `sensitive`, `ctu9a`
94.127.78.125:80 (7 connections, 4.8 s mean, CV 0.25) is caught: the lower
interval (1 s) and CV (0.3) recover it, and 14 of its 24 labelled flows become
true positives.

## Why each miss happens

| Cause | Number | Example |
| --- | --- | --- |
| C2 group absent from the pcap chunk | 29 of 38 label groups | `ctu2` labels 1,076 flows to 66.148.64.18:24305; the pcap has none |
| Fewer than 10 connections | 2 groups | `ctu9a` 94.127.78.125:80 has 7 |
| Mean interval below 5 s | 1 group | `ctu9a` 4.8 s |
| Jitter above CV 0.2 | 6 groups | `ctu22` 194.71.107.27:443 CV 3.20; `ctu23` 37.19.5.31:80 CV 5.04 |
| TLS on 443 hides payload | 41 of 59 `ctu22` TCP botnet flows use 443 | timing still visible, payload not |
| Short capture window | `ctu9a` spans 5 minutes | less than 10 connections for most hosts |

`beacon` uses only packet headers and timing. It does not look at packet size.
The Trickbot 12 h capture has groups with 89 to 159 connections, mean 177 s,
CV 0.57 to 10.08; `sensitive` flags it, `balanced` does not. A size-based signal
was not added: the labelled corpus has too few distinct C2 families to tune it
without overfitting.

## Threshold sweep

`oddnet eval --tune` sweeps 3 to 12 events, CV 0.1 to 0.8 and a minimum mean
gap of 0.5 to 5 s, with the clean captures included as false positives. The
best F1 is 0.01 or less for every combination: the maximum is 5 true groups
with 4 to 18 false groups. Lowering the event or CV threshold does not recover
the large HTTP C2 groups, because their CV is 3.8 to 9.4, far above any useful
cut. The default `balanced` profile stays unchanged. `sensitive` is the option
that catches the non-CTU families; it adds no false positive on the 5 clean
captures.

## Other families

| Family | Capture | `balanced` | `sensitive` |
| --- | --- | --- | --- |
| Trickbot | `trickbot.pcap` (12 h) | no | **yes** |
| Trickbot | `trickbot-ctu.pcap` | no | no |
| Dridex | `dridex-ctu.pcap` | no | **yes** |
| njRAT | `njrat.pcapng` (lab) | no | no |

The njRAT capture is a lab run against INetSim: two local groups with 78 and 72
connections, CV 0.86, so it is interactive traffic, not a beacon. The CTU
Trickbot capture has 906 connections per group with CV 2.07 to 2.22 (bursty
downloads), so periodicity alone does not see it.

Sources that did not work: malware-traffic-analysis.net asks for a password and
returned HTTP 429 to automated downloads; Unit 42 Dridex ZIPs are encrypted;
the TA551 Trickbot + Cobalt Strike ZIP rejected the `infected` password; the
VMRay njRAT pcap returned HTTP 403. Cobalt Strike therefore has no public pcap
in this corpus.

## What stays unmeasured

- Flow-level recall for Trickbot, Dridex and njRAT: their label columns are
  empty, so the numbers are capture-level only.
- Cobalt Strike: no capture could be downloaded without a password.
- DNS tunnel recall at flow level: the two tunnel captures have no flow labels.
