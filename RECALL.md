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
flows. The evaluation therefore first matches on the 5-tuple and, when the
5-tuple set is empty, falls back to the host pair. The current corpus has no
5-tuple matches in any CTU pcap chunk, so the entire labeled set is reported as
unverifiable.

## Flow-level results (5-tuple matching)

Starting with v0.2.0, recall is computed only over labeled flows whose 5-tuple
(proto, src ip, src port, dst ip, dst port) appears in the pcap. Flows that
are labeled botnet but whose 5-tuple is absent from the pcap chunk are reported
separately as `unverifiable_groups` and are neither true positives nor false
negatives. Precision is still over flagged groups.

Recall on the pcap-chunk corpus therefore reports three counts per capture and
for the corpus total:

- `tp`: labeled botnet flows whose 5-tuple is in the pcap and that the detector
  flags.
- `fn` (in the table, derived): labeled botnet flows whose 5-tuple is in the
  pcap and that the detector does not flag.
- `unverifiable_groups`: labeled botnet flows whose 5-tuple is **not** in the
  pcap chunk.

On this corpus the 5-tuple set in the pcap chunk does not match the Argus / NetFlow
label file for any CTU capture: the label file covers the full capture while the
pcap is a small chunk with different ephemeral ports. As a result, **all labeled
botnet flows fall into `unverifiable_groups`**, and `labeled_verifiable` is 0.

| Profile | TP flows | FN flows (verifiable) | Recall (of verifiable) | Precision | Unverifiable groups |
| --- | --- | --- | --- | --- | --- |
| `balanced` | 122 | 3078 | 0.0 % | 100 % (0 FP) | 3200 |

Numbers were produced on 2026-12-10 from commit `4bd90101` with:

```sh
PYTHONPATH=src python -m oddnet eval --corpus /tmp/oddnet-corpus --profile balanced --json /tmp/recall_v0.2.json
```

The full report for `balanced`:

```
profile: balanced
detector         tp   fp   fn   recall    c2rec precision
beacon          122    0 3078       0%       4%      100%

capture      family     labeled     tp     fp   rec  prec beacon
ctu2         CTU-Neris    1460      0      0     0%     0%     no
ctu9a        CTU-Neris      24      0      0     0%     0%     no
ctu14        CTU-Neris       8      0      0     0%     0%     no
ctu22        CTU-Neris      66      0      0     0%     0%     no
ctu23        CTU-Neris    1642    122      0     7%   100%    yes
trickbot     Trickbot        0      0      0     0%     0%     no
trickbot-ctu Trickbot        0      0      0     0%     0%     no
dridex-ctu   Dridex          0      0      0     0%     0%     no
njrat        njRAT           0      0      0     0%     0%     no
dns.cap      Clean           0      0      0     0%     0%     no
http_gzip.cap Clean           0      0      0     0%     0%     no
http_redirects.pcapng Clean           0      0      0     0%     0%     no
http2-16-ssl.pcapng Clean           0      0      0     0%     0%     no
```

Because `labeled_verifiable` is 0, corpus recall is 0 %. The single true positive
group (122 flows) is in `ctu23`, matched at host-pair level and flagged by beacon.
There are no false positives on the clean captures.

The previous (pre-5-tuple) measurement at `balanced` reported 122 TP, 3078 FN,
3.8 % recall and 0 unverifiable groups. That number counted a C2 group as present
when its `(client, server, port)` matched a host pair; with 5-tuple matching the
same 122 TP still exist, but they now sit under host-pair matching and the
verifiable denominator is 0 for this corpus.

## Leave-one-capture cross-validation (CTU Neris)

All CTU captures in this corpus are Neris, so leave-one-family-out is not
available. As an honest proxy, leave-one-capture is run over the 5 CTU Neris
captures at `balanced`: for each held-out capture, the other four are evaluated,
and the held-out capture is noted separately.

| Held-out capture | Subset labeled present | Subset labeled verifiable | Subset TP | Subset FN | Subset unverifiable groups | Subset recall | Subset C2 recall |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `ctu2` | 1740 | 0 | 122 | 1618 | 0 | 0.0 % | 7.29 % |
| `ctu9a` | 3176 | 0 | 122 | 3054 | 0 | 0.0 % | 3.91 % |
| `ctu14` | 3192 | 0 | 122 | 3070 | 0 | 0.0 % | 3.90 % |
| `ctu22` | 3134 | 0 | 122 | 3012 | 0 | 0.0 % | 3.94 % |
| `ctu23` | 1558 | 0 | 0 | 1558 | 0 | 0.0 % | 0.00 % |

Each subset still has `labeled_verifiable = 0` because the 5-tuple sets still
do not overlap with the label files in the held-in pcaps.

The only capture that contributes a true positive is `ctu23`: when it is held
out, the subset loses all TP and C2 recall drops to 0 %. When `ctu23` is in the
subset, C2 recall is highest (7.29 %) because the 122 TP come from it. The other
captures contribute no TP.

Readiness: Neris generalizes worst exactly where it has no labeled 5-tuple match
in the pcap chunk, so hold-out performance is 0 % recall in every split. The
single detectable signal (122 TP in ctu23) is the only thing keeping C2 recall
above 0 %, and it disappears when ctu23 is held out.

## Corpus and ground truth

