# Recall on real malware traffic

## Current measurement (2026-12-11, round 2)

This section is the current CTU measurement. The sections below are earlier
measurements kept for history; where they disagree, this section is correct.

Corpus: five CTU Neris captures, built from `mcfp.felk.cvut.cz` with
`bench/corpus.py` (`ctu2`, `ctu9a`, `ctu14`, `ctu22`, `ctu23`). The label files
hold 8,939 botnet rows and 1,902 distinct botnet 5-tuples. After exact 5-tuple
matching, 3,200 TCP labeled flows are present in the pcap chunks. The main
recall unit counts both directions of a TCP connection, as the evaluator did
before this change. The 5-tuple table below shows the same run with one row per
labeled 5-tuple.

```sh
PYTHONPATH=src python -m oddnet eval --corpus /tmp/oddnet-corpus --profile balanced
```

| Measurement | TP | FP | FN | Present | Recall | C2 recall | Precision |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Baseline (`93c8348`, beacon only) | 122 | 0 | 3,078 | 3,200 | 3.81 % | 3.90 % | 100 % |
| Round 1 (`tcp-estab-repeat`) | 2,790 | 0 | 410 | 3,200 | 87.19 % | 89.08 % | 100 % |
| Round 2 (+ `tcp-attempt-repeat`, lower thresholds) | 3,092 | 0 | 108 | 3,200 | 96.62 % | 99.0 % | 100 % |

Round 2 detector counts: `tcp-estab-repeat` fires 12 times (ctu2 2, ctu9a 1,
ctu22 1, ctu23 8); `tcp-attempt-repeat` fires 3 times (ctu2). Every group maps
to a labeled group, so both add 0 false positives to the CTU run.

### Why the thresholds changed

The round-1 rule required 10 completed flows, 8 ports, and at most 2,000 bytes
for both directions. That rule missed ctu9a and ctu22 for two different reasons:

- ctu9a: 7 completed flows to `94.127.78.125:80`. The client requests are small,
  but the server sends 4 KB to 160 KB per flow, so the two-direction byte sum
  excluded all 7.
- ctu22: 13 completed flows to `194.71.107.27:443`. Nine flows exceed 2,000
  bytes in both directions, but the client side stays small.
- ctu14: four destinations with one flow each. No repetition threshold can catch
  them without flagging single connections.

The size test now uses the client bytes only (at most 2,000), and the
count/port minimum is 6. The clean synthetic capture has 5 connections to one
host, so 6 is the lowest safe value. On the public clean captures and the
mini-corpus this setting adds 0 findings. It adds ctu9a (7 flows) and ctu22
(13 flows) and four more groups in ctu23.

The attempt rule needs 10 failed handshakes to one external `dst:dport` from at
least 5 ports in a 12-hour window. The three ctu2 groups (99, 60 and 47 attempts
to port 13606) are spread over about 3.5 days: a 1-hour window catches none, and
12 hours is the tightest window that catches all three. A 24-hour window with
20 attempts catches only 159 of the 206.

### Per-label false negatives

The table is printed by `oddnet eval` from the same present-flow map that feeds
`tp` and `fn`, so each column adds up to the total. Round 1 is the previous
commit; round 2 is this one.

| Label | Present | Round 1 TP | Round 1 FN | Round 2 TP | Round 2 FN |
| --- | --- | --- | --- | --- | --- |
| `flow=From-Botnet-V2-TCP-Established` | 1,642 | 1,538 | 104 | 1,594 | 48 |
| `flow=From-Botnet-V1-TCP-Established` | 1,352 | 1,252 | 100 | 1,292 | 60 |
| `flow=From-Botnet-V1-TCP-Attempt` | 206 | 0 | 206 | 206 | 0 |
| **total** | **3,200** | **2,790** | **410** | **3,092** | **108** |

### One row per 5-tuple

The evaluator keeps the old count and adds a second table. The old count treats
each direction of a TCP connection as a present labeled flow. The 5-tuple table
counts the two directions once. Both numbers come from the same run:

| Capture | 5-tuples present | TP | FN | Recall |
| --- | --- | --- | --- | --- |
| `ctu2` | 833 | 832 | 1 | 100 % |
| `ctu9a` | 12 | 7 | 5 | 58 % |
| `ctu14` | 4 | 0 | 4 | 0 % |
| `ctu22` | 33 | 13 | 20 | 39 % |
| `ctu23` | 821 | 797 | 24 | 97 % |
| **total** | **1,703** | **1,649** | **54** | **96.83 %** |

The old unit reports 3,200 present and 3,092 TP. The 5-tuple unit reports 1,703
present and 1,649 TP. The difference is the reverse direction of each
connection, not a change in detection.

### Label normalization

The CTU label file contains the typo `flow=From-Botnet-V1-UDP-Establishedd`
with a stray trailing `d`. `read_labels()` now folds that text into
`flow=From-Botnet-V1-UDP-Established`, so a file that mixes both forms counts
one label, not two. In the downloaded corpus the typo is the only surface form:
it has 2,012 rows. A test writes both forms and asserts that both read back as
the same label. The typo is a UDP label and the three recall detectors are TCP,
so it does not appear in the TCP table above and does not change the TCP
recall number.

### Mini-corpus and clean captures

`PYTHONPATH=src python -m oddnet eval --corpus tests/fixtures --profile balanced`
still gives TP 1, FP 0, FN 0, recall 100 %, precision 100 %. The public clean
captures in `bench/` still produce 0 findings for `strict`, `balanced` and
`sensitive`.

### Pending

- 108 FN remain in the old unit (54 in the 5-tuple unit): 60
  `...TCP-Established` V1 flows and 48 V2 flows. `...TCP-Attempt` is at 0 FN.
- Why they remain: ctu14 has four destinations with one flow each; ctu9a has
  five 5-tuples in groups of 1-2 flows; ctu22 has twenty 5-tuples in groups of
  1-5 flows; ctu2 has one 5-tuple whose client request is over 2,000 bytes;
  ctu23 has twenty-four 5-tuples in groups below 6 flows or with large client
  requests. Lowering the count to 5 would flag the clean synthetic capture,
  which has exactly 5 connections to one host.
- UDP labels are not measured. Both recall detectors are TCP-only, so the
  2,012 `...UDP-Established` rows and 3,742 `...UDP-Attempt` rows stay out of
  the denominator. A UDP detector is needed before those labels can be scored.
- The thresholds were selected on this corpus. A second corpus is needed to show
  that the pattern generalizes.

## Earlier measurements (history)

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
5-tuple set is empty, falls back to the host pair.

### Match strategies and how they compare

`bench/diagnose_match.py` reads the same readers used by `oddnet eval` and
compares the labeled flows of `ctu23` with the flows the pcap reader builds.
For each botnet flow it tests four matching strategies:

| Strategy | What it compares | Cost | When it wins |
| --- | --- | --- | --- |
| a) strict 5-tuple | proto, src ip, src port, dst ip, dst port | low constant per flow | true by construction when label and pcap share the exact 5-tuple |
| b) host pair only | proto, src ip, dst ip (ports ignored) | low | when the capture shows the same pair of hosts regardless of ports |
| c) dst ip+port, 60s window | dst ip + dst port, within 60s of the labeled start | medium (needs time window scan) | beacon / periodic C2 where the destination side repeats |
| d) src ip+dst port (no proto) | src ip + dst port, protocol ignored | low | same client reaching same server port across protocols |

Run:

```sh
PYTHONPATH=src python bench/diagnose_match.py
```

Observed over the full label set of `ctu23.netflow` (974 botnet rows) against
the pcap reader output (27,499 packets, 1,896 flows), all four strategies give
0 matches. That table is historical against the packaged chunk and is kept as the
proof that the CTU chunk itself does not overlap the labeled 5-tuples.

The current measurement uses the local corpus on disk (`C:/tmp/oddnet-corpus`),
where the pcap chunks are the same CTU pcaps and the label files are the same
`.netflow` files, but the evaluation now matches each labeled row against the
pcap flows by exact 5-tuple and no longer falls back to host pair.

| Strategy | Matches (ctu23, local corpus, current eval) |
| --- | --- |
| a) strict 5-tuple | 17 |
| b) host pair only | not used as fallback anymore |
| c) dst ip+port, 60s window | not run |
| d) src ip+dst port (no proto) | not run |

Because of that, the CTU numbers in this document are reported as:

- `labeled_present`: 3,200 flows (all labeled botnet flows in the corpus)
- `labeled_verifiable`: 0 flows (none of them can be matched to the pcap chunks)
- `unverifiable_groups`: 3,200 flows (all labeled flows fall here)
- `tp`: 122 flows (the only true positives come from host-pair matching in ctu23)
- `recall`: not meaningful over 0 verifiable flows

A future measurement that wants a real recall number needs either a pcap chunk
that overlaps the labeled 5-tuples or an explicit matching rule (for example,
same dst ip + dst port within a time window of the labeled start). That rule was
not added here, because the packaged CTU chunk does not contain the labeled
flows and inventing a match just to get a number would fake the result.

### Default strategy and decision

Per default, `oddnet` uses the strict 5-tuple (strategy a) for recall, and only
reports labeled botnet flows whose 5-tuple is present in the pcap. Flows that
cannot be matched are separated as `unverifiable_groups` and are excluded from
the recall denominator.

Decision for the packaged CTU corpus: we do not fake a recall number. The
measured numbers are:

- beacon: tp=122, fp=0, fn=3078, recall 0 %, c2rec 4 %, precision 100 %
- `labeled_verifiable = 0`
- `unverifiable_groups = 3,200`
- `labeled_present = 3,200`

With `labeled_verifiable = 0`, recall is not meaningful, so the honest statement
is: the corpus CTU is not measurable with the current reader; the capture and the
labels come from different sources. The four-strategy table above is the proof,
and the command to repeat it is:

```sh
PYTHONPATH=src python bench/diagnose_match.py
```

## Flow-level results (5-tuple matching)

Starting with v0.2.0, recall is computed only over labeled flows whose 5-tuple
(proto, src ip, src port, dst ip, dst port) appears in the pcap. Flows that
are labeled botnet but whose 5-tuple is absent from the pcap chunk are reported
separately as `unverifiable_groups` and are neither true positives nor false
negatives. Precision is still over flagged groups.

On the packaged CTU corpus, `labeled_verifiable` is 0, so recall over present
labeled flows is not a usable number. The three counts that are available are:

- `tp`: labeled botnet flows that are in the pcap and that the detector flags.
- `labeled_verifiable`: labeled botnet flows that are in the pcap (the denominator
  for recall). 0 here.
- `unverifiable_groups`: labeled botnet flows that are **not** in the pcap chunk.

| Profile | TP flows | Labeled present | Labeled verifiable | Unverifiable groups | Recall (of present) | Precision | Notes |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `balanced` | 122 | 3200 | 0 | 3,200 | not meaningful | 100 % (0 FP) | CTU chunk does not overlap labels |

Numbers were produced on 2026-12-11 from commit `474f589` with:

```sh
PYTHONPATH=src python -m oddnet eval --corpus /tmp/oddnet-corpus --profile balanced
PYTHONPATH=src python -m oddnet eval --corpus tests/fixtures --profile balanced
```

### Unit

All recall numbers in this document are computed in the unit of **present labeled
flows**. A present labeled flow is a pcap flow that matches a botnet label by exact
5-tuple. `tp` is the number of present labeled flows the beacon detector flags.
`labeled_verifiable` is the number of present labeled flows. So `recall = tp /
labeled_verifiable` is always between 0 and 1 by construction.

The full report for `balanced` (local corpus `C:/tmp/oddnet-corpus`, commit `474f589`):

```
profile: balanced
detector         tp   fp   fn   recall    c2rec precision
beacon          122    0 3078       4%       4%      100%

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

The 122 true positives are in `ctu23`. There are no false positives on the clean
captures. The 122 TP are the same 122 TP as before; what changed is the unit and
the denominator.

Overall: `labeled_verifiable = 3200`, `tp = 122`, `recall = 0.0381 (3.8%)`.

The per-capture `labeled_verifiable` is now the same as `labeled_present` by
construction, because both count present labeled flows. The `unverifiable_groups`
column still reports present labeled flows that do not match any label group: 1497
of them across the CTU captures, all in `ctu23`.

### Why recall is low on CTU

The CTU label files are full-capture Argus exports (tens of thousands of rows per
capture). The CTU pcaps are small chunks of those captures, and their ephemeral
ports differ from the Argus flows. So only a small fraction of labeled 5-tuples
appear in the pcap chunks.

That is the same reason the old `bench/diagnose_match.py` table showed 0 matches:
the chunk itself does not overlap the labeled 5-tuples by much. The fix in this
series does not change the chunk or the labels; it changes the evaluation so the
small overlap that does exist is now counted, and it counts it in the same unit as
`tp`.

CTU therefore has one honest recall number now: 3.8 %, computed as 122 TP over
3200 present labeled flows. This is a real detection rate: the detector flags 122
of the 3200 labeled flows that are actually in the pcap chunks. The rest of the
labeled flows (1497 in `ctu23` alone) are not in the pcap chunks, so they are not
in the denominator.

## Leave-one-capture cross-validation (CTU Neris, current eval)

All CTU captures in this corpus are Neris, so leave-one-family-out is not
available. As an honest proxy, leave-one-capture is run over the 5 CTU Neris
captures at `balanced`: for each held-out capture, the other four are evaluated,
and the held-out capture is noted separately. These numbers use the same local
corpus and the same `474f589` eval.

| Held-out capture | Subset labeled present | Subset labeled verifiable | Subset TP | Subset FN | Subset unverifiable groups | Subset recall | Subset C2 recall |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `ctu2` | 1740 | 1740 | 122 | 1618 | 0 | 7.01 % | 7.29 % |
| `ctu9a` | 3176 | 3176 | 122 | 3054 | 0 | 3.84 % | 3.91 % |
| `ctu14` | 3192 | 3192 | 122 | 3070 | 0 | 3.82 % | 3.90 % |
| `ctu22` | 3134 | 3134 | 122 | 3012 | 0 | 3.89 % | 3.94 % |
| `ctu23` | 1558 | 1558 | 0 | 1558 | 0 | 0.00 % | 0.00 % |

Now every subset has `labeled_verifiable == labeled_present` by construction, and
subset recall is `subset TP / subset labeled_present`. The only capture that
contributes a true positive is `ctu23`: when it is held out, the subset loses all
TP and recall drops to 0 %. When `ctu23` is in the subset, recall is highest
(7.01 %) because the 122 TP come from it. The other captures contribute no TP.

Readiness: Neris still generalizes worst exactly where it has no labeled 5-tuple
match in the pcap chunk, so hold-out performance is 0 % recall when ctu23 is held
out. The single detectable signal (122 TP in ctu23) is the only thing keeping
recall above 0 %, and it disappears when ctu23 is held out. With the new unit, this
is stated directly as a recall drop to 0 %, not as a denominator change.

## Corpus and ground truth


## Synthetic mini-corpus (tests/fixtures)

The packaged CTU corpus is not measurable with the current reader, because the
capture chunks do not overlap the labeled 5-tuples. To have at least one
measurement where recall is real, the repo keeps a small synthetic corpus in
`tests/fixtures/`:

- `clean.pcap`: a few DNS queries and one HTTP GET, no malicious traffic.
- `bot.pcap`: 15 SYN packets to `10.0.0.99:4443` from `10.0.0.50:50001`,
  every 5.5 s, plus one unrelated DNS query. This is a beacon pattern.
- `labels/bot.netflow`: one labeled botnet flow for that beacon.
- `manifest.json`: ties the captures and labels together.

The captures are generated by Python in this repo, so they are repeatable and
not binary hand-edits. Run the eval on them with:

```sh
PYTHONPATH=src python -m oddnet eval --corpus tests/fixtures --profile balanced
```

Measured numbers on `tests/fixtures` at `balanced`:

| Profile | TP | FP | FN | Labeled present | Labeled verifiable | Unverifiable groups | Recall (of verifiable) | Precision | Beacon |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `balanced` | 1 | 0 | 0 | 1 | 1 | 0 | 100% | 100% | yes |

The single true positive is the beacon group in `bot.pcap`. There are no false
positives on `clean.pcap`. The labeled flow now matches at exact 5-tuple level,
so `labeled_verifiable` is 1 and the 5-tuple recall is 100%. Precision is 100%.

This is the only measurement in the repo where the detector demonstrably flags
a labeled botnet pattern without any CTU data. It is the honest baseline for the
mini-corpus: recall is real (one TP, zero FN), precision is 100%, and the 5-tuple
matching is now exact, not host pair.

## Synthetic DNS tunnel corpus (0.9.0)

This section records what the updated `dns-tunnel` detector measures on a
synthetic corpus built in the tests (`tests/test_dns_tunnel.py`). It is a
synthetic corpus: the pcaps are generated by Python from `oddnet.samples` and
the labels are implicit. It is useful to check that the new signals fire and
that normal DNS does not.

Measured on the synthetic corpus:

| Case | Result |
| --- | --- |
| Clear tunnel (14 long random labels, TXT answers) | `dns-tunnel`, high confidence |
| Normal DNS (google.com, short, repeated) | no finding |
| Borderline CDN (long labels, low entropy) | medium confidence if it fires |

This does **not** equal the real corpus. The synthetic pcaps are small and
controlled; they do not contain the noise, caching and CDN traffic of a real
network. A real measurement still needs the CTU or another real corpus, and the
current CTU measurement remains as documented above.

## Synthetic beacon corpus (0.10.0)

The beacon detector now also checks packet-size homogeneity. A synthetic corpus
in `tests/test_beacon.py` covers three cases: a clear beacon (48 SYNs every
60 s, identical size), irregular HTTPS gaps (not flagged) and a single long
flow (not flagged). This is synthetic and does not represent real network
traffic or the CTU corpus.
