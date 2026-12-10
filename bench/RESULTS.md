# Benchmark results

Machine: Windows 11, Python 3.10.11, one core of a laptop CPU. These numbers
are a reference, not a promise.

```sh
python bench/perf.py --packets 100000
```

Synthetic capture, mixed TCP, HTTP and DNS, 2,000 flows:

| Metric | Value |
| --- | --- |
| Capture | 19.2 MB, 100,000 packets |
| Read | 0.59 s |
| Analyze | 1.55 s |
| Total | 2.14 s |
| Throughput | 8.9 MB/s |
| Peak Python allocations | 3.7 MB |
| Findings | 0 |

The synthetic mix is uniform and has few flows per byte. Real captures with
thousands of short flows, retransmissions and large payloads allocate more
memory per byte.

Reproduce with:

```sh
python bench/perf.py --packets 100000 --keep /tmp/perf.pcap
```

`--max-packets` defaults to 1,000,000 and prints a warning when it stops early.

## Streaming, 1 GB pcapng

`bench/large.py` writes a pcapng with many short TCP flows, then analyzes it
with `--stream`-style state and a 500-flow LRU budget under `tracemalloc`:

```sh
python bench/large.py generate /c/tmp/oddnet-large.pcapng
python bench/large.py measure /c/tmp/oddnet-large.pcapng
```

| Metric | Value |
| --- | --- |
| Capture | 1.09 GiB (1,170,400,048 bytes) |
| Packets | 2,100,000 |
| Flows | 700,000 |
| Live flow budget | 500 |
| Evicted flows | 699,500 |
| Peak Python allocations | 14.3 MB (budget 64 MB) |
| Time | 101.6 s |
| Throughput | 11.0 MB/s |
| Findings | 0 |

The first run of this bench used 337 MB: per-source scan state and per-
destination beacon timestamps grew with the capture. Both aggregates are now
capped at 10,000 keys, and the flow-size sample at 200,000 values.
