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
