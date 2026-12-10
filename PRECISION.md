# Precision on public captures

This table records what `oddnet` reports on captures it did not create. The
files are public Wireshark sample captures; they are downloaded by
`bench/run.py` and are not committed to git.

Run the set with:

```sh
python bench/run.py
```

The regression test `tests/test_bench.py` reads `bench/expected.json` and fails
when the detector set changes.

| Capture | Expected | Real (0.1.0) | Known false positive | Why |
| --- | --- | --- | --- | --- |
| `dns.cap` | none | none | no | Normal queries to `google.com`, `netbsd.org` and reverse lookups. A first version flagged `utelsystems.local`; the rule now needs 8+ unique subdomains plus long or high-entropy labels. |
| `http_gzip.cap` | none | none | no | Gzip over port 80. A first version read a binary body as TLS and reported `port-mismatch`; the TLS check now needs a handshake byte. |
| `http_redirects.pcapng` | none | none | no | Loopback HTTP with `Host: 127.0.0.1`. A bare-IP Host alone no longer scores; it only adds 10 points to another signal. |
| `http2-16-ssl.pcapng` | none | none | no | TLS with HTTP/2. Random bytes were parsed as DNS on port 443; the DNS parser now validates type, class and label characters. |
| `dhcp.pcap` | none | none | no | DHCP handshake. Not modelled, correctly silent. |
| `arp-storm.pcap` | `arp-flood` | `arp-flood` | no | 622 ARP packets from one router MAC. This is proxy ARP, not an attack, but it is unusual enough to review. |
| `dns-remoteshell.pcap` | `cleartext-protocol` | `cleartext-protocol` | no | Telnet on port 23 inside the capture. The DNS queries are short and normal. |
| `dns_port.pcap` | `dns-unusual-port` | `dns-unusual-port` | no | DNS on UDP 65333. |
| `fix-ssl.pcap` | `tls-anomaly` | `tls-anomaly` | no | ClientHello without SNI on port 11001. |

## What is not in this set

- **Malware traffic.** malware-traffic-analysis.net needs a password and
  rate-limits automated downloads. No Trickbot or Cobalt Strike capture was
  added. Without one, recall on real C2 traffic is unmeasured.
- **Large captures.** The largest file here is 410 KB. Throughput is measured
  on synthetic data (see `bench/RESULTS.md`), not on a multi-GB pcap.
- **Other operating systems.** All samples are IPv4 or IPv6 over Ethernet.

## Reading the table

A row with "none" means the tool matched no rule, not that the capture is
clean. These captures are small and mostly benign. They test false positives
and a few true positives; they do not measure detection rate.
