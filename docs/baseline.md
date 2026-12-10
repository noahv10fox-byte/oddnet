# Baseline profiles

A baseline is a JSON file with what "normal" looked like for each host. Without
one, `oddnet` compares a flow with the median flow of the whole capture. With
one, a host's own history is the reference.

## Build

```sh
oddnet baseline clean-day.pcap --out profile.json
oddnet analyze new-day.pcap --baseline profile.json
```

Build the profile from a capture you trust: same network, same users, a normal
day. Include several hours if you want the periodicity part to be useful.

## Format

```json
{
  "version": 1,
  "created": "2026-12-10T10:00:00Z",
  "hosts": {
    "10.0.0.20": {
      "ports": {"443": 120, "53": 40},
      "destinations": {"93.184.216.34": 90, "10.0.0.53": 40},
      "bytes": 540000,
      "flows": 160,
      "first_seen": 1700000000.0,
      "last_seen": 1700003600.0,
      "periodicity": {
        "198.51.100.50:443": {"events": 12, "mean_interval": 30.0, "cv": 0.0}
      }
    }
  }
}
```

Limits: 100 ports, 500 destinations and 200 periodic destinations per host.
Hosts with many more are truncated, sorted by count.

## Weights

### `volume-outlier`

| Case | Reference | Minimum ratio | Score |
| --- | --- | --- | --- |
| Host in baseline | host `bytes / flows` | 4 | 55 |
| Host not in baseline | median flow bytes | `--volume-ratio` (10) | 55 |

Then: +10 for ratio >= 4, +10 for ratio >= 10, +10 for ratio >= 30, +5 when
the source is internal and the destination is external. Cap: 95.

Floor: a flow below 250 KB never appears. A flow below 1 MB needs a ratio
of 25 or more.

### `beacon`

A destination counts as periodic when it has at least 10 SYN packets, a mean
interval of 5 seconds or more, and a coefficient of variation (CV) at or below
0.2.

| Case | Result |
| --- | --- |
| Not in baseline, CV <= 0.1 | 65 |
| Not in baseline, CV <= 0.2 | 55 |
| In baseline, same interval (+/-50%) and same jitter | suppressed |
| In baseline, different interval | 70 |

"Same jitter" means the current CV is at most `max(0.1, baseline_cv + 0.1)`.
This is how a known backup job stays quiet while a C2 channel that changes its
sleep time stands out.

## Why a baseline, not only thresholds

Fixed thresholds miss a host that always uploads 5 MB, and they flag it on the
day it uploads 6 MB. The baseline moves the reference to that host. It also
turns "a new periodic destination" into a signal: a workstation that starts
calling one address every 30 seconds is unusual even when the interval is
normal.
