# Field telemetry and dashboard (specification, not built)

13 December 2026. **Nothing here is built.** This specifies what the SDK would report so K6 and each institution can see Sentinel's real-world battery and performance impact. Privacy rule, as everywhere in Sentinel: **counts and timings only**. No message content, numbers, names, links, account or customer identifiers, location, or IP address are stored.

## Sources

| Platform | Source | What it gives |
|---|---|---|
| iOS | MetricKit (`MXMetricManager`, daily `MXMetricPayload`, plus `MXDiagnosticPayload`) for the host app | CPU time, foreground and background time, cellular and Wi-Fi bytes, memory peak, hang and launch times, plus Sentinel's own `MXSignpost` intervals |
| Android | Android vitals (Play Console, per app: excessive wake-ups, stuck partial wake locks, excessive background Wi-Fi scans, ANR rate) | Host-app level, read by the institution in its own Play Console |
| Android | SDK counters (in process) | Per-day counts and timing histograms below |
| Both | SDK counters | Same counters, same schema |

The SDK cannot see the host's Play Console. Android vitals stay with the institution, and the dashboard shows only what the SDK reports itself.

## Daily record (one per install per day, sent batched over unmetered network)

| Field | Type | Notes |
|---|---|---|
| `day` | date (UTC) | No time of day |
| `institution` | institution id | Tenant |
| `sdk_version`, `os`, `os_major`, `device_class` | strings | `device_class`: low, mid or high from RAM and SoC year, **not the model**, to keep installs unidentifiable |
| `events` | counts by kind | call, text, chat, app_open, verify_caller, push, attestation |
| `beacon_fetches`, `beacon_fetch_failed`, `beacon_deadline_missed` | counts | `beacon_deadline_missed` is a protection gap indicator, not only an energy one |
| `main_thread_ms` | histogram (buckets 1, 5, 10, 25, 50, 100, 250, 1000+) | Per event |
| `bg_cpu_ms`, `fg_cpu_ms` | totals | Process CPU in Sentinel code paths |
| `net_bytes_wifi`, `net_bytes_cell` | totals | SDK traffic only |
| `jobs_run` | count | OS-scheduled jobs |
| `battery_saver_minutes` | total | How much of the day ran under Battery Saver / Low Power Mode |
| `metrickit` | iOS only: the host's daily CPU, energy-related and network fields, as provided | Host-level context |

Reporting is off unless the institution turns it on, and no install id is sent: records are not linkable from day to day. Aggregates are only shown for groups of at least 50 installs.

## Dashboard (per institution, K6 internal view across institutions)

1. **Budget panel:** share of installs over each budget (B1 to B3, B6), by OS and device class, with a 7-day trend. Alert when more than 1% of installs exceed a budget for 3 days.
2. **Battery proxy:** median and 95th percentile background CPU and network per install per day. On iOS, also MetricKit cumulative CPU and network for the host app.
3. **Protection health:** events checked, `beacon_deadline_missed` rate, attestation failures. A drop here can mean an energy fix went too far.
4. **Release comparison:** the same panels split by `sdk_version`, so a regression shows within days of a release.

## Why the on-device numbers in BASELINE.md are not enough

Test Lab phones are on Wi-Fi and charging (set to "unplugged" for the measurement), with a test harness keeping the process alive. Field data covers cellular radios, doze, real event rates, and the long tail of devices.
