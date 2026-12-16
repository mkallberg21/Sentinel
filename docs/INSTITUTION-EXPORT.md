# Institution export: aggregate counts for monitoring tools

An optional, read-only feed of daily counts that an institution's security team can pull into its SIEM or security platform. It complements the institution's existing tools and replaces none of them (docs/ENTERPRISE-COEXISTENCE.md).

## What it contains

`GET /v1/report?days=N&format=F` on the beacon service, with a key that has the `report` scope. One record per completed UTC day (at most 35, default 7), each with one count per counter:

| Counters | Meaning |
|---|---|
| `enrollments`, `unenrollments` | Members who enrolled or were unenrolled |
| `contacts_call`, `contacts_sms`, `contacts_email`, `contacts_other` | Contacts the institution's systems recorded for its beacon |
| `passes_issued`, `safe_codes_issued` | Sender Passes and two-way safe codes the service issued |
| `alerts_is_this_you`, `alerts_think_scammed` | Member alerts accepted from members' apps (docs/MEMBER-ALERTS.md) |
| `security_*` | Security events by type: member limit, spike pause, pause and resume, unknown or disallowed keys, rate limits, webhook signature or account problems, alert floods, unproved and over-limit alerts |

Formats: `json` (one document), `ndjson` (one day per line), `cef` (ArcSight Common Event Format, one line per counter per day, the count in `cnt`, the counter name in `cs1`) and `hec` (a Splunk HTTP Event Collector batch, `sourcetype` `sentinel:daily_counts`). Python and JavaScript clients: `report(days, format)`.

## What it never contains

- Anything from members' phones. Scam types, contradiction tiers and regions are only known on the phones and stay there; collecting them would need a separate, opt-in design with its own privacy review (not built, not proposed without the owner's approval).
- Member references, phone numbers, secrets, alert tags or nonces, key names or times finer than a day. Counter names come from a fixed list; any other event name is counted as `security_other`, so no caller-supplied text can enter the export.
- The day in progress: only completed days are reported.
- Small numbers: a count of 1 to 4 is reported as 0 and the counter is named in `suppressed`, so a single member's action on a quiet day does not show as a number.

**Shown by test** (`crates/sentinel-beacon-svc/tests/report.rs`): two services whose different members (different references, phone numbers, secrets and times of day) did the same things give byte-identical exports in all four formats; planted member references, phone numbers and secrets never appear; events from the current day do not appear; unknown parameters and other scopes are refused. Unit tests in `src/stats.rs` cover suppression, the closed counter list and each format's shape.

## Getting it into a monitoring tool

The service does not push anywhere: the institution's collector pulls the report once a day with a `report` key. How each common tool ingests it (all **VERIFY** against the vendor's current documentation before a customer relies on it; not tested against any real instance):

| Tool | Path |
|---|---|
| Splunk | Post the `hec` output to the HTTP Event Collector endpoint, or poll `json` with a scripted or REST input |
| CrowdStrike Falcon LogScale (Next-Gen SIEM) | Its ingest API accepts HEC-format events; post the `hec` output, or `ndjson` to a raw ingest endpoint with a parser |
| Microsoft Sentinel (the SIEM, no relation to this product) | Logs Ingestion API through a data collection rule; post the `ndjson` records as a JSON array |
| ArcSight, QRadar and other CEF readers | Forward the `cef` lines through syslog |
| Zscaler | Zscaler secures staff traffic and is not a destination for third-party events as far as we know; send the export to the SIEM that already receives Zscaler's logs |

## Not built yet

| Item | What closes it |
|---|---|
| Counts kept across a restart | Counts are kept in memory for 35 days; pull daily, or add them to the state file |
| Pushing to a SIEM on a schedule | A connector with the SIEM's URL and token, kept outside the state file |
| Testing each ingestion path | A trial instance of each tool |
| Counts from members' phones | Not proposed: would need the owner's approval and a privacy design (differential privacy, minimum group sizes, the oblivious relay) |
