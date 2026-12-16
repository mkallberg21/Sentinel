//! Aggregate export for the institution's monitoring (docs/INSTITUTION-EXPORT.md).
//!
//! Daily counts of what the service itself did: enrollments, contacts recorded per channel,
//! Sender Passes and safe codes issued, member alerts per kind, and security events per
//! type. Nothing from members' phones, no member reference, number, secret, tag or time finer
//! than a UTC day, and only completed days. A count from 1 to 4 is reported as 0 and named in
//! `suppressed`, so a single member's action on a quiet day is not visible as a number.
//!
//! Counter names come from the closed list [`COUNTERS`]; anything else is counted under
//! `security_other`, so no caller-supplied text can reach the export.

use serde::Serialize;
use std::collections::BTreeMap;

/// Every name the export can contain.
pub const COUNTERS: &[&str] = &[
    "enrollments",
    "unenrollments",
    "contacts_call",
    "contacts_sms",
    "contacts_email",
    "contacts_other",
    "passes_issued",
    "safe_codes_issued",
    "alerts_is_this_you",
    "alerts_think_scammed",
    "security_member_limit",
    "security_spike_pause",
    "security_paused",
    "security_resumed",
    "security_unknown_key",
    "security_key_not_allowed",
    "security_rate_limited",
    "security_webhook_signature_invalid",
    "security_webhook_wrong_account",
    "security_alert_flood",
    "security_alert_unproved",
    "security_alert_limit",
    "security_other",
];

/// Counts from 1 up to this are suppressed.
pub const SUPPRESS_BELOW: u64 = 5;
/// Days kept in memory (the export covers at most this many completed days).
pub const KEPT_DAYS: u64 = 35;

#[derive(Default)]
pub struct Stats {
    days: BTreeMap<u64, BTreeMap<&'static str, u64>>,
}

impl Stats {
    /// Count one event at time `t` (seconds). Unknown names count as `security_other`.
    pub fn bump(&mut self, t: u64, name: &str) {
        let key = COUNTERS.iter().copied().find(|c| *c == name).unwrap_or("security_other");
        let day = t / 86_400;
        *self.days.entry(day).or_default().entry(key).or_default() += 1;
        while self.days.len() as u64 > KEPT_DAYS + 1 {
            let first = *self.days.keys().next().expect("not empty");
            self.days.remove(&first);
        }
    }

    /// The completed days among the last `n` before today, oldest first.
    pub fn report(&self, now: u64, n: u64) -> Vec<DayCounts> {
        let today = now / 86_400;
        let from = today.saturating_sub(n.clamp(1, KEPT_DAYS));
        (from..today)
            .map(|d| {
                let raw = self.days.get(&d);
                let mut counts = BTreeMap::new();
                let mut suppressed = vec![];
                for name in COUNTERS {
                    let v = raw.and_then(|m| m.get(name)).copied().unwrap_or(0);
                    if v > 0 && v < SUPPRESS_BELOW {
                        suppressed.push(*name);
                        counts.insert(*name, 0);
                    } else {
                        counts.insert(*name, v);
                    }
                }
                DayCounts { date: civil_date(d), day: d, counts, suppressed }
            })
            .collect()
    }
}

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct DayCounts {
    /// `YYYY-MM-DD`, UTC.
    pub date: String,
    #[serde(skip)]
    pub day: u64,
    pub counts: BTreeMap<&'static str, u64>,
    /// Counters whose true value was 1 to 4, reported as 0.
    pub suppressed: Vec<&'static str>,
}

/// Days since 1970-01-01 to `YYYY-MM-DD` (proleptic Gregorian, H. Hinnant's algorithm).
pub fn civil_date(days: u64) -> String {
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

/// Formats a SIEM can ingest.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Format {
    /// One JSON document.
    Json,
    /// One JSON object per day per line.
    Ndjson,
    /// ArcSight Common Event Format, one line per counter per day (`cnt` holds the count).
    Cef,
    /// Splunk HTTP Event Collector batch, ready to post to `/services/collector/event`.
    Hec,
}

impl Format {
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "json" => Self::Json,
            "ndjson" => Self::Ndjson,
            "cef" => Self::Cef,
            "hec" => Self::Hec,
            _ => return None,
        })
    }
    pub fn content_type(self) -> &'static str {
        match self {
            Self::Json => "application/json",
            Self::Ndjson | Self::Hec => "application/x-ndjson",
            Self::Cef => "text/plain; charset=utf-8",
        }
    }
}

fn cef_header(s: &str) -> String {
    s.replace('\\', "\\\\").replace('|', "\\|")
}

fn cef_value(s: &str) -> String {
    s.replace('\\', "\\\\").replace('=', "\\=").replace('\n', "\\n").replace('\r', "\\r")
}

/// Render the report.
pub fn render(institution: &str, days: &[DayCounts], f: Format) -> String {
    let day_obj = |d: &DayCounts| serde_json::json!({"institution": institution, "date": d.date, "counts": d.counts, "suppressed": d.suppressed});
    match f {
        Format::Json => {
            serde_json::to_string(&serde_json::json!({"institution": institution, "days": days})).expect("json")
        }
        Format::Ndjson => days.iter().map(|d| format!("{}\n", day_obj(d))).collect(),
        Format::Hec => days
            .iter()
            .map(|d| {
                let e = serde_json::json!({
                    "time": (d.day + 1) * 86_400 - 1,
                    "source": "sentinel-beacon-svc",
                    "sourcetype": "sentinel:daily_counts",
                    "event": day_obj(d),
                });
                format!("{e}\n")
            })
            .collect(),
        Format::Cef => {
            let mut out = String::new();
            for d in days {
                let (start, end) = (d.day * 86_400 * 1000, ((d.day + 1) * 86_400 - 1) * 1000);
                for (name, v) in &d.counts {
                    let sup = d.suppressed.contains(name);
                    out.push_str(&format!(
                        "CEF:0|{}|{}|1|sentinel-daily-count|{}|1|start={start} end={end} cnt={v} cs1Label=counter cs1={} cs2Label=institution cs2={} cs3Label=suppressed cs3={}\n",
                        cef_header("Project ROBZ"),
                        cef_header("Sentinel beacon service"),
                        cef_header("Sentinel daily count"),
                        cef_value(name),
                        cef_value(institution),
                        if sup { "true" } else { "false" },
                    ));
                }
            }
            out
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_are_utc_calendar_days() {
        assert_eq!(civil_date(0), "1970-01-01");
        assert_eq!(civil_date(20_437), "2025-12-15");
        assert_eq!(civil_date(19_782), "2024-02-29");
    }

    #[test]
    fn small_counts_are_suppressed_and_today_is_left_out() {
        let mut s = Stats::default();
        let day = 20_000 * 86_400;
        for _ in 0..7 {
            s.bump(day + 10, "contacts_call");
        }
        s.bump(day + 20, "alerts_think_scammed");
        s.bump(day + 30, "a member reference cust-123 or any other text");
        s.bump(day + 86_400 + 5, "enrollments"); // today: not reported yet
        let r = s.report(day + 86_400 + 60, 7);
        let last = r.last().unwrap();
        assert_eq!(last.counts["contacts_call"], 7);
        assert_eq!(last.counts["alerts_think_scammed"], 0);
        assert!(last.suppressed.contains(&"alerts_think_scammed"));
        assert!(last.suppressed.contains(&"security_other"), "unknown text is only ever counted, never kept");
        assert!(r.iter().all(|d| d.counts["enrollments"] == 0), "the day in progress is not exported");
        assert_eq!(r.len(), 7);
    }

    #[test]
    fn every_format_carries_only_counter_names_numbers_dates_and_the_institution() {
        let mut s = Stats::default();
        for _ in 0..6 {
            s.bump(86_400 * 3, "passes_issued");
        }
        let days = s.report(86_400 * 4 + 1, 2);
        for f in [Format::Json, Format::Ndjson, Format::Cef, Format::Hec] {
            let out = render("harbor-financial", &days, f);
            assert!(out.contains("passes_issued") && out.contains("harbor-financial"), "{f:?}");
            if f == Format::Cef {
                assert_eq!(out.lines().count(), 2 * COUNTERS.len());
                assert!(out.lines().all(|l| l.starts_with("CEF:0|Project ROBZ|Sentinel beacon service|1|")));
            } else if f != Format::Json {
                for l in out.lines() {
                    serde_json::from_str::<serde_json::Value>(l).expect("one JSON object per line");
                }
            }
        }
        assert_eq!(cef_value("a=b\\c\nd"), "a\\=b\\\\c\\nd");
        assert_eq!(cef_header("x|y"), "x\\|y");
    }
}
