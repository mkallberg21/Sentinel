//! Aggregate reports for the workforce edition (docs/workforce/PHASE0-DESIGN.md 6.7, decision 4;
//! Phase 1 item W15): counts of what the staff service did, per completed calendar month by
//! default, with no per-employee rows.
//!
//! * Counter names come from the closed list [`COUNTERS`]; nothing an employee, a device or a
//!   caller sends can become a name.
//! * A count from 1 to 4 is reported as 0 and named in `suppressed` (the floor of 5 is fixed;
//!   a company cannot lower it), so a small team's single event is not visible as a number.
//! * Monthly periods by default. Weekly only for a company of 200 staff or more that chose
//!   it ([`crate::staff::Config::check`]).
//! * Only completed periods; the current one is left out.
//!
//! What this cannot report yet: impersonation attempts and scam-in-progress events seen on
//! employees' devices. Those need a device count format (GAP, with W11); these counts are the
//! service's own (help-desk checks, enrollments, payment checks, risk claims).

use crate::stats::{civil_date, SUPPRESS_BELOW};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Every name a staff report can contain.
pub const COUNTERS: &[&str] = &[
    "it_codes_issued",
    "devices_registered",
    "devices_replaced",
    "devices_revoked",
    "helpdesk_checks_started",
    "helpdesk_no_enrolled_device",
    "helpdesk_verified",
    "helpdesk_declined",
    "helpdesk_someone_called_me",
    "helpdesk_wrong_code",
    "helpdesk_wrong_employee",
    "helpdesk_device_at_risk",
    "payment_checks_verified",
    "payment_checks_not_verified",
    "risk_claims_none",
    "risk_claims_elevated",
    "risk_claims_high",
    "statements_refused",
    "security_reports_received",
    "appeals_received",
    "appeals_resolved",
];

/// Periods kept in memory.
pub const KEPT_MONTHS: u64 = 13;
pub const KEPT_WEEKS: u64 = 27;
/// The smallest company that may choose weekly reports.
pub const WEEKLY_FROM_STAFF: u32 = 200;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Period {
    #[default]
    Monthly,
    Weekly,
}

/// Days since 1970-01-01 to a period index: months as `year * 12 + month - 1`, weeks counted
/// from Monday 29 December 1969 (1970-01-01 was a Thursday).
pub fn period_of(day: u64, p: Period) -> u64 {
    match p {
        Period::Monthly => {
            let d = civil_date(day);
            let y: u64 = d[0..4].parse().expect("year");
            let m: u64 = d[5..7].parse().expect("month");
            y * 12 + m - 1
        }
        Period::Weekly => (day + 3) / 7,
    }
}

/// `YYYY-MM` for a month, the Monday `YYYY-MM-DD` a week starts on.
pub fn label(i: u64, p: Period) -> String {
    match p {
        Period::Monthly => format!("{:04}-{:02}", i / 12, i % 12 + 1),
        Period::Weekly => civil_date((i * 7).saturating_sub(3)),
    }
}

#[derive(Default, Debug)]
pub struct StaffStats {
    periods: BTreeMap<u64, BTreeMap<&'static str, u64>>,
    pub period: Period,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct PeriodCounts {
    /// `YYYY-MM` (monthly) or the Monday the week starts on (weekly), UTC.
    pub period: String,
    pub counts: BTreeMap<String, u64>,
    /// Counters whose true value was 1 to 4, reported as 0.
    pub suppressed: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Report {
    pub tenant: String,
    pub period: Period,
    pub periods: Vec<PeriodCounts>,
}

impl StaffStats {
    /// Count one event at time `t`. A name not in [`COUNTERS`] is ignored (and is a bug).
    pub fn bump(&mut self, t: u64, name: &str) {
        let Some(key) = COUNTERS.iter().copied().find(|c| *c == name) else {
            debug_assert!(false, "unknown staff counter {name}");
            return;
        };
        let i = period_of(t / 86_400, self.period);
        *self.periods.entry(i).or_default().entry(key).or_default() += 1;
        let keep = match self.period {
            Period::Monthly => KEPT_MONTHS,
            Period::Weekly => KEPT_WEEKS,
        };
        while self.periods.len() as u64 > keep + 1 {
            let first = *self.periods.keys().next().expect("not empty");
            self.periods.remove(&first);
        }
    }

    /// The last `n` completed periods before now, oldest first.
    pub fn report(&self, tenant: &str, now: u64, n: u64) -> Report {
        let keep = match self.period {
            Period::Monthly => KEPT_MONTHS,
            Period::Weekly => KEPT_WEEKS,
        };
        let current = period_of(now / 86_400, self.period);
        let from = current.saturating_sub(n.clamp(1, keep));
        let periods = (from..current)
            .map(|i| {
                let raw = self.periods.get(&i);
                let mut counts = BTreeMap::new();
                let mut suppressed = vec![];
                for name in COUNTERS {
                    let v = raw.and_then(|m| m.get(name)).copied().unwrap_or(0);
                    if v > 0 && v < SUPPRESS_BELOW {
                        suppressed.push(name.to_string());
                        counts.insert(name.to_string(), 0);
                    } else {
                        counts.insert(name.to_string(), v);
                    }
                }
                PeriodCounts { period: label(i, self.period), counts, suppressed }
            })
            .collect();
        Report { tenant: tenant.into(), period: self.period, periods }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: u64 = 86_400;
    /// 2027-01-15 00:00 UTC
    const JAN15: u64 = 20_833 * DAY;

    #[test]
    fn periods_are_calendar_months_and_monday_weeks() {
        assert_eq!(civil_date(20_833), "2027-01-15");
        assert_eq!(label(period_of(20_833, Period::Monthly), Period::Monthly), "2027-01");
        assert_eq!(label(period_of(20_833 - 15, Period::Monthly), Period::Monthly), "2026-12");
        // 2027-01-15 is a Friday; its week starts Monday 2027-01-11
        assert_eq!(label(period_of(20_833, Period::Weekly), Period::Weekly), "2027-01-11");
        assert_eq!(period_of(20_829, Period::Weekly), period_of(20_835, Period::Weekly));
        assert_ne!(period_of(20_835, Period::Weekly), period_of(20_836, Period::Weekly));
    }

    #[test]
    fn small_counts_suppressed_current_period_left_out_names_closed() {
        let mut s = StaffStats::default();
        // December: 6 checks started, 2 someone-called-me (suppressed), 5 verified
        let dec = JAN15 - 20 * DAY;
        for _ in 0..6 {
            s.bump(dec, "helpdesk_checks_started");
        }
        for _ in 0..2 {
            s.bump(dec, "helpdesk_someone_called_me");
        }
        for _ in 0..5 {
            s.bump(dec, "helpdesk_verified");
        }
        // January (current): not reported yet
        for _ in 0..9 {
            s.bump(JAN15, "helpdesk_checks_started");
        }
        let r = s.report("acme-staff", JAN15, 2);
        assert_eq!(r.periods.len(), 2);
        let d = r.periods.iter().find(|p| p.period == "2026-12").unwrap();
        assert_eq!(d.counts["helpdesk_checks_started"], 6);
        assert_eq!(d.counts["helpdesk_verified"], 5);
        assert_eq!(d.counts["helpdesk_someone_called_me"], 0);
        assert_eq!(d.suppressed, vec!["helpdesk_someone_called_me".to_string()]);
        assert!(r.periods.iter().all(|p| p.period != "2027-01"));
        // every name in the report is from the closed list
        assert!(r.periods.iter().all(|p| p.counts.keys().all(|k| COUNTERS.contains(&k.as_str()))));
        assert_eq!(r.periods[0].counts.len(), COUNTERS.len());
    }

    #[test]
    fn weekly_periods() {
        let mut s = StaffStats { period: Period::Weekly, ..Default::default() };
        for _ in 0..7 {
            s.bump(JAN15 - 7 * DAY, "payment_checks_verified");
        }
        let r = s.report("big-staff", JAN15, 1);
        assert_eq!(r.periods.len(), 1);
        assert_eq!(r.periods[0].period, "2027-01-04");
        assert_eq!(r.periods[0].counts["payment_checks_verified"], 7);
    }
}
