//! Breach containment at the institution's service: limits that stop a stolen key or a
//! compromised calling platform from turning Sentinel into a scam amplifier, a kill switch,
//! and a security event feed for the institution's own monitoring (docs/BREACH-CONTAINMENT.md).
//!
//! - **Per-member limit.** At most `member_contacts_per_hour` contacts are recorded for one
//!   member in any hour (default 20). An attacker holding a dialer key or a Twilio token can
//!   make the next scam call to one member show CONFIRMED only within that budget, and each
//!   refusal is a security event.
//! - **Spike pause.** When more than `max_contacts_per_minute` contacts are recorded in one
//!   minute (default 20,000, the rate at which the beacon reaches the size devices accept),
//!   the service pauses: it stops serving the beacon, so every device shows "cannot confirm"
//!   (never CONFIRMED) until a person resumes it.
//! - **Kill switch.** `POST /v1/pause` (a system with the `emergency` scope) pauses the same
//!   way. Pausing is easy on purpose; resuming is deliberate: with a pause file configured,
//!   only deleting that file on the host resumes, so a stolen API key can pause (the safe
//!   direction) but never resume. Without one, a pause lasts until the service restarts.
//! - **Security events.** One JSON line per event (unknown or refused keys, bad webhook
//!   signatures, a Twilio account mismatch, member limits, pauses and resumes) appended to
//!   `security_log`, for the institution's log shipper to forward to its monitoring system.
//!   Events hold the time, institution, event name, system name, route and status: never a
//!   member reference, a number or a secret.

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;

#[derive(Clone, Copy, Debug)]
pub struct GuardConfig {
    pub member_contacts_per_hour: u32,
    pub max_contacts_per_minute: u32,
}

impl Default for GuardConfig {
    fn default() -> Self {
        Self { member_contacts_per_hour: 20, max_contacts_per_minute: 20_000 }
    }
}

#[derive(Default)]
pub(crate) struct Guard {
    pub(crate) cfg: GuardConfig,
    per_member: HashMap<String, VecDeque<u64>>,
    minute: u64,
    this_minute: u32,
    /// Why the service is paused, if it is.
    pub(crate) paused: Option<&'static str>,
    pub(crate) pause_file: Option<PathBuf>,
    pub(crate) security_log: Option<PathBuf>,
}

/// What happened to one contact.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Admit {
    Yes,
    MemberLimit,
    /// Recorded, and this contact pushed the minute over the limit: pause now.
    Spike,
}

impl Guard {
    /// Count one contact for `member` at `t` against both limits.
    pub(crate) fn admit(&mut self, member: &str, t: u64) -> Admit {
        let m = t / 60;
        if m != self.minute {
            self.minute = m;
            self.this_minute = 0;
            // forget members with nothing in the last hour, so the map stays small
            self.per_member.retain(|_, q| q.back().is_some_and(|last| *last + 3_600 > t));
        }
        let q = self.per_member.entry(member.to_string()).or_default();
        while q.front().is_some_and(|first| *first + 3_600 <= t) {
            q.pop_front();
        }
        if q.len() as u32 >= self.cfg.member_contacts_per_hour {
            return Admit::MemberLimit;
        }
        q.push_back(t);
        self.this_minute += 1;
        if self.this_minute > self.cfg.max_contacts_per_minute && self.paused.is_none() {
            return Admit::Spike;
        }
        Admit::Yes
    }

    /// Forget a member's counts (unenroll).
    pub(crate) fn forget(&mut self, member: &str) {
        self.per_member.remove(member);
    }

    /// Pause, and keep the pause in the pause file when one is configured.
    pub(crate) fn pause(&mut self, why: &'static str) {
        self.paused = Some(why);
        if let Some(f) = &self.pause_file {
            let _ = std::fs::write(f, format!("paused: {why}\ndelete this file to resume\n"));
        }
    }

    /// Whether the service is paused now. With a pause file: paused while the file exists
    /// (created by a pause, or by an operator by hand); deleting it resumes. Returns
    /// `(paused, just_resumed)`.
    pub(crate) fn check(&mut self) -> (bool, bool) {
        match &self.pause_file {
            Some(f) => {
                let exists = f.exists();
                if exists && self.paused.is_none() {
                    self.paused = Some("pause file");
                }
                let resumed = !exists && self.paused.is_some();
                if resumed {
                    self.paused = None;
                }
                (exists, resumed)
            }
            None => (self.paused.is_some(), false),
        }
    }

    pub(crate) fn event(&self, t: u64, institution: &str, event: &str, system: &str, route: &str, status: u16) {
        let Some(f) = &self.security_log else { return };
        let line = serde_json::json!({
            "time": t,
            "institution": institution,
            "event": event,
            "system": system,
            "route": route,
            "status": status,
        });
        use std::io::Write;
        if let Ok(mut file) = std::fs::OpenOptions::new().create(true).append(true).open(f) {
            let _ = writeln!(file, "{line}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn member_limit_slides_and_spikes_pause_once() {
        let mut g = Guard {
            cfg: GuardConfig { member_contacts_per_hour: 3, max_contacts_per_minute: 5 },
            ..Default::default()
        };
        let t = 1_000_000;
        assert_eq!((0..3).map(|i| g.admit("a", t + i)).filter(|a| *a == Admit::Yes).count(), 3);
        assert_eq!(g.admit("a", t + 10), Admit::MemberLimit);
        // an hour after the first, one more is allowed
        assert_eq!(g.admit("a", t + 3_600), Admit::Yes);
        // spike: the sixth contact in one minute
        let t2 = t + 7_200 - (t + 7_200) % 60;
        let got: Vec<Admit> = (0..6).map(|i| g.admit(&format!("m{i}"), t2)).collect();
        assert_eq!(got[5], Admit::Spike);
        g.pause("spike");
        assert_eq!(g.admit("m9", t2), Admit::Yes, "already paused: no second spike");
        g.forget("a");
        assert_eq!(g.admit("a", t + 3_601), Admit::Yes);
    }

    #[test]
    fn a_pause_file_holds_the_pause_until_deleted() {
        let f = std::env::temp_dir().join(format!("sentinel-pause-{}", std::process::id()));
        let _ = std::fs::remove_file(&f);
        let mut g = Guard { pause_file: Some(f.clone()), ..Default::default() };
        assert_eq!(g.check(), (false, false));
        g.pause("api");
        assert!(f.exists());
        assert_eq!(g.check(), (true, false));
        std::fs::remove_file(&f).unwrap();
        assert_eq!(g.check(), (false, true));
        assert_eq!(g.check(), (false, false));
        // an operator can also pause by creating the file by hand
        std::fs::write(&f, "x").unwrap();
        assert_eq!(g.check(), (true, false));
        std::fs::remove_file(&f).unwrap();
    }
}
