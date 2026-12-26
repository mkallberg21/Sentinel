//! Workforce risk signals and the risk claim (docs/workforce/PHASE0-DESIGN.md 9.2 and 9.3;
//! Phase 1 item W11).
//!
//! Rules, not models: each signal comes from something Sentinel already decided (a verdict, a
//! directory check, the device scan, the call state, the help desk), and the level and one
//! coarse category from a closed list are all that ever leave the phone. No number, link, app
//! name or content is stored here, only the kind of signal and when it started.
//!
//! No timers (energy brief): the state changes only when the app reports an event (a call
//! starts or ends, a verdict is made, the scan runs, the app opens, a sign-in asks for a
//! claim). Time windows are checked at that moment, never by a background task. A claim is
//! minted only when the level or category changed since the last one, or when a sign-in
//! asks.

use sentinel_trust::devicekey::{
    AppealReason, Envelope, RiskCategory, RiskLevel, Statement, FORMAT, MAX_LIFETIME_SECS,
};
use serde::{Deserialize, Serialize};

/// How long a contradicted item or an opened scam link keeps the level raised (N in 9.2).
pub const RECENT_SECS: u64 = 15 * 60;
/// A remote-access tool installed within this long after an unverified call is high.
pub const INSTALL_AFTER_CALL_SECS: u64 = 15 * 60;
/// The employee's own record: at most this many claims, at most this old.
pub const HISTORY_MAX: usize = 50;
pub const HISTORY_SECS: u64 = 30 * 86_400;

/// One line of the employee's own record of what this device told the company.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Sent {
    pub issued_at: u64,
    pub level: RiskLevel,
    pub category: RiskCategory,
}

/// What the app reports. Closed: none of these carries content, a number or a name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "kebab-case")]
pub enum Event {
    /// A call started. `unverified_directory_role`: it claimed a directory role (help desk,
    /// executive) and was not verified.
    CallStarted {
        unverified_directory_role: bool,
        verified: bool,
    },
    CallEnded,
    /// A call, text or email was contradicted (by the institution check or the directory).
    Contradicted,
    /// The device scan saw a remote-access tool running, or the screen being shared.
    RemoteAccessActive,
    ScreenShareActive,
    /// Neither is running any more.
    RemoteAccessStopped,
    /// A remote-access tool was installed (the platform's first-install time).
    RemoteToolInstalled {
        at: u64,
    },
    /// A remote-access tool was removed and none is left.
    RemoteToolRemoved,
    /// A scam or lookalike link was opened, or a malicious QR code scanned.
    ScamLink,
    /// The device scan's posture result: `None` when everything passes.
    Posture {
        level: RiskLevel,
    },
    /// The staff service said a help-desk verification failed, or the employee tapped
    /// "someone called me".
    HelpdeskCheckFailed,
    /// A verified help-desk action (the help desk confirmed the employee): clears the
    /// contradicted, scam-link and help-desk signals.
    HelpdeskVerified,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StaffRisk {
    /// A call is in progress, and whether it is unverified with a directory role claimed.
    call: Option<CallState>,
    /// When the last unverified call ended (for "installed after such a call").
    last_unverified_call_end: Option<u64>,
    contradicted_at: Option<u64>,
    scam_link_at: Option<u64>,
    remote_active: bool,
    screen_share: bool,
    /// A remote tool installed soon after an unverified call, still present.
    tool_after_call: bool,
    posture: Option<RiskLevel>,
    helpdesk_failed: bool,
    /// What the last minted claim said.
    last_claim: Option<(RiskLevel, RiskCategory)>,
    /// The employee's own record of level changes this device sent (design 4.2, "your own
    /// record"). Level, category and time only.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    history: Vec<Sent>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct CallState {
    started: u64,
    unverified_role: bool,
    verified: bool,
}

fn rank(l: RiskLevel) -> u8 {
    match l {
        RiskLevel::None => 0,
        RiskLevel::Elevated => 1,
        RiskLevel::High => 2,
    }
}

impl StaffRisk {
    pub fn on(&mut self, e: Event, now: u64) {
        match e {
            Event::CallStarted { unverified_directory_role, verified } => {
                self.call = Some(CallState { started: now, unverified_role: unverified_directory_role, verified })
            }
            Event::CallEnded => {
                if let Some(c) = self.call.take() {
                    if !c.verified {
                        self.last_unverified_call_end = Some(now);
                    }
                }
                // a tool or share that ran during the call stays until the scan says stopped
            }
            Event::Contradicted => self.contradicted_at = Some(now),
            Event::RemoteAccessActive => self.remote_active = true,
            Event::ScreenShareActive => self.screen_share = true,
            Event::RemoteAccessStopped => {
                self.remote_active = false;
                self.screen_share = false;
            }
            Event::RemoteToolInstalled { at } => {
                let in_call = self.call.is_some_and(|c| !c.verified && at >= c.started);
                let after =
                    self.last_unverified_call_end.is_some_and(|end| at >= end && at - end <= INSTALL_AFTER_CALL_SECS);
                if in_call || after {
                    self.tool_after_call = true;
                }
            }
            Event::RemoteToolRemoved => self.tool_after_call = false,
            Event::ScamLink => self.scam_link_at = Some(now),
            Event::Posture { level } => self.posture = (level != RiskLevel::None).then_some(level),
            Event::HelpdeskCheckFailed => self.helpdesk_failed = true,
            Event::HelpdeskVerified => {
                self.helpdesk_failed = false;
                self.contradicted_at = None;
                self.scam_link_at = None;
            }
        }
    }

    fn unverified_call(&self) -> bool {
        self.call.is_some_and(|c| !c.verified)
    }

    /// The highest signal in force at `now`, with its category. Ties go to the first in the
    /// design's table order, so the category is stable.
    pub fn current(&self, now: u64) -> (RiskLevel, RiskCategory) {
        let recent = |t: Option<u64>| t.is_some_and(|t| now >= t && now - t < RECENT_SECS);
        let mut sigs: Vec<(RiskLevel, RiskCategory)> = vec![];
        if self.unverified_call() && self.screen_share {
            sigs.push((RiskLevel::High, RiskCategory::ScreenShareDuringCall));
        }
        if (self.unverified_call() && self.remote_active) || self.tool_after_call {
            sigs.push((RiskLevel::High, RiskCategory::RemoteAccessDuringCall));
        }
        if self.helpdesk_failed {
            sigs.push((RiskLevel::High, RiskCategory::HelpdeskCheckFailed));
        }
        if let Some(l) = self.posture {
            sigs.push((l, RiskCategory::Posture));
        }
        if recent(self.contradicted_at) || self.call.is_some_and(|c| c.unverified_role && !c.verified) {
            sigs.push((RiskLevel::Elevated, RiskCategory::UnverifiedContact));
        }
        if recent(self.scam_link_at) {
            sigs.push((RiskLevel::Elevated, RiskCategory::ScamLink));
        }
        sigs.into_iter()
            .fold(None::<(RiskLevel, RiskCategory)>, |best, s| match best {
                Some(b) if rank(b.0) >= rank(s.0) => Some(b),
                _ => Some(s),
            })
            .unwrap_or((RiskLevel::None, RiskCategory::None))
    }

    /// Whether the level or category differs from the last minted claim (the app mints a new
    /// claim when this is true, and always when a sign-in asks).
    pub fn changed(&self, now: u64) -> bool {
        self.last_claim != Some(self.current(now))
    }

    /// The unsigned risk statement for the device key to sign (docs/FORMATS.md 4b), valid for
    /// the longest lifetime the staff service accepts. Records what it said, so [`changed`]
    /// is false until something changes.
    pub fn claim(
        &mut self,
        tenant: &str,
        user: &str,
        device_key: &str,
        audience: &str,
        nonce_hex: &str,
        now: u64,
    ) -> Statement {
        let (level, category) = self.current(now);
        let changed = self.last_claim != Some((level, category));
        self.last_claim = Some((level, category));
        if changed && !(self.history.is_empty() && level == RiskLevel::None) {
            self.history.retain(|h| h.issued_at + HISTORY_SECS > now);
            if self.history.len() >= HISTORY_MAX {
                self.history.remove(0);
            }
            self.history.push(Sent { issued_at: now, level, category });
        }
        Statement::Risk {
            env: Envelope {
                format: FORMAT,
                tenant: tenant.into(),
                user: user.into(),
                device_key: device_key.into(),
                issued_at: now,
                expires_at: now + MAX_LIFETIME_SECS,
                nonce: nonce_hex.into(),
                audience: audience.into(),
            },
            level,
            category,
        }
    }
}

impl StaffRisk {
    /// The employee's own record, newest first, within [`HISTORY_SECS`].
    pub fn history(&self, now: u64) -> Vec<Sent> {
        self.history.iter().rev().filter(|h| h.issued_at + HISTORY_SECS > now).copied().collect()
    }

    /// The unsigned appeal of one alert from the record, for the device key to sign. Only an
    /// alert this device sent can be appealed, so the category and time come from the record.
    #[allow(clippy::too_many_arguments)]
    pub fn appeal(
        &self,
        about_issued_at: u64,
        reason: AppealReason,
        tenant: &str,
        user: &str,
        device_key: &str,
        audience: &str,
        nonce_hex: &str,
        now: u64,
    ) -> Option<Statement> {
        let sent = self.history.iter().find(|h| h.issued_at == about_issued_at && h.level != RiskLevel::None)?;
        Some(Statement::Appeal {
            env: Envelope {
                format: FORMAT,
                tenant: tenant.into(),
                user: user.into(),
                device_key: device_key.into(),
                issued_at: now,
                expires_at: now + MAX_LIFETIME_SECS,
                nonce: nonce_hex.into(),
                audience: audience.into(),
            },
            about_issued_at,
            category: sent.category,
            reason,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use RiskCategory as C;
    use RiskLevel as L;

    const T: u64 = 1_800_000_000;

    #[test]
    fn the_employee_record_and_appeals() {
        let mut r = StaffRisk::default();
        let id = |n: u8| format!("{n:02x}").repeat(16);
        r.claim("acme-staff", "00u1pat", "ab", "svc", &id(1), T); // first "none": not recorded
        assert!(r.history(T).is_empty());
        r.on(Event::HelpdeskCheckFailed, T + 10);
        r.claim("acme-staff", "00u1pat", "ab", "svc", &id(2), T + 11);
        r.claim("acme-staff", "00u1pat", "ab", "svc", &id(3), T + 12); // unchanged: not recorded
        r.on(Event::HelpdeskVerified, T + 20);
        r.claim("acme-staff", "00u1pat", "ab", "svc", &id(4), T + 21);
        let h = r.history(T + 30);
        assert_eq!(h.len(), 2);
        assert_eq!((h[0].level, h[1].level, h[1].category), (L::None, L::High, C::HelpdeskCheckFailed));
        // an appeal names an alert from the record; a made-up time or a "none" line cannot be appealed
        let a = r.appeal(T + 11, AppealReason::RealCall, "acme-staff", "00u1pat", "ab", "svc", &id(5), T + 40).unwrap();
        match a {
            Statement::Appeal { category, about_issued_at, .. } => {
                assert_eq!((category, about_issued_at), (C::HelpdeskCheckFailed, T + 11))
            }
            _ => panic!("appeal"),
        }
        assert!(r
            .appeal(T + 15, AppealReason::RealCall, "acme-staff", "00u1pat", "ab", "svc", &id(6), T + 40)
            .is_none());
        assert!(r
            .appeal(T + 21, AppealReason::RealCall, "acme-staff", "00u1pat", "ab", "svc", &id(7), T + 40)
            .is_none());
        // the record forgets after 30 days
        assert!(r.history(T + HISTORY_SECS + 30).is_empty());
    }

    #[test]
    fn signals_follow_the_design_table() {
        let mut r = StaffRisk::default();
        assert_eq!(r.current(T), (L::None, C::None));
        // an unverified call claiming the help desk: elevated while it lasts
        r.on(Event::CallStarted { unverified_directory_role: true, verified: false }, T);
        assert_eq!(r.current(T + 10), (L::Elevated, C::UnverifiedContact));
        // remote access during that call: high
        r.on(Event::RemoteAccessActive, T + 20);
        assert_eq!(r.current(T + 21), (L::High, C::RemoteAccessDuringCall));
        // call ends and the tool stops: back to none
        r.on(Event::CallEnded, T + 60);
        r.on(Event::RemoteAccessStopped, T + 61);
        assert_eq!(r.current(T + 62), (L::None, C::None));
        // a tool installed 5 minutes after the unverified call: high until removed
        r.on(Event::RemoteToolInstalled { at: T + 360 }, T + 400);
        assert_eq!(r.current(T + 400), (L::High, C::RemoteAccessDuringCall));
        r.on(Event::RemoteToolRemoved, T + 500);
        assert_eq!(r.current(T + 500).0, L::None);
        // installed a day later: not linked to the call
        r.on(Event::RemoteToolInstalled { at: T + 86_400 }, T + 86_400);
        assert_eq!(r.current(T + 86_400).0, L::None);
    }

    #[test]
    fn a_verified_call_raises_nothing() {
        let mut r = StaffRisk::default();
        r.on(Event::CallStarted { unverified_directory_role: false, verified: true }, T);
        r.on(Event::RemoteAccessActive, T + 5);
        r.on(Event::ScreenShareActive, T + 5);
        assert_eq!(r.current(T + 6), (L::None, C::None), "the real help desk may share a screen");
        r.on(Event::CallEnded, T + 60);
        r.on(Event::RemoteToolInstalled { at: T + 70 }, T + 70);
        assert_eq!(r.current(T + 70).0, L::None);
    }

    #[test]
    fn windows_clear_without_a_timer_and_the_help_desk_clears() {
        let mut r = StaffRisk::default();
        r.on(Event::Contradicted, T);
        r.on(Event::ScamLink, T + 60);
        assert_eq!(r.current(T + 61), (L::Elevated, C::UnverifiedContact));
        // evaluated when asked: the window has passed
        assert_eq!(r.current(T + 60 + RECENT_SECS), (L::None, C::None));
        r.on(Event::HelpdeskCheckFailed, T + 100);
        assert_eq!(r.current(T + 101), (L::High, C::HelpdeskCheckFailed));
        r.on(Event::HelpdeskVerified, T + 200);
        assert_eq!(r.current(T + 201), (L::None, C::None));
        // posture by policy, cleared when fixed
        r.on(Event::Posture { level: L::High }, T + 300);
        assert_eq!(r.current(T + 301), (L::High, C::Posture));
        r.on(Event::Posture { level: L::None }, T + 400);
        assert_eq!(r.current(T + 401).0, L::None);
    }

    #[test]
    fn claims_only_on_change_and_verify_with_the_staff_rules() {
        use sentinel_trust::devicekey::{signing_bytes, verify, Expect, KeyStore, NonceLog, Registered, Signed};
        let mut r = StaffRisk::default();
        assert!(r.changed(T), "nothing minted yet");
        let st = r.claim("acme-staff", "00u1pat", "ab", "acme-staff-svc", &"01".repeat(16), T);
        assert!(!r.changed(T + 1));
        r.on(Event::ScamLink, T + 2);
        assert!(r.changed(T + 3));
        let st2 = r.claim("acme-staff", "00u1pat", "ab", "acme-staff-svc", &"02".repeat(16), T + 3);
        match (&st, &st2) {
            (Statement::Risk { level: l1, .. }, Statement::Risk { level: l2, category, env }) => {
                assert_eq!((*l1, *l2, *category), (L::None, L::Elevated, C::ScamLink));
                assert_eq!(env.expires_at - env.issued_at, MAX_LIFETIME_SECS);
            }
            _ => panic!("risk statements"),
        }
        // the statement the core builds passes the staff service's own checks once signed
        let kp = sentinel_trust::sig::KeyPair::generate();
        let st3 = r.claim("acme-staff", "00u1pat", &kp.public.id, "acme-staff-svc", &"03".repeat(16), T + 4);
        let sig = kp.sign(signing_bytes(&st3));
        let signed = Signed { statement: st3, sig };
        let reg =
            Registered { user: "00u1pat".into(), key: kp.public.clone(), store: KeyStore::Strongbox, revoked: false };
        let ex = Expect { tenant: "acme-staff", audience: "acme-staff-svc", hardware_only: true };
        let found = |id: &str| (id == kp.public.id).then(|| reg.clone());
        assert!(verify(&signed, &ex, &found, &mut NonceLog::default(), T + 5).is_ok());
        // nothing but the level and category is in it
        let text = serde_json::to_string(&signed).unwrap();
        for k in ["number", "url", "app", "body", "sender"] {
            assert!(!text.contains(&format!("\"{k}\"")), "{text}");
        }
    }
}
