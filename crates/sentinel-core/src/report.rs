//! Weekly protection report: what Sentinel stopped this week, as counts only.
//!
//! The device keeps a [`Tally`] from the outcomes it already produces (the same hook as
//! guardian summaries). At the end of each week it hands the finished [`WeekBody`] to the
//! Sentinel service through the oblivious relay, and the service emails the subscriber the
//! report [`render`] builds. A `WeekBody` has no string field and refuses unknown fields,
//! so message text, numbers, names, links and institution names cannot be put in it. What
//! was impersonated is kept as a kind (bank, government, payment app), not a name, so the
//! report does not tell the service which bank the subscriber uses.
//!
//! "At stake" is not money saved. Sentinel cannot know that a stopped scam would have
//! worked, and most do not. It is what scams reaching people the same way cost those who
//! lost money to them, from the FTC's published medians ([`FTC_2024`]), and the report
//! says so wherever the figure appears.

use crate::engine::{ActionOutcome, Decision, Intervention, Outcome};
use crate::item::Channel;
use crate::stage::Stage;
use sentinel_trust::registry::{InstitutionKind, Registry};
use serde::{Deserialize, Serialize};

pub const FORMAT: u32 = 1;

/// Weeks start on Monday 00:00 UTC (1970-01-05 was the first Monday after the epoch).
const FIRST_MONDAY: u64 = 345_600;
pub const WEEK_SECS: u64 = 604_800;

pub fn week_of(t: u64) -> u64 {
    t.saturating_sub(FIRST_MONDAY) / WEEK_SECS
}

pub fn week_start(week: u64) -> u64 {
    FIRST_MONDAY + week * WEEK_SECS
}

/// Median reported loss by how the scammer made contact, in whole dollars, among people
/// who reported losing money. Federal Trade Commission, Consumer Sentinel Network Data Book
/// 2024 (published March 2025), page 12, "Number of Reports and Amount Lost by Contact
/// Method". Links use "Website or Apps"; chat and social-media messages and scam stores
/// (advertised there) use "Social Media"; AI-cloned voices on calls use "Phone call".
pub struct LossMedians {
    pub call: u32,
    pub text: u32,
    pub email: u32,
    pub website: u32,
    pub social_media: u32,
    pub source: &'static str,
}

pub const FTC_2024: LossMedians = LossMedians {
    call: 1_500,
    text: 1_000,
    email: 600,
    website: 200,
    social_media: 409,
    source: "FTC Consumer Sentinel Network Data Book 2024, median reported loss by contact method",
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChannelCounts {
    pub checked: u32,
    /// Delivered with a warning.
    pub warned: u32,
    /// Silenced, quarantined, blocked or held.
    pub stopped: u32,
}

impl ChannelCounts {
    pub fn flagged(&self) -> u32 {
        self.warned.saturating_add(self.stopped)
    }
}

/// Flagged items that claimed to be a registered institution, by kind of institution.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PosedAs {
    /// Banks, credit unions, card issuers, brokerages, insurers.
    pub bank: u32,
    pub government: u32,
    pub payment_app: u32,
}

/// One week, counts only. Everything the service and the email can learn.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WeekBody {
    pub format: u32,
    pub week: u64,
    pub calls: ChannelCounts,
    pub texts: ChannelCounts,
    pub emails: ChannelCounts,
    pub links: ChannelCounts,
    /// Chat and social-media apps (WhatsApp, Messenger, Instagram, Telegram, Signal...).
    pub chats: ChannelCounts,
    /// Computer calls whose voice was checked for AI cloning; warned = flagged as synthetic.
    pub voice: ChannelCounts,
    /// Shop Check: stores looked at, warned about (suspicious) and stopped (reported scams).
    pub shops: ChannelCounts,
    pub posed_as: PosedAs,
    /// Payments, calls, links or code shares paused because they continued a scam.
    pub actions_paused: u32,
    /// The furthest a stopped scam got before Sentinel stepped in.
    pub furthest_stage: Option<Stage>,
}

impl WeekBody {
    pub fn new(week: u64) -> Self {
        Self { format: FORMAT, week, ..Default::default() }
    }
    fn all(&self) -> [ChannelCounts; 7] {
        [self.calls, self.texts, self.emails, self.chats, self.links, self.shops, self.voice]
    }
    pub fn flagged(&self) -> u32 {
        self.all().iter().map(ChannelCounts::flagged).sum()
    }
    pub fn stopped(&self) -> u32 {
        self.all().iter().map(|c| c.stopped).sum()
    }
    pub fn checked(&self) -> u32 {
        self.all().iter().map(|c| c.checked).sum()
    }
    /// What scams reaching people these ways cost those who lost money to them: the median
    /// loss for each flagged item's contact method, added up. Not money saved.
    pub fn at_stake(&self, m: &LossMedians) -> u64 {
        let f = |c: ChannelCounts, d: u32| c.flagged() as u64 * d as u64;
        f(self.calls, m.call)
            + f(self.texts, m.text)
            + f(self.emails, m.email)
            + f(self.links, m.website)
            + f(self.shops, m.social_media)
            + f(self.chats, m.social_media)
            + f(self.voice, m.call)
    }
    /// A body is accepted from a device only if it is internally consistent.
    pub fn well_formed(&self) -> bool {
        self.format == FORMAT
            && self.all().iter().all(|c| c.warned as u64 + c.stopped as u64 <= c.checked as u64)
            && (self.posed_as.bank as u64 + self.posed_as.government as u64 + self.posed_as.payment_app as u64)
                <= self.flagged() as u64
    }
}

/// Totals since the subscription started (for the trial).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Totals {
    pub since_week: u64,
    pub weeks: u32,
    pub checked: u64,
    pub flagged: u64,
    pub stopped: u64,
    pub at_stake: u64,
}

impl Totals {
    fn add(&mut self, w: &WeekBody) {
        if self.weeks == 0 {
            self.since_week = w.week;
        }
        self.weeks += 1;
        self.checked += w.checked() as u64;
        self.flagged += w.flagged() as u64;
        self.stopped += w.stopped() as u64;
        self.at_stake += w.at_stake(&FTC_2024);
    }
}

/// The device's running state: the week in progress, the last finished week and the totals.
/// Saved by the app next to the engine state.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tally {
    pub current: WeekBody,
    pub previous: Option<WeekBody>,
    pub totals: Totals,
}

/// A finished week ready to send: the week, the one before it (for the comparison) and the
/// totals including it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Finished {
    pub week: WeekBody,
    pub previous: Option<WeekBody>,
    pub totals: Totals,
}

fn kind_of(reg: &Registry, name: &str) -> Option<InstitutionKind> {
    reg.institutions().iter().find(|i| i.name == name).map(|i| i.kind.clone())
}

impl Tally {
    pub fn new(now: u64) -> Self {
        Self { current: WeekBody::new(week_of(now)), previous: None, totals: Totals::default() }
    }

    /// Move to the week containing `now`. Returns the finished week when one ended.
    pub fn roll(&mut self, now: u64) -> Option<Finished> {
        let w = week_of(now);
        if w <= self.current.week {
            return None;
        }
        let done = self.current;
        self.totals.add(&done);
        let finished = Finished { week: done, previous: self.previous, totals: self.totals };
        self.previous = Some(done);
        self.current = WeekBody::new(w);
        Some(finished)
    }

    /// After each checked message, call or link. Returns a finished week if one ended.
    pub fn on_item(&mut self, o: &Outcome, channel: Channel, reg: &Registry, now: u64) -> Option<Finished> {
        let finished = self.roll(now);
        let c = match channel {
            Channel::Call | Channel::Voip => &mut self.current.calls,
            Channel::Sms => &mut self.current.texts,
            Channel::Email => &mut self.current.emails,
            Channel::Link | Channel::Qr => &mut self.current.links,
            Channel::Chat => &mut self.current.chats,
        };
        c.checked = c.checked.saturating_add(1);
        let flagged = match o.decision {
            Decision::Warn => {
                c.warned = c.warned.saturating_add(1);
                true
            }
            Decision::Silence | Decision::Quarantine | Decision::Block | Decision::Hold => {
                c.stopped = c.stopped.saturating_add(1);
                if let Some(s) = o.chain.stages.iter().max().copied() {
                    self.current.furthest_stage = self.current.furthest_stage.max(Some(s));
                }
                true
            }
            Decision::DeliverVerified | Decision::Deliver => false,
        };
        if flagged {
            if let Some(k) = o.institution.as_deref().and_then(|n| kind_of(reg, n)) {
                let p = &mut self.current.posed_as;
                // businesses outside finance and government (verified-sender network) have
                // no row in the weekly email yet, so they are not counted as banks
                let slot = match k {
                    InstitutionKind::Government => Some(&mut p.government),
                    InstitutionKind::PaymentApp => Some(&mut p.payment_app),
                    k if k.is_financial() => Some(&mut p.bank),
                    _ => None,
                };
                if let Some(slot) = slot {
                    *slot = slot.saturating_add(1);
                }
            }
        }
        finished
    }

    /// After a Shop Check: `suspicious` warned, `scam` stopped.
    pub fn on_shop(&mut self, suspicious: bool, scam: bool, now: u64) -> Option<Finished> {
        let finished = self.roll(now);
        let c = &mut self.current.shops;
        c.checked = c.checked.saturating_add(1);
        if scam {
            c.stopped = c.stopped.saturating_add(1);
        } else if suspicious {
            c.warned = c.warned.saturating_add(1);
        }
        finished
    }

    /// After a link, website or QR code was checked outside a message: Link Guard (count
    /// only the sites it stopped, not every lookup), the browser extension, the QR scanner,
    /// or a link opened from Sentinel.
    pub fn on_link(&mut self, warned: bool, stopped: bool, now: u64) -> Option<Finished> {
        let finished = self.roll(now);
        let c = &mut self.current.links;
        c.checked = c.checked.saturating_add(1);
        if stopped {
            c.stopped = c.stopped.saturating_add(1);
        } else if warned {
            c.warned = c.warned.saturating_add(1);
        }
        finished
    }

    /// After a computer call whose voice was checked: `synthetic` when the call monitor
    /// flagged an AI-cloned voice.
    pub fn on_voice_call(&mut self, synthetic: bool, now: u64) -> Option<Finished> {
        let finished = self.roll(now);
        let c = &mut self.current.voice;
        c.checked = c.checked.saturating_add(1);
        if synthetic {
            c.warned = c.warned.saturating_add(1);
        }
        finished
    }

    /// After an action check (pay, call, open a link, share a code).
    pub fn on_action(&mut self, a: &ActionOutcome, now: u64) -> Option<Finished> {
        let finished = self.roll(now);
        if a.intervention == Intervention::Hold {
            self.current.actions_paused = self.current.actions_paused.saturating_add(1);
            if let Some(s) = a.chain.stages.iter().max().copied() {
                self.current.furthest_stage = self.current.furthest_stage.max(Some(s));
            }
        }
        finished
    }
}

/// The email (and the in-app view): subject, plain text and HTML.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Rendered {
    pub subject: String,
    pub text: String,
    pub html: String,
}

fn dollars(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3 + 1);
    for (i, ch) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    format!("${out}")
}

fn plural(n: u64, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

fn date(t: u64) -> String {
    // civil date from Unix days (Howard Hinnant's algorithm)
    let z = (t / 86_400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    format!("{} {}", MONTHS[(m - 1) as usize], d)
}

fn stage_line(s: Option<Stage>) -> Option<&'static str> {
    match s? {
        Stage::Ask => Some(
            "At least one got as far as asking you for money, a payment or a security code before Sentinel stepped in.",
        ),
        Stage::Pressure => {
            Some("At least one had moved on to pressure, such as a deadline or a threat, before Sentinel stepped in.")
        }
        Stage::Contact => Some("At least one had moved on to getting you to call or reply before Sentinel stepped in."),
        Stage::Pretext => None,
    }
}

/// Build the report. `trial_weeks_left` adds the trial paragraph when given.
pub fn render(f: &Finished, trial_weeks_left: Option<u32>) -> Rendered {
    let w = &f.week;
    let m = &FTC_2024;
    let flagged = w.flagged() as u64;
    let stake = w.at_stake(m);
    let range = format!("{} to {}", date(week_start(w.week)), date(week_start(w.week) + WEEK_SECS - 86_400));
    let subject = if flagged == 0 {
        format!("Sentinel: a quiet week, {range}")
    } else {
        format!("Sentinel stopped {} aimed at you this week", plural(flagged, "scam", "scams"))
    };

    // Rows: (label, counts, median per item)
    let rows = [
        ("Calls", w.calls, Some(m.call)),
        ("Texts", w.texts, Some(m.text)),
        ("Emails", w.emails, Some(m.email)),
        ("Chat apps and social media", w.chats, Some(m.social_media)),
        ("Links, websites and QR codes", w.links, Some(m.website)),
        ("Online stores", w.shops, Some(m.social_media)),
        ("AI-cloned voices on calls", w.voice, Some(m.call)),
    ];
    let mut lines: Vec<String> = Vec::new();
    lines.push(format!("Your Sentinel week, {range}"));
    lines.push(String::new());
    if flagged == 0 {
        lines.push(format!(
            "Sentinel checked {} and found nothing aimed at you.",
            plural(w.checked() as u64, "item", "items")
        ));
    } else {
        lines.push(format!(
            "Sentinel caught {} aimed at you: {} stopped outright and {} flagged with a warning.",
            plural(flagged, "scam", "scams"),
            w.stopped(),
            flagged - w.stopped() as u64
        ));
        lines.push(format!(
            "At stake: {}, what scams like these typically cost the people who fall for them.*",
            dollars(stake)
        ));
    }
    let posed = [
        (w.posed_as.bank, "a bank or card company"),
        (w.posed_as.government, "a government agency (such as the IRS or the Postal Service)"),
        (w.posed_as.payment_app, "a payment app"),
    ];
    let posing: Vec<String> = posed
        .iter()
        .filter(|(n, _)| *n > 0)
        .map(|(n, who)| format!("{} pretending to be {who}", plural(*n as u64, "scam", "scams")))
        .collect();
    if !posing.is_empty() {
        lines.push(format!("Impersonation: {}.", posing.join("; ")));
    }
    if let Some(l) = stage_line(w.furthest_stage) {
        lines.push(l.to_string());
    }
    if w.actions_paused > 0 {
        lines.push(format!(
            "Sentinel paused {} that would have continued a scam: a payment, a call back, a link or a code.",
            plural(w.actions_paused as u64, "action", "actions")
        ));
    }
    lines.push(String::new());
    for (label, c, _) in rows {
        if c.checked > 0 {
            lines.push(format!("{label}: {} checked, {} warned, {} stopped", c.checked, c.warned, c.stopped));
        }
    }
    if let Some(p) = &f.previous {
        let (a, b) = (flagged as i64, p.flagged() as i64);
        lines.push(String::new());
        lines.push(match a.cmp(&b) {
            std::cmp::Ordering::Greater => format!("That is {} more than the week before ({b}).", a - b),
            std::cmp::Ordering::Less => format!("That is {} fewer than the week before ({b}).", b - a),
            std::cmp::Ordering::Equal => format!("The same as the week before ({b})."),
        });
    }
    let t = &f.totals;
    if t.weeks > 1 {
        lines.push(format!(
            "Since {}: {} caught over {} weeks, with a typical {} at stake.*",
            date(week_start(t.since_week)),
            plural(t.flagged, "scam", "scams"),
            t.weeks,
            dollars(t.at_stake)
        ));
    }
    if let Some(left) = trial_weeks_left {
        lines.push(String::new());
        lines.push(if left == 0 {
            "Your free trial ends this week. Keep Sentinel on watch to keep these scams out.".to_string()
        } else {
            format!(
                "Your free trial has {} left. Sentinel keeps working the whole time.",
                plural(left as u64, "week", "weeks")
            )
        });
    }
    lines.push(String::new());
    lines.push("Sentinel checks everything on your own device. Nothing you receive is sent to us: this report is built from counts only, so we do not know who contacted you or what they said.".into());
    lines.push(format!(
        "* Not money saved: we cannot know whether a stopped scam would have worked, and most do not. It is the median loss reported by people who lost money to scams that reached them the same way ({} per call or cloned voice, {} per text, {} per email, {} per website, {} per chat, social-media message or online store), added up for the scams caught. Source: {}.",
        dollars(m.call as u64),
        dollars(m.text as u64),
        dollars(m.email as u64),
        dollars(m.website as u64),
        dollars(m.social_media as u64),
        m.source
    ));
    let text = lines.join("\n");
    let html = render_html(f, &range, flagged, stake, &posing, trial_weeks_left, &rows);
    Rendered { subject, text, html }
}

#[allow(clippy::too_many_arguments)]
fn render_html(
    f: &Finished,
    range: &str,
    flagged: u64,
    stake: u64,
    posing: &[String],
    trial_weeks_left: Option<u32>,
    rows: &[(&str, ChannelCounts, Option<u32>); 7],
) -> String {
    // Every value placed in the page is a number or fixed text from this file, so no
    // escaping of outside input is needed; the body has no strings by design.
    let w = &f.week;
    let m = &FTC_2024;
    let mut h = String::new();
    h.push_str("<!doctype html><html><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width\"><title>Your Sentinel week</title></head>");
    h.push_str("<body style=\"margin:0;background:#f2f4f7;font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;color:#101828\">");
    h.push_str("<table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\"><tr><td align=\"center\" style=\"padding:24px 12px\">");
    h.push_str("<table role=\"presentation\" width=\"600\" cellpadding=\"0\" cellspacing=\"0\" style=\"max-width:600px;width:100%;background:#ffffff;border-radius:14px;overflow:hidden\">");
    // header band
    h.push_str(&format!(
        "<tr><td style=\"background:#0b1f3a;padding:22px 28px;color:#ffffff\"><div style=\"font-size:13px;letter-spacing:2px;text-transform:uppercase;opacity:.75\">Sentinel weekly report</div><div style=\"font-size:15px;margin-top:4px;opacity:.9\">{range}</div></td></tr>"
    ));
    // hero
    if flagged == 0 {
        h.push_str(&format!(
            "<tr><td style=\"padding:32px 28px 8px\"><div style=\"font-size:30px;font-weight:700\">A quiet week</div><div style=\"font-size:16px;color:#475467;margin-top:8px\">Sentinel checked {} and found nothing aimed at you.</div></td></tr>",
            plural(w.checked() as u64, "item", "items")
        ));
    } else {
        h.push_str(&format!(
            "<tr><td style=\"padding:32px 28px 4px\"><div style=\"font-size:64px;line-height:1;font-weight:800;color:#b42318\">{flagged}</div><div style=\"font-size:22px;font-weight:700;margin-top:6px\">{} aimed at you this week</div><div style=\"font-size:16px;color:#475467;margin-top:6px\">{} stopped outright, {} flagged with a warning</div></td></tr>",
            if flagged == 1 { "scam" } else { "scams" },
            w.stopped(),
            flagged - w.stopped() as u64
        ));
        h.push_str(&format!(
            "<tr><td style=\"padding:18px 28px 6px\"><table role=\"presentation\" width=\"100%\" style=\"background:#fef3f2;border-radius:10px\"><tr><td style=\"padding:16px 18px\"><div style=\"font-size:13px;color:#b42318;font-weight:700;text-transform:uppercase;letter-spacing:1px\">At stake*</div><div style=\"font-size:34px;font-weight:800;color:#101828;margin-top:2px\">{}</div><div style=\"font-size:14px;color:#475467;margin-top:4px\">what scams like these typically cost the people who fall for them</div></td></tr></table></td></tr>",
            dollars(stake)
        ));
    }
    // what they tried
    let mut bullets: Vec<String> = posing.to_vec();
    if let Some(l) = stage_line(w.furthest_stage) {
        bullets.push(l.to_string());
    }
    if w.actions_paused > 0 {
        bullets.push(format!(
            "Sentinel paused {} that would have continued a scam",
            plural(w.actions_paused as u64, "action", "actions")
        ));
    }
    if !bullets.is_empty() {
        h.push_str("<tr><td style=\"padding:18px 28px 0\"><div style=\"font-size:17px;font-weight:700\">What they tried</div><ul style=\"padding-left:20px;margin:8px 0 0;font-size:15px;line-height:1.5;color:#344054\">");
        for b in &bullets {
            h.push_str(&format!("<li>{b}</li>"));
        }
        h.push_str("</ul></td></tr>");
    }
    // channel table
    h.push_str("<tr><td style=\"padding:22px 28px 0\"><div style=\"font-size:17px;font-weight:700;margin-bottom:8px\">By channel</div><table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" style=\"font-size:14px;border-collapse:collapse\">");
    let show_stake = flagged > 0;
    h.push_str(&format!(
        "<tr style=\"color:#667085;text-align:left\"><th style=\"padding:6px 0;font-weight:600\"></th><th style=\"padding:6px 0;font-weight:600;text-align:right\">Checked</th><th style=\"padding:6px 0;font-weight:600;text-align:right\">Warned</th><th style=\"padding:6px 0;font-weight:600;text-align:right\">Stopped</th>{}</tr>",
        if show_stake { "<th style=\"padding:6px 0;font-weight:600;text-align:right\">At stake*</th>" } else { "" }
    ));
    for (label, c, med) in rows.iter().filter(|r| r.1.checked > 0) {
        let stake_row = med.map(|d| c.flagged() as u64 * d as u64).unwrap_or(0);
        h.push_str(&format!(
            "<tr style=\"border-top:1px solid #eaecf0\"><td style=\"padding:8px 0\">{label}</td><td style=\"padding:8px 0;text-align:right\">{}</td><td style=\"padding:8px 0;text-align:right\">{}</td><td style=\"padding:8px 0;text-align:right;font-weight:700;color:{}\">{}</td>{}</tr>",
            c.checked,
            c.warned,
            if c.stopped > 0 { "#b42318" } else { "#101828" },
            c.stopped,
            if !show_stake {
                String::new()
            } else if stake_row > 0 {
                format!("<td style=\"padding:8px 0;text-align:right\">{}</td>", dollars(stake_row))
            } else {
                "<td></td>".into()
            }
        ));
    }
    h.push_str("</table></td></tr>");
    // comparison and totals
    let mut tail: Vec<String> = Vec::new();
    if let Some(p) = &f.previous {
        let (a, b) = (flagged as i64, p.flagged() as i64);
        tail.push(match a.cmp(&b) {
            std::cmp::Ordering::Greater => format!("That is {} more than the week before ({b}).", a - b),
            std::cmp::Ordering::Less => format!("That is {} fewer than the week before ({b}).", b - a),
            std::cmp::Ordering::Equal => format!("The same as the week before ({b})."),
        });
    }
    let t = &f.totals;
    if t.weeks > 1 {
        tail.push(format!(
            "<b>{}</b> caught since {}, with a typical <b>{}</b> at stake*",
            plural(t.flagged, "scam", "scams"),
            date(week_start(t.since_week)),
            dollars(t.at_stake)
        ));
    }
    if !tail.is_empty() {
        h.push_str(&format!(
            "<tr><td style=\"padding:20px 28px 0\"><table role=\"presentation\" width=\"100%\" style=\"background:#f2f4f7;border-radius:10px\"><tr><td style=\"padding:14px 18px;font-size:15px;line-height:1.6;color:#344054\">{}</td></tr></table></td></tr>",
            tail.join("<br>")
        ));
    }
    if let Some(left) = trial_weeks_left {
        let msg = if left == 0 {
            "Your free trial ends this week. Keep Sentinel on watch to keep these scams out.".to_string()
        } else {
            format!(
                "Your free trial has {} left. Sentinel keeps working the whole time.",
                plural(left as u64, "week", "weeks")
            )
        };
        h.push_str(&format!(
            "<tr><td style=\"padding:20px 28px 0\"><div style=\"border:2px solid #0b1f3a;border-radius:10px;padding:14px 18px;font-size:15px;font-weight:600\">{msg}</div></td></tr>"
        ));
    }
    h.push_str(&format!(
        "<tr><td style=\"padding:24px 28px 28px;font-size:12px;line-height:1.55;color:#667085\"><p style=\"margin:0 0 10px\">Sentinel checks everything on your own device. Nothing you receive is sent to us: this report is built from counts only, so we do not know who contacted you or what they said.</p><p style=\"margin:0\">* Not money saved: we cannot know whether a stopped scam would have worked, and most do not. It is the median loss reported by people who lost money to scams that reached them the same way ({} per call or cloned voice, {} per text, {} per email, {} per website, {} per chat, social-media message or online store), added up for the scams caught. Source: {}.</p></td></tr>",
        dollars(m.call as u64),
        dollars(m.text as u64),
        dollars(m.email as u64),
        dollars(m.website as u64),
        dollars(m.social_media as u64),
        m.source
    ));
    h.push_str("</table></td></tr></table></body></html>");
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    fn week(texts: (u32, u32, u32), calls: (u32, u32, u32)) -> WeekBody {
        let mut w = WeekBody::new(2_970);
        w.texts = ChannelCounts { checked: texts.0, warned: texts.1, stopped: texts.2 };
        w.calls = ChannelCounts { checked: calls.0, warned: calls.1, stopped: calls.2 };
        w
    }

    #[test]
    fn weeks_start_on_monday_utc() {
        // 2026-12-07 00:00 UTC is a Monday
        let monday = 1_796_601_600;
        assert_eq!(week_of(monday), week_of(monday + WEEK_SECS - 1));
        assert_eq!(week_of(monday) + 1, week_of(monday + WEEK_SECS));
        assert_eq!(week_start(week_of(monday + 3 * 86_400)), monday);
        assert_eq!(date(monday), "Dec 7");
    }

    #[test]
    fn at_stake_uses_the_ftc_median_per_flagged_item() {
        let w = week((40, 2, 1), (10, 0, 2));
        // 3 texts x $1,000 + 2 calls x $1,500
        assert_eq!(w.at_stake(&FTC_2024), 6_000);
        assert_eq!(dollars(6_000), "$6,000");
        assert_eq!(dollars(1_234_567), "$1,234,567");
        assert_eq!(dollars(999), "$999");
    }

    #[test]
    fn a_body_has_no_room_for_content_and_rejects_unknown_fields() {
        let w = week((5, 1, 1), (0, 0, 0));
        let j = serde_json::to_value(w).unwrap();
        fn no_strings(v: &serde_json::Value) -> bool {
            match v {
                serde_json::Value::String(s) => ["pretext", "contact", "pressure", "ask"].contains(&s.as_str()),
                serde_json::Value::Array(a) => a.iter().all(no_strings),
                serde_json::Value::Object(o) => o.values().all(no_strings),
                _ => true,
            }
        }
        assert!(no_strings(&j), "{j}");
        let mut extra = j.clone();
        extra["note"] = serde_json::json!("Chase called about your account");
        assert!(serde_json::from_value::<WeekBody>(extra).is_err());
        let mut nested = j;
        nested["texts"]["sender"] = serde_json::json!("+1 555 0100");
        assert!(serde_json::from_value::<WeekBody>(nested).is_err());
    }

    #[test]
    fn inconsistent_bodies_are_refused() {
        assert!(week((5, 1, 1), (0, 0, 0)).well_formed());
        assert!(!week((1, 1, 1), (0, 0, 0)).well_formed(), "more flagged than checked");
        let mut w = week((5, 1, 0), (0, 0, 0));
        w.posed_as.bank = 2;
        assert!(!w.well_formed(), "more impersonations than flagged items");
        let mut w = week((5, 1, 0), (0, 0, 0));
        w.format = 2;
        assert!(!w.well_formed());
    }

    #[test]
    fn rolling_into_a_new_week_finishes_the_old_one_with_totals() {
        let monday = 1_796_601_600;
        let mut t = Tally::new(monday);
        t.current.texts = ChannelCounts { checked: 9, warned: 1, stopped: 2 };
        assert!(t.roll(monday + 86_400).is_none());
        let f = t.roll(monday + WEEK_SECS).unwrap();
        assert_eq!(f.week.texts.stopped, 2);
        assert_eq!((f.totals.weeks, f.totals.flagged, f.totals.at_stake), (1, 3, 3_000));
        assert!(f.previous.is_none());
        t.current.calls = ChannelCounts { checked: 1, warned: 0, stopped: 1 };
        let g = t.roll(monday + 2 * WEEK_SECS + 5).unwrap();
        assert_eq!(g.previous.unwrap().texts.stopped, 2);
        assert_eq!((g.totals.weeks, g.totals.flagged, g.totals.at_stake), (2, 4, 4_500));
        assert_eq!(t.current.checked(), 0);
    }

    #[test]
    fn the_report_says_what_the_figure_is_and_quotes_nothing() {
        let monday = 1_796_601_600;
        let mut w = week((40, 2, 3), (6, 0, 2));
        w.week = week_of(monday);
        w.posed_as = PosedAs { bank: 3, government: 1, payment_app: 0 };
        w.furthest_stage = Some(Stage::Ask);
        w.actions_paused = 1;
        let prev = week((30, 1, 1), (0, 0, 0));
        let f = Finished {
            week: w,
            previous: Some(prev),
            totals: Totals {
                since_week: w.week - 3,
                weeks: 4,
                checked: 300,
                flagged: 19,
                stopped: 12,
                at_stake: 21_400,
            },
        };
        let r = render(&f, Some(4));
        assert_eq!(r.subject, "Sentinel stopped 7 scams aimed at you this week");
        for part in [&r.text, &r.html] {
            assert!(part.contains("$8,000"), "5 texts x $1,000 + 2 calls x $1,500");
            assert!(part.contains("Not money saved"));
            assert!(part.contains("FTC Consumer Sentinel Network Data Book 2024"));
            assert!(part.contains("3 scams pretending to be a bank"));
            assert!(part.contains("asking you for money"));
            assert!(part.contains("4 weeks left"));
            assert!(part.contains("$21,400"));
            assert!(part.contains("5 more than the week before (2)"));
        }
        let quiet = render(&Finished { week: WeekBody::new(w.week), previous: None, totals: Totals::default() }, None);
        assert!(quiet.subject.starts_with("Sentinel: a quiet week"));
        assert!(!quiet.text.contains("At stake") && !quiet.html.contains("At stake"));
    }
}
