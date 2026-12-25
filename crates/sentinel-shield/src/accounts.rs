//! Account security check (change order 4): a short checklist the member answers about
//! their money and email accounts, with a plain next step for each gap.
//!
//! Nothing is read from those accounts and nothing leaves the device: the member answers
//! each question, the app keeps the answers on the device, and this module only turns
//! answers into a report. There is no network request and no score sent anywhere.
//!
//! The questions are the account settings that stop the takeovers scammers run after a
//! breach or a phishing text: a second sign-in step, current recovery details, alerts
//! for new sign-ins and payments, a password used only there, and the institution's real
//! number saved so a member can call back on it instead of the number in a message.

use serde::{Deserialize, Serialize};

/// Checklist format, so apps can tell an older answers file from a newer list.
pub const FORMAT: u32 = 1;

/// One question on the checklist.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Item {
    /// Stable id; apps store answers under it.
    pub id: &'static str,
    /// The question, as the member sees it.
    pub question: &'static str,
    /// Why it matters, in one sentence.
    pub why: &'static str,
    /// What to do when the answer is no or not sure.
    pub fix: &'static str,
    /// `high` items stop a takeover on their own; `medium` items limit the damage.
    pub weight: Weight,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Weight {
    High,
    Medium,
}

/// The member's answer to one question.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Answer {
    Yes,
    No,
    NotSure,
}

/// The fixed checklist. Ids never change meaning; a new question gets a new id.
pub const ITEMS: &[Item] = &[
    Item {
        id: "bank-two-step",
        question: "Does your bank or credit union ask for a second step (a code or approval on your phone) when you sign in from a new device?",
        why: "With a second step, a stolen password alone cannot open your account.",
        fix: "Turn on two-step sign-in in your bank's app or website, usually under Security or Profile. Prefer an app approval or a security key over text codes where offered.",
        weight: Weight::High,
    },
    Item {
        id: "email-two-step",
        question: "Does your main email account ask for a second step when you sign in from a new device?",
        why: "Whoever controls your email can reset the passwords of most of your other accounts.",
        fix: "Turn on two-step verification in your email account's security settings (Google Account, Microsoft account, Yahoo or Apple ID).",
        weight: Weight::High,
    },
    Item {
        id: "email-recovery",
        question: "Are the recovery phone number and recovery email on your main email account ones you still use?",
        why: "Old recovery details let someone else, or no one, get the account back.",
        fix: "Open your email account's security settings and update the recovery phone and email; remove any you do not recognise.",
        weight: Weight::High,
    },
    Item {
        id: "bank-alerts",
        question: "Do you get an alert from your bank for new sign-ins, new payees and large payments?",
        why: "Alerts tell you within minutes when someone else is in your account, while money can still be stopped.",
        fix: "Turn on sign-in, payee and payment alerts in your bank's app, usually under Alerts or Notifications.",
        weight: Weight::Medium,
    },
    Item {
        id: "unique-passwords",
        question: "Do your bank and email each have a password you use nowhere else?",
        why: "A password reused on a breached site is tried on banks and email first.",
        fix: "Change the bank and email passwords to new ones used only there; a password manager makes this easy. Sentinel's password breach check shows whether a password has leaked.",
        weight: Weight::High,
    },
    Item {
        id: "carrier-pin",
        question: "Does your mobile carrier account have a PIN or passcode that is needed to move your number to a new SIM or phone?",
        why: "Moving your number to a scammer's SIM lets them receive your sign-in codes.",
        fix: "Set a port-out or account PIN in your carrier's app or by calling the carrier on the number printed on your bill.",
        weight: Weight::Medium,
    },
    Item {
        id: "real-number-saved",
        question: "Is your bank or credit union's real phone number saved in your contacts?",
        why: "When a message or call worries you, you can hang up and call the real number instead of one the message gives you.",
        fix: "Save the verified number Sentinel shows under Panic help (from the signed registry) as a contact.",
        weight: Weight::Medium,
    },
];

/// Answers as the app stores them: `{"format": 1, "answers": {"bank-two-step": "yes", ...}}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Answers {
    #[serde(default = "format_default")]
    pub format: u32,
    #[serde(default)]
    pub answers: std::collections::BTreeMap<String, Answer>,
}

fn format_default() -> u32 {
    FORMAT
}

impl Default for Answers {
    fn default() -> Self {
        Answers { format: FORMAT, answers: Default::default() }
    }
}

/// One line of the report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Line {
    pub id: &'static str,
    pub question: &'static str,
    /// `done`, `to-do` (answered no or not sure) or `unanswered`.
    pub status: &'static str,
    /// The member's own answer, for the app to show; absent when unanswered.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub answer: Option<Answer>,
    pub weight: Weight,
    pub why: &'static str,
    /// Present only when something needs doing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix: Option<&'static str>,
}

/// The report the app shows. No score leaves the device; `done` and `total` are for display.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Report {
    pub format: u32,
    pub done: usize,
    pub total: usize,
    /// High-weight items still to do: these are shown first.
    pub urgent: usize,
    pub unanswered: usize,
    /// One plain sentence for the top of the card.
    pub summary: String,
    /// To-do lines first (high before medium), then unanswered, then done.
    pub lines: Vec<Line>,
}

/// Turn the member's answers into a report. Unknown ids in the answers are refused, so a
/// typo in an app cannot silently mark nothing as done.
pub fn report(a: &Answers) -> Result<Report, String> {
    if a.format != FORMAT {
        return Err(format!("unknown answers format {}", a.format));
    }
    if let Some(id) = a.answers.keys().find(|k| !ITEMS.iter().any(|i| i.id == k.as_str())) {
        return Err(format!("unknown checklist item {id}"));
    }
    let mut lines: Vec<Line> = ITEMS
        .iter()
        .map(|i| {
            let status = match a.answers.get(i.id) {
                Some(Answer::Yes) => "done",
                Some(Answer::No | Answer::NotSure) => "to-do",
                None => "unanswered",
            };
            Line {
                id: i.id,
                question: i.question,
                status,
                answer: a.answers.get(i.id).copied(),
                weight: i.weight,
                why: i.why,
                fix: (status != "done").then_some(i.fix),
            }
        })
        .collect();
    let rank = |l: &Line| match (l.status, l.weight) {
        ("to-do", Weight::High) => 0,
        ("to-do", Weight::Medium) => 1,
        ("unanswered", _) => 2,
        _ => 3,
    };
    lines.sort_by_key(rank);
    let done = lines.iter().filter(|l| l.status == "done").count();
    let urgent = lines.iter().filter(|l| l.status == "to-do" && l.weight == Weight::High).count();
    let unanswered = lines.iter().filter(|l| l.status == "unanswered").count();
    let total = lines.len();
    let summary = if unanswered == total {
        format!("{total} quick questions about your bank and email settings. Nothing is read from your accounts.")
    } else if done == total {
        "Your accounts have the protections scammers find hardest to get past.".to_string()
    } else if urgent > 0 {
        format!(
            "{urgent} important protection{} missing. Each one takes a few minutes in your bank or email settings.",
            if urgent == 1 { " is" } else { "s are" }
        )
    } else {
        format!("{done} of {total} done. The rest limit the damage if a scammer gets in.")
    };
    Ok(Report { format: FORMAT, done, total, urgent, unanswered, summary, lines })
}

/// The checklist as JSON, for apps that draw the questions before any answer exists.
pub fn items_json() -> String {
    serde_json::to_string(ITEMS).expect("static checklist serialises")
}

/// `answers_json` in, report JSON out. An empty string means no answers yet.
pub fn report_json(answers_json: &str) -> Result<String, String> {
    let a: Answers = if answers_json.trim().is_empty() {
        Answers::default()
    } else {
        serde_json::from_str(answers_json).map_err(|e| e.to_string())?
    };
    report(&a).map(|r| serde_json::to_string(&r).expect("report serialises"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answers(pairs: &[(&str, Answer)]) -> Answers {
        Answers { format: FORMAT, answers: pairs.iter().map(|(k, v)| (k.to_string(), *v)).collect() }
    }

    #[test]
    fn ids_are_unique_and_every_item_has_text() {
        let mut ids: Vec<&str> = ITEMS.iter().map(|i| i.id).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), ITEMS.len());
        for i in ITEMS {
            assert!(i.question.ends_with('?'), "{}", i.id);
            assert!(!i.why.is_empty() && !i.fix.is_empty(), "{}", i.id);
        }
    }

    #[test]
    fn no_answers_lists_every_question() {
        let r = report(&Answers::default()).unwrap();
        assert_eq!((r.done, r.unanswered, r.urgent, r.total), (0, ITEMS.len(), 0, ITEMS.len()));
        assert!(r.summary.contains("Nothing is read from your accounts"));
        assert!(r.lines.iter().all(|l| l.fix.is_some()));
    }

    #[test]
    fn high_weight_gaps_come_first() {
        let r = report(&answers(&[
            ("bank-alerts", Answer::No),
            ("email-two-step", Answer::NotSure),
            ("bank-two-step", Answer::Yes),
        ]))
        .unwrap();
        assert_eq!(r.lines[0].id, "email-two-step");
        assert_eq!(r.lines[1].id, "bank-alerts");
        assert_eq!(r.lines.last().unwrap().id, "bank-two-step");
        assert_eq!(r.lines.last().unwrap().fix, None);
        assert_eq!((r.done, r.urgent), (1, 1));
        assert!(r.summary.starts_with("1 important protection is missing"));
    }

    #[test]
    fn all_done() {
        let all: Vec<(&str, Answer)> = ITEMS.iter().map(|i| (i.id, Answer::Yes)).collect();
        let r = report(&answers(&all)).unwrap();
        assert_eq!(r.done, r.total);
        assert!(r.lines.iter().all(|l| l.fix.is_none()));
    }

    #[test]
    fn only_medium_gaps_left() {
        let mut all: Vec<(&str, Answer)> = ITEMS.iter().map(|i| (i.id, Answer::Yes)).collect();
        all.retain(|(id, _)| *id != "carrier-pin");
        all.push(("carrier-pin", Answer::No));
        let r = report(&answers(&all)).unwrap();
        assert_eq!(r.urgent, 0);
        assert_eq!(
            r.summary,
            format!("{} of {} done. The rest limit the damage if a scammer gets in.", r.total - 1, r.total)
        );
    }

    #[test]
    fn unknown_ids_and_formats_are_refused() {
        assert!(report(&answers(&[("bank-2fa", Answer::Yes)])).is_err());
        assert!(report(&Answers { format: 2, ..Answers::default() }).is_err());
        assert!(report_json(r#"{"format":1,"answers":{"bank-two-step":"maybe"}}"#).is_err());
        assert!(report_json(r#"{"format":1,"answers":{},"extra":1}"#).is_err());
    }

    #[test]
    fn json_round_trip() {
        let out = report_json(r#"{"format":1,"answers":{"bank-two-step":"no","carrier-pin":"not-sure"}}"#).unwrap();
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["urgent"], 1);
        assert_eq!(v["lines"][0]["id"], "bank-two-step");
        assert_eq!(v["lines"][0]["status"], "to-do");
        assert_eq!(v["lines"][0]["answer"], "no");
        assert_eq!(v["lines"][1]["answer"], "not-sure");
        assert!(v["lines"][2].get("answer").is_none());
        assert_eq!(v["lines"][1]["id"], "carrier-pin");
        let empty = report_json("").unwrap();
        assert!(empty.contains("\"unanswered\":7"));
        let items: serde_json::Value = serde_json::from_str(&items_json()).unwrap();
        assert_eq!(items.as_array().unwrap().len(), ITEMS.len());
    }

    #[test]
    fn report_has_no_free_text_from_the_member() {
        // The member's input is only yes, no or not sure per fixed id; nothing they type
        // can enter the report.
        let out = report_json(r#"{"format":1,"answers":{"email-recovery":"yes"}}"#).unwrap();
        for i in ITEMS {
            assert!(out.contains(i.id));
        }
        assert!(!out.contains("maybe"));
    }
}
