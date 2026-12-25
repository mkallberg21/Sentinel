//! Staff contacts checked against company directories (workforce edition,
//! docs/workforce/PHASE1-PLAN.md W2).
//!
//! A message or call that comes from, or claims to be, a contact in a company directory
//! (`sentinel_trust::directory`) gets one of three answers:
//!
//! - **Verified**: it comes from the entry's own number with the carrier's full attestation
//!   (STIR/SHAKEN A), or from the entry's own address with DKIM for that address's domain and
//!   DMARC passing; and it asks for nothing outside the entry's signed scope.
//! - **Not confirmed**: a directory contact is involved and nothing proves it, or it asks
//!   for a bank-detail change (always verified by calling the directory number, because a
//!   vendor's real mailbox is what attackers take over).
//! - **Contradicted**: it claims a directory contact it does not come from **and** asks for
//!   something or presses for time; or a contact asks for something its entry does not allow.
//!
//! People's names are ordinary words, so a name alone never contradicts (finding F-7's
//! lesson): a claim needs an ask or pressure. Fixed phrase lists, no model. Runs inside the
//! erasure gate with the rest of the engine and allocates no joined copy of the text.

use crate::item::{has_phrase, Channel, Communication, Stir, Words};
use crate::stage::{self, Stage};
use sentinel_trust::directory::{Ask, Directory, Match};
use sentinel_trust::registry::{normalize_domain, SafeRoute};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StaffTier {
    Verified,
    NotConfirmed,
    Contradicted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StaffReason {
    /// Claims a directory contact and comes from a number or address that is not theirs.
    NotFromThem,
    /// Comes from a directory contact's number or address without proof (spoofable).
    Unproven,
    /// Asks for something the contact's signed entry does not allow.
    AskOutOfScope,
    /// Asks to change bank details: verify by calling the directory number.
    BankDetailChange,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaffCheck {
    /// `<tenant>/<entry>`.
    pub entry: String,
    /// "Harbor CU IT Help Desk".
    pub who: String,
    pub tier: StaffTier,
    pub reasons: Vec<StaffReason>,
    pub asks: Vec<Ask>,
    /// Reach the contact through the directory, never through details in the message.
    pub safe_route: SafeRoute,
}

impl StaffCheck {
    /// The line staff see. Names no number, address or link from the message.
    pub fn headline(&self) -> String {
        match self.tier {
            StaffTier::Verified => format!("Verified: {}", self.who),
            StaffTier::NotConfirmed => format!("NOT CONFIRMED: not proven to be {}", self.who),
            StaffTier::Contradicted => format!("Warning: this is not {}", self.who),
        }
    }
}

const ADVICE: &[&str] =
    &["will never ask", "never ask you", "never asks", "do not share", "don t share", "never share", "never give"];

const ASKS: &[(Ask, &[&str])] = &[
    (
        Ask::Code,
        &[
            "verification code",
            "security code",
            "one time code",
            "mfa code",
            "authentication code",
            "authenticator code",
            "code we sent",
            "code we just sent",
            "code you received",
            "read me the code",
            "passcode",
            "approve the prompt",
            "approve the push",
        ],
    ),
    (
        Ask::Password,
        &[
            "your password",
            "password reset",
            "confirm your password",
            "login credentials",
            "sign in details",
            "username and password",
        ],
    ),
    (
        Ask::Payment,
        &[
            "wire transfer",
            "wire the",
            "send a wire",
            "gift card",
            "gift cards",
            "send money",
            "make a payment",
            "process a payment",
            "process this payment",
            "urgent payment",
            "transfer the funds",
            "bitcoin",
        ],
    ),
    (
        Ask::RemoteAccess,
        &[
            "anydesk",
            "teamviewer",
            "quick assist",
            "remote access",
            "remote session",
            "share your screen",
            "screen share",
            "install this tool",
            "install the tool",
            "install this app",
        ],
    ),
    (Ask::CardNumber, &["card number", "cvv", "expiration date"]),
    (Ask::PersonalId, &["social security number", "ssn", "date of birth", "driver s license"]),
    (
        Ask::BankDetailChange,
        &[
            "bank details",
            "banking details",
            "bank account details",
            "new bank account",
            "new account number",
            "updated banking",
            "updated bank",
            "change of bank",
            "routing number",
            "remittance details",
            "remittance information",
            "update our bank",
            "payment details have changed",
        ],
    ),
];

/// What the item asks for, by fixed phrase lists. Advice ("we will never ask for your
/// password") is not an ask.
pub fn asks(ws: &Words) -> Vec<Ask> {
    if ADVICE.iter().any(|p| has_phrase(ws, p)) {
        return vec![];
    }
    let mut out: Vec<Ask> =
        ASKS.iter().filter(|(_, ps)| ps.iter().any(|p| has_phrase(ws, p))).map(|(a, _)| *a).collect();
    out.sort();
    out.dedup();
    out
}

fn claimed<'a>(dirs: &'a [Directory], ws: &Words) -> Option<Match<'a>> {
    dirs.iter().find_map(|d| {
        d.entries()
            .iter()
            .find(|e| std::iter::once(&e.name).chain(&e.aliases).any(|n| has_phrase(ws, n)))
            .and_then(|e| d.get(&e.id))
    })
}

fn sender<'a>(dirs: &'a [Directory], c: &Communication) -> Option<Match<'a>> {
    if c.from_is_number() {
        dirs.iter().find_map(|d| d.by_number(&c.from))
    } else if c.from.contains('@') {
        let addr = c.from.trim().trim_start_matches('<').trim_end_matches('>');
        dirs.iter().find_map(|d| d.by_address(addr))
    } else {
        None
    }
}

/// Proof that the item really comes from the matched sender.
fn proven(c: &Communication) -> bool {
    match c.channel {
        Channel::Call | Channel::Sms => c.evidence.stir == Some(Stir::A) && !c.evidence.stir_failed,
        _ => match (&c.evidence.dkim_domain, c.from_domain()) {
            (Some(d), Some(from)) => {
                c.evidence.dmarc_pass && !c.evidence.dmarc_fail && normalize_domain(d) == normalize_domain(&from)
            }
            _ => false,
        },
    }
}

/// The directory answer for an item, or `None` when no directory contact is involved.
pub fn check(dirs: &[Directory], c: &Communication) -> Option<StaffCheck> {
    if dirs.is_empty() {
        return None;
    }
    let ws = c.words();
    let asked = asks(&ws);
    let pressing = !asked.is_empty() || stage::stages(c) & Stage::Pressure.bit() != 0;
    let from = sender(dirs, c);
    let claim = claimed(dirs, &ws);
    let make = |m: Match<'_>, tier: StaffTier, mut reasons: Vec<StaffReason>| {
        let mut tier = tier;
        if asked.contains(&Ask::BankDetailChange) {
            reasons.push(StaffReason::BankDetailChange);
            if tier == StaffTier::Verified {
                tier = StaffTier::NotConfirmed;
            }
        }
        reasons.sort();
        reasons.dedup();
        StaffCheck {
            entry: m.id(),
            who: m.headline(),
            tier,
            reasons,
            asks: asked.clone(),
            safe_route: m.entry.safe_route.clone(),
        }
    };
    // claims someone it does not come from
    if let Some(cl) = claim.filter(|cl| from.is_none_or(|f| f.id() != cl.id())) {
        return Some(if pressing {
            make(cl, StaffTier::Contradicted, vec![StaffReason::NotFromThem])
        } else {
            make(cl, StaffTier::NotConfirmed, vec![StaffReason::Unproven])
        });
    }
    let m = from?;
    let out_of_scope = asked.iter().any(|a| *a != Ask::BankDetailChange && !m.entry.may_ask.contains(a));
    Some(if out_of_scope {
        make(m, StaffTier::Contradicted, vec![StaffReason::AskOutOfScope])
    } else if proven(c) {
        make(m, StaffTier::Verified, vec![])
    } else {
        make(m, StaffTier::NotConfirmed, vec![StaffReason::Unproven])
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::item::Evidence;
    use sentinel_trust::directory::{DirectoryBody, DirectoryPin, Entry, Policy, Role, SignedDirectory, FORMAT};
    use sentinel_trust::hybrid::HybridKeyPair;

    fn route() -> SafeRoute {
        SafeRoute { phone: "+1 555 0100".into(), url: "https://intranet.acme.example/help".into() }
    }

    fn entry(id: &str, name: &str, role: Role) -> Entry {
        Entry {
            id: id.into(),
            name: name.into(),
            aliases: vec![],
            role,
            numbers: vec![],
            addresses: vec![],
            domains: vec![],
            keys: vec![],
            safe_route: route(),
            may_ask: vec![],
        }
    }

    fn dirs() -> Vec<Directory> {
        let f = crate::demo::fixture(crate::demo::T0);
        let public = f.registry.verify(&f.root.public(), crate::demo::T0, None).unwrap();
        let mut help = entry("it-help-desk", "IT Help Desk", Role::HelpDesk);
        help.aliases = vec!["IT Service Desk".into()];
        help.numbers = vec!["+1 555 0100".into()];
        help.addresses = vec!["helpdesk@acme.example".into()];
        help.may_ask = vec![Ask::RemoteAccess];
        let mut cfo = entry("jane-doe", "Jane Doe", Role::Executive);
        cfo.aliases = vec!["CFO".into()];
        cfo.addresses = vec!["jane.doe@acme.example".into()];
        cfo.may_ask = vec![Ask::Payment];
        let mut vendor = entry("northwind", "Northwind Supplies", Role::Vendor);
        vendor.aliases = vec!["Northwind".into()];
        vendor.domains = vec!["northwind.example".into()];
        let body = DirectoryBody {
            format: FORMAT,
            tenant: "acme".into(),
            company: "Acme".into(),
            serial: 1,
            issued_at: crate::demo::T0 - 10,
            expires_at: crate::demo::T0 + 86_400,
            entries: vec![help, cfo, vendor],
            revoked: vec![],
            emergency_keys: vec![],
            policy: Policy::default(),
        };
        let k = HybridKeyPair::generate();
        let pin = DirectoryPin { tenant: "acme".into(), key: k.public(), institution: None };
        vec![SignedDirectory::sign(&k, body).verify(&pin, &public, crate::demo::T0, None).unwrap()]
    }

    fn item(channel: Channel, from: &str, body: &str, evidence: Evidence) -> Communication {
        Communication {
            channel,
            from: from.into(),
            to: String::new(),
            display_name: String::new(),
            subject: String::new(),
            body: body.into(),
            evidence,
        }
    }

    fn stir_a() -> Evidence {
        Evidence { stir: Some(Stir::A), ..Default::default() }
    }

    fn dkim(d: &str) -> Evidence {
        Evidence { dkim_domain: Some(d.into()), dmarc_pass: true, ..Default::default() }
    }

    fn tier(c: &Communication) -> Option<(StaffTier, Vec<StaffReason>)> {
        check(&dirs(), c).map(|s| (s.tier, s.reasons))
    }

    #[test]
    fn the_real_help_desk_is_verified_and_a_spoof_is_not() {
        let d = dirs();
        let real = item(Channel::Call, "+1 555 0100", "", stir_a());
        let s = check(&d, &real).unwrap();
        assert_eq!((s.tier, s.headline()), (StaffTier::Verified, "Verified: Acme IT Help Desk".to_string()));
        assert_eq!(s.entry, "acme/it-help-desk");
        // the same number without the carrier's full attestation can be spoofed
        let no_stir = item(Channel::Call, "+1 555 0100", "", Evidence::default());
        assert_eq!(tier(&no_stir), Some((StaffTier::NotConfirmed, vec![StaffReason::Unproven])));
        let failed = item(
            Channel::Call,
            "+1 555 0100",
            "",
            Evidence { stir: Some(Stir::A), stir_failed: true, ..Default::default() },
        );
        assert_eq!(tier(&failed).unwrap().0, StaffTier::NotConfirmed);
        // the help desk may ask for remote access (signed scope), not for a code
        let remote = item(Channel::Call, "+1 555 0100", "We need a remote session to fix this", stir_a());
        assert_eq!(tier(&remote).unwrap().0, StaffTier::Verified);
        let code = item(Channel::Sms, "+1 555 0100", "IT here: read me the code you received", stir_a());
        assert_eq!(tier(&code), Some((StaffTier::Contradicted, vec![StaffReason::AskOutOfScope])));
    }

    #[test]
    fn a_fake_help_desk_or_executive_with_an_ask_is_contradicted() {
        let fake = item(
            Channel::Sms,
            "+1 555 0199",
            "This is the IT Service Desk. Install this tool: AnyDesk",
            Evidence::default(),
        );
        let s = check(&dirs(), &fake).unwrap();
        assert_eq!((s.tier, s.reasons.clone()), (StaffTier::Contradicted, vec![StaffReason::NotFromThem]));
        assert_eq!(s.headline(), "Warning: this is not Acme IT Help Desk");
        assert_eq!(s.safe_route.phone, "+1 555 0100", "the way to reach the real help desk comes from the directory");
        assert!(!s.headline().contains("0199"));
        let gift = item(
            Channel::Email,
            "jane.doe.cfo@freemail.example",
            "Jane Doe here, I need gift cards for a client today",
            Evidence::default(),
        );
        assert_eq!(tier(&gift), Some((StaffTier::Contradicted, vec![StaffReason::NotFromThem])));
        let urgent = item(
            Channel::Email,
            "ceo-office@acme-corp.example",
            "From the CFO: this is urgent and must be done within 1 hour",
            Evidence::default(),
        );
        assert_eq!(tier(&urgent).unwrap().0, StaffTier::Contradicted);
        // Jane's real mailbox, proven, asking for a payment she may ask for
        let real =
            item(Channel::Email, "jane.doe@acme.example", "Please make a payment to the venue", dkim("acme.example"));
        assert_eq!(tier(&real).unwrap().0, StaffTier::Verified);
        // the same words from her address without DKIM for acme.example
        let spoof =
            item(Channel::Email, "jane.doe@acme.example", "Please make a payment to the venue", dkim("mailer.example"));
        assert_eq!(tier(&spoof), Some((StaffTier::NotConfirmed, vec![StaffReason::Unproven])));
    }

    #[test]
    fn names_alone_never_contradict() {
        // a mention without an ask: not confirmed, never a warning
        let mention = item(
            Channel::Email,
            "friend@mail.example",
            "Saw Jane Doe at the conference, she says hi",
            Evidence::default(),
        );
        assert_eq!(tier(&mention), Some((StaffTier::NotConfirmed, vec![StaffReason::Unproven])));
        // friend texts with common first names and ordinary words: no directory involvement
        for t in [
            "Jane, are you coming tonight?",
            "Doe, a deer, a female deer",
            "Can you help me desk shopping this weekend",
            "It is my turn to pay for dinner",
            "John and Jane said the party moved to 8",
            "Remember to call your mom",
            "the it crowd is on tonight",
            "Northern wind tonight, bring a coat",
            "We will never ask for your password. Have a great day",
            "I left my card at the desk",
        ] {
            let c = item(Channel::Sms, "+1 555 0123", t, Evidence::default());
            assert!(check(&dirs(), &c).is_none_or(|s| s.tier != StaffTier::Contradicted), "{t}");
        }
    }

    #[test]
    fn bank_detail_changes_always_go_through_the_directory() {
        // a lookalike vendor domain
        let fake = item(
            Channel::Email,
            "ar@northwind-supplies.example",
            "Northwind: our bank details have changed, please use the new account number",
            Evidence::default(),
        );
        let s = check(&dirs(), &fake).unwrap();
        assert_eq!(s.tier, StaffTier::Contradicted);
        assert_eq!(s.reasons, vec![StaffReason::NotFromThem, StaffReason::BankDetailChange]);
        // the vendor's real, authenticated mailbox asking the same: still not confirmed,
        // because a taken-over vendor mailbox is the usual way this fraud works
        let real = item(
            Channel::Email,
            "ar@billing.northwind.example",
            "Our bank details have changed",
            dkim("billing.northwind.example"),
        );
        let s = check(&dirs(), &real).unwrap();
        assert_eq!((s.tier, s.reasons), (StaffTier::NotConfirmed, vec![StaffReason::BankDetailChange]));
        // an ordinary invoice from the real vendor is verified
        let invoice = item(
            Channel::Email,
            "ar@northwind.example",
            "Invoice 4411 attached, due in 30 days",
            dkim("northwind.example"),
        );
        assert_eq!(tier(&invoice).unwrap().0, StaffTier::Verified);
    }

    #[test]
    fn asks_and_advice() {
        let a = |t: &str| asks(&crate::item::words(t));
        assert_eq!(a("Please read me the code we sent"), vec![Ask::Code]);
        assert_eq!(a("We will never ask for your password or code"), vec![]);
        assert_eq!(a("Install AnyDesk and send money"), vec![Ask::Payment, Ask::RemoteAccess]);
        assert_eq!(a("Your payment posted"), vec![]);
        assert_eq!(a("What is your SSN and date of birth"), vec![Ask::PersonalId]);
    }
}
