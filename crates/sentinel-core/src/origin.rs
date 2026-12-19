//! Steps S2 (who it claims to be), S3 (who it can be proven to be) and S4 (the
//! impersonation delta between the two).

use crate::item::{
    has_phrase, has_phrase_in, link_hosts, phone_numbers, words, words_each, Channel, Communication, Stir, Words,
};
use sentinel_trust::pass::RecipientBinding;
use sentinel_trust::registry::{Institution, Registry};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

/// What made Sentinel decide the item claims an institution.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ClaimBasis {
    /// The institution's name or an alias appears in the display name, subject or body.
    NameInText,
    /// A link host contains the institution's name (for example a lookalike domain).
    NameInLink,
    /// The sender number or short code is one the institution uses.
    SenderNumber,
    /// The sender's email domain is one the institution uses.
    SenderDomain,
    /// A call shows the institution's published customer number (its safe route). Real
    /// institutions rarely list the numbers they call from, and scammers spoof this one.
    PublishedNumber,
    /// The email comes from a domain that is not the institution's but carries its name as
    /// a whole word ("summitcard-travel.example"), and the text names the institution too.
    /// Counted only together with [`ClaimBasis::NameInText`] (threat desk 2026-12-19).
    NameInSenderDomain,
}

/// The sender domain carries one of the institution's names as whole words, or the name
/// written together as one whole word of at least five letters. Never a substring: a
/// domain word that merely contains a name ("purchase" holds "chase") does not count.
fn name_in_sender_domain(domain: &str, names: impl Iterator<Item = impl AsRef<str>>) -> bool {
    let dw = words(domain);
    let all = 0..dw.len();
    names.into_iter().any(|name| {
        let name = name.as_ref();
        let joined: String = words(name).concat();
        has_phrase_in(&dw, all.clone(), name)
            || (joined.len() >= 5 && all.clone().any(|i| dw.get(i).is_some_and(|w| w == joined)))
    })
}

/// The number is the institution's published customer number (the registry safe route),
/// compared on the last ten digits.
pub fn published_number(reg: &Registry, id: &str, number: &str) -> bool {
    let digits = |n: &str| n.chars().filter(|c| c.is_ascii_digit()).collect::<String>();
    let Some(route) = reg.get(id).map(|i| digits(&i.safe_route.phone)) else { return false };
    let n = digits(number);
    route.len() >= 10 && n.len() >= 10 && n[n.len() - 10..] == route[route.len() - 10..]
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Claim {
    pub institution: String,
    pub basis: Vec<ClaimBasis>,
}

/// Words that put a one-word name like "Chase" or "Discover" in a banking context.
const MONEY_CUES: &[&str] = &[
    "account",
    "accounts",
    "card",
    "bank",
    "banking",
    "debit",
    "credit",
    "payment",
    "payments",
    "transfer",
    "zelle",
    "wire",
    "fraud",
    "login",
    "sign",
    "verify",
    "statement",
    "balance",
    "deposit",
    "overdraft",
    "member",
    "transaction",
    "charge",
    "refund",
    "locked",
    "suspended",
    "loan",
    "mortgage",
    "routing",
    "atm",
    "alert",
    "security",
];

/// A name in the text. Several words or an acronym: as a phrase in any case. One ordinary
/// word ("Chase", "Discover"): written with its capital or all in capitals ("CHASE"), and
/// either used as a sender prefix ("Chase:") or in a text about money, so "we will chase up
/// the delivery" or "Discover our new menu" are not claims to be the bank.
///
/// Two spellings scam texts use to dodge filters also count: a name of several words run
/// together ("WellsFargo", "WELLSFARGO0", "NavyFederal^gb9f"), at the start of a word, and an
/// acronym written with dots or spaces ("I.R.S", "U.S.P.S").
fn name_in_text(parts: &[&str], text_words: &Words, name: &str) -> bool {
    if !has_phrase(text_words, name) {
        return written_together(text_words, name) || spelled_out(text_words, name);
    }
    let n = words(name);
    let acronym = name.len() <= 5 && name.chars().all(|c| c.is_ascii_uppercase());
    if n.len() > 1 || acronym {
        return true;
    }
    let tokens =
        || parts.iter().flat_map(|p| p.split(|c: char| !c.is_alphanumeric() && c != ':')).filter(|t| !t.is_empty());
    let capitals = name.chars().any(|c| c.is_lowercase());
    let exact = |t: &str| {
        let t = t.trim_end_matches(':');
        t == name
            || (capitals
                && t.len() == name.len()
                && t.chars().all(|c| !c.is_lowercase())
                && t.eq_ignore_ascii_case(name))
    };
    if !tokens().any(exact) {
        return false;
    }
    tokens().any(|t| exact(t) && t.ends_with(':')) || text_words.iter().any(|w| MONEY_CUES.contains(&w))
}

/// Shortest run-together name that counts ("wellsfargo"), so short pairs cannot match by chance.
const MIN_JOINED: usize = 8;

/// A name of two or more words written as one word, at the start of a word of the text.
fn written_together(text_words: &Words, name: &str) -> bool {
    let nw = words(name);
    if nw.len() < 2 {
        return false;
    }
    let joined: String = nw.concat();
    joined.len() >= MIN_JOINED && text_words.iter().any(|w| w.starts_with(joined.as_str()))
}

/// An acronym of three to five letters written one letter at a time ("I.R.S", "U S P S").
fn spelled_out(text_words: &Words, name: &str) -> bool {
    let letters = name.len();
    if !(3..=5).contains(&letters) || !name.chars().all(|c| c.is_ascii_uppercase()) || letters > text_words.len() {
        return false;
    }
    let want = name.as_bytes();
    (0..=text_words.len() - letters).any(|s| {
        (0..letters).all(|k| {
            text_words.get(s + k).is_some_and(|w| w.len() == 1 && w.as_bytes()[0] == want[k].to_ascii_lowercase())
        })
    })
}

/// Words that, just before a name, mean the writer is using the institution rather than
/// speaking as it: "pay me back on Cash App", "sent it by USPS", "paid via Zelle".
const USING: &[&str] = &["on", "via", "through", "using", "with", "by", "thru"];

/// True when the claim rests only on the name in the text, there is no link or number, and
/// every place the name appears follows a word such as "on", "via" or "by". Such a text
/// names a service it uses; it is not a claim to be that institution. A scam written that
/// way ("send $50 via Cash App to get your prize") still faces the stage and model checks.
pub fn named_as_a_service(reg: &Registry, claim: &Claim, c: &Communication) -> bool {
    if !claim.basis.iter().all(|b| *b == ClaimBasis::NameInText)
        || !link_hosts(&c.body).is_empty()
        || !phone_numbers(&c.body).is_empty()
    {
        return false;
    }
    let Some(inst) = reg.institutions().iter().find(|i| i.id == claim.institution) else { return false };
    let ws = c.words();
    let mut found = false;
    for name in std::iter::once(&inst.name).chain(inst.aliases.iter()) {
        let nw = words(name);
        let n = nw.len();
        if n == 0 || n > ws.len() {
            continue;
        }
        for s in 0..=ws.len() - n {
            if (0..n).all(|k| ws.get(s + k) == nw.get(k)) {
                found = true;
                let before = s.checked_sub(1).and_then(|p| ws.get(p));
                if !before.is_some_and(|w| USING.contains(&w)) {
                    return false;
                }
            }
        }
    }
    found
}

/// S2. Prefers the longest name match, so "Harbor Financial Card" beats "Harbor".
pub fn asserted_identity(reg: &Registry, c: &Communication) -> Option<Claim> {
    let parts = c.parts();
    let text_words = c.words();
    let hosts = link_hosts(&c.body);
    // dots and hyphens already separate words
    let (host_words, host_ranges) = words_each(&hosts);

    let mut best: Option<(usize, Claim)> = None;
    for inst in reg.institutions() {
        let mut basis = Vec::new();
        let mut longest = 0;
        for name in std::iter::once(&inst.name).chain(inst.aliases.iter()) {
            let n = words(name).len();
            if name_in_text(&parts, &text_words, name) {
                longest = longest.max(n);
                if !basis.contains(&ClaimBasis::NameInText) {
                    basis.push(ClaimBasis::NameInText);
                }
            }
            let joined: String = words(name).concat();
            for (h, r) in hosts.iter().zip(&host_ranges) {
                let owned = reg.owns_domain(&inst.id, h);
                let in_host = || {
                    has_phrase_in(&host_words, r.clone(), name)
                        || (joined.len() >= 5
                            && r.clone().any(|i| host_words.get(i).is_some_and(|w| w.contains(&joined))))
                };
                if !owned && in_host() {
                    longest = longest.max(n);
                    if !basis.contains(&ClaimBasis::NameInLink) {
                        basis.push(ClaimBasis::NameInLink);
                    }
                }
            }
        }
        if c.from_is_number() && reg.owns_number(&inst.id, &c.from) {
            basis.push(ClaimBasis::SenderNumber);
            longest = longest.max(100);
        } else if c.channel == crate::item::Channel::Call
            && c.from_is_number()
            && published_number(reg, &inst.id, &c.from)
        {
            basis.push(ClaimBasis::PublishedNumber);
            longest = longest.max(100);
        }
        if let Some(d) = c.from_domain() {
            if reg.owns_domain(&inst.id, &d) {
                basis.push(ClaimBasis::SenderDomain);
                longest = longest.max(100);
            } else if basis.contains(&ClaimBasis::NameInText)
                && name_in_sender_domain(&d, std::iter::once(&inst.name).chain(inst.aliases.iter()))
            {
                // a lookalike sender domain plus the name in the text is a claim, never a
                // mention: travel-breach follow-ups asked for a card's security code with
                // no link and no number (threat desk 2026-12-19)
                basis.push(ClaimBasis::NameInSenderDomain);
            }
        }
        if !basis.is_empty() && best.as_ref().is_none_or(|(l, _)| longest > *l) {
            best = Some((longest, Claim { institution: inst.id.clone(), basis }));
        }
    }
    best.map(|(_, c)| c)
}

/// Kinds of cryptographic proof of origin, strongest first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProofKind {
    SenderPass,
    /// A Sender Pass from one of the institution's listed agents (docs/AGENT-CONTACT.md).
    AgentPass,
    ContactBeacon,
    DkimAligned,
    StirA,
    RegisteredShortCode,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Proof {
    pub institution: String,
    pub kind: ProofKind,
}

/// S3. Every proof found, strongest first. `pass_seen` holds Sender Pass nonces already
/// accepted; the accepted nonce is returned so the caller can record it.
pub fn proven_identity(
    reg: &Registry,
    c: &Communication,
    enrolled: &dyn Fn(&str) -> Option<[u8; 32]>,
    now: u64,
    pass_seen: &HashSet<String>,
) -> (Vec<Proof>, Option<String>, Option<sentinel_trust::Reason>) {
    let mut proofs = Vec::new();
    let mut nonce = None;
    let mut pass_refusal = None;
    if let Some(p) = &c.evidence.sender_pass {
        let secret = enrolled(&p.body.institution);
        let mut bindings = vec![RecipientBinding::Address(&c.to)];
        if let Some(s) = &secret {
            bindings.push(RecipientBinding::Enrolled(s));
        }
        let mut seen = pass_seen.clone();
        match p.verify(reg, &bindings, c.channel.as_str(), now, &mut seen) {
            Ok(()) => {
                let kind = if p.body.agent.is_some() { ProofKind::AgentPass } else { ProofKind::SenderPass };
                proofs.push(Proof { institution: p.body.institution.clone(), kind });
                nonce = Some(p.body.nonce.clone());
            }
            Err(r) => pass_refusal = Some(r),
        }
    }
    if let (Some(d), Some(from)) = (&c.evidence.dkim_domain, c.from_domain()) {
        if c.evidence.dmarc_pass {
            if let (Some(a), Some(b)) = (reg.by_domain(d), reg.by_domain(&from)) {
                if a.id == b.id {
                    proofs.push(Proof { institution: a.id.clone(), kind: ProofKind::DkimAligned });
                }
            }
        }
    }
    // US short codes are provisioned by the carriers for one sender and cannot be
    // spoofed like long numbers; a text from a short code the registry lists for the
    // institution counts as proof of origin. (Weaker than a pass; ranked last.)
    if c.channel == crate::item::Channel::Sms {
        let digits: String = c.from.chars().filter(|x| x.is_ascii_digit()).collect();
        let shape_ok = (5..=6).contains(&digits.len()) && c.from.chars().all(|x| x.is_ascii_digit() || x == ' ');
        if shape_ok {
            if let Some(i) = reg.institutions().iter().find(|i| i.short_codes.contains(&digits)) {
                proofs.push(Proof { institution: i.id.clone(), kind: ProofKind::RegisteredShortCode });
            }
        }
    }
    // STIR/SHAKEN A: the carrier attests the caller may use this number, so a call on a
    // number the institution lists, or on its published customer number, is from it.
    if c.evidence.stir == Some(Stir::A) && c.from_is_number() {
        let owner = reg.by_number(&c.from).map(|i| i.id.clone()).or_else(|| {
            if c.channel != crate::item::Channel::Call {
                return None;
            }
            reg.institutions().iter().find(|i| published_number(reg, &i.id, &c.from)).map(|i| i.id.clone())
        });
        if let Some(id) = owner {
            proofs.push(Proof { institution: id, kind: ProofKind::StirA });
        }
    }
    proofs.sort_by_key(|p| p.kind);
    (proofs, nonce, pass_refusal)
}

/// S4 tiers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Tier {
    /// No institution is claimed.
    NoClaim,
    /// The claim is backed by proof.
    Proven,
    /// An institution is claimed and nothing proves it, but nothing contradicts it either.
    Unproven,
    /// Something about the item contradicts the claimed institution.
    Contradicted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Contradiction {
    /// Sent from a number the institution does not use.
    SenderNumberNotTheirs,
    /// Sent from an email domain the institution does not use.
    SenderDomainNotTheirs,
    /// A link in the item goes to a domain the institution does not use.
    LinkNotTheirs,
    /// A number to call back is not one the institution uses.
    CallbackNotTheirs,
    /// Cryptographic proof shows a different sender.
    ProvenSomeoneElse,
    /// The institution's contact beacon says it did not make this contact.
    BeaconDenied,
    /// A Sender Pass was attached and failed verification.
    PassRefused,
    /// Sent "from" the institution's own email domain, and DMARC for that domain failed:
    /// the domain's published policy says the institution did not send it (spoofed).
    OwnDomainFailedDmarc,
    /// A call shows the institution's own number and the carrier's STIR/SHAKEN check of
    /// that caller ID failed: the phone network says the number was spoofed.
    CarrierSaysSpoofed,
    /// Presents itself as the institution's automated assistant and asks for something,
    /// with no proof that it is one (docs/AGENT-CONTACT.md).
    UnprovenAgentClaim,
    /// A proven agent of the institution asks for something its signed scope does not
    /// allow (for example a one-time code): hard even though the agent is proven.
    AgentOutOfScope,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Delta {
    pub tier: Tier,
    pub contradictions: Vec<Contradiction>,
    /// Signals that would contradict an unproven claim but are kept as notes when the
    /// sender is proven (a real bank email may come through a mail provider and link
    /// through a click-tracking domain).
    pub cautions: Vec<Contradiction>,
}

pub fn delta(
    reg: &Registry,
    c: &Communication,
    claim: Option<&Claim>,
    proofs: &[Proof],
    beacon_denied: bool,
    pass_refused: bool,
) -> Delta {
    let Some(claim) = claim else {
        return Delta { tier: Tier::NoClaim, contradictions: vec![], cautions: vec![] };
    };
    let id = claim.institution.as_str();
    let mut x = Vec::new();
    if pass_refused {
        x.push(Contradiction::PassRefused);
    }
    if proofs.iter().any(|p| p.institution != id) {
        x.push(Contradiction::ProvenSomeoneElse);
    }
    // An institution that has not listed the numbers it sends from (most have not yet)
    // cannot be contradicted by the sender number, and a number in the text that is its
    // published customer number is its own. Unlisted numbers then count as cautions.
    let inst = reg.get(id);
    let lists_numbers = inst.is_some_and(|i| !i.numbers.is_empty() || !i.short_codes.is_empty());
    let digits = |n: &str| n.chars().filter(|c| c.is_ascii_digit()).collect::<String>();
    let route = inst.map(|i| digits(&i.safe_route.phone)).unwrap_or_default();
    let theirs = |n: &str| {
        reg.owns_number(id, n) || (!route.is_empty() && digits(n).ends_with(&route[route.len().saturating_sub(10)..]))
    };
    let mut unlisted = Vec::new();
    let published = c.channel == Channel::Call && c.from_is_number() && published_number(reg, id, &c.from);
    if c.from_is_number() && !reg.owns_number(id, &c.from) && !published {
        if lists_numbers {
            x.push(Contradiction::SenderNumberNotTheirs);
        } else {
            unlisted.push(Contradiction::SenderNumberNotTheirs);
        }
    }
    if let Some(d) = c.from_domain() {
        if !reg.owns_domain(id, &d) {
            x.push(Contradiction::SenderDomainNotTheirs);
        } else if c.evidence.dmarc_fail {
            x.push(Contradiction::OwnDomainFailedDmarc);
        }
    }
    if link_hosts(&c.body).iter().any(|h| !reg.owns_domain(id, h)) {
        x.push(Contradiction::LinkNotTheirs);
    }
    if c.channel != Channel::Call && phone_numbers(&c.body).iter().any(|n| !theirs(n)) {
        // a number to call back that is not its published customer number is the classic
        // impersonation move, listed sending numbers or not
        x.push(Contradiction::CallbackNotTheirs);
    }
    if beacon_denied {
        x.push(Contradiction::BeaconDenied);
    }
    if c.channel == Channel::Call
        && c.evidence.stir_failed
        && c.from_is_number()
        && (published || reg.owns_number(id, &c.from))
    {
        x.push(Contradiction::CarrierSaysSpoofed);
    }
    let proven = proofs.iter().any(|p| p.institution == id);
    let mut cautions = unlisted;
    if proven {
        // A proof of origin outranks where the message was routed from: institutions send
        // through mail providers and texting platforms. Only signals that contradict the
        // proof itself stay hard.
        let soft = [
            Contradiction::LinkNotTheirs,
            Contradiction::CallbackNotTheirs,
            Contradiction::SenderDomainNotTheirs,
            Contradiction::SenderNumberNotTheirs,
            // a beacon or pass outranks one failed carrier check (carriers mis-sign some
            // legitimate traffic); kept visible as a caution
            Contradiction::CarrierSaysSpoofed,
        ];
        cautions = x.iter().copied().filter(|c| soft.contains(c)).collect();
        x.retain(|c| !soft.contains(c));
    }
    let tier = if !x.is_empty() {
        Tier::Contradicted
    } else if proven {
        Tier::Proven
    } else {
        Tier::Unproven
    };
    Delta { tier, contradictions: x, cautions }
}

/// Registry entry for an institution id (for safe routes and names).
pub fn institution<'a>(reg: &'a Registry, id: &str) -> Option<&'a Institution> {
    reg.get(id)
}
