//! Steps S2 (who it claims to be), S3 (who it can be proven to be) and S4 (the
//! impersonation delta between the two).

use crate::item::{has_phrase, link_hosts, phone_numbers, words, Channel, Communication, Stir};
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
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Claim {
    pub institution: String,
    pub basis: Vec<ClaimBasis>,
}

/// S2. Prefers the longest name match, so "Harbor Financial Card" beats "Harbor".
pub fn asserted_identity(reg: &Registry, c: &Communication) -> Option<Claim> {
    let text_words = words(&c.text());
    let hosts = link_hosts(&c.body);
    let host_words: Vec<Vec<String>> = hosts.iter().map(|h| words(&h.replace(['.', '-'], " "))).collect();

    let mut best: Option<(usize, Claim)> = None;
    for inst in reg.institutions() {
        let mut basis = Vec::new();
        let mut longest = 0;
        for name in std::iter::once(&inst.name).chain(inst.aliases.iter()) {
            let n = words(name).len();
            if has_phrase(&text_words, name) {
                longest = longest.max(n);
                if !basis.contains(&ClaimBasis::NameInText) {
                    basis.push(ClaimBasis::NameInText);
                }
            }
            let joined: String = words(name).concat();
            for (h, hw) in hosts.iter().zip(&host_words) {
                let owned = reg.owns_domain(&inst.id, h);
                if !owned && (has_phrase(hw, name) || hw.iter().any(|w| w.contains(&joined) && joined.len() >= 5)) {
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
        }
        if let Some(d) = c.from_domain() {
            if reg.owns_domain(&inst.id, &d) {
                basis.push(ClaimBasis::SenderDomain);
                longest = longest.max(100);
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
                proofs.push(Proof { institution: p.body.institution.clone(), kind: ProofKind::SenderPass });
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
    if c.evidence.stir == Some(Stir::A) && c.from_is_number() {
        if let Some(i) = reg.by_number(&c.from) {
            proofs.push(Proof { institution: i.id.clone(), kind: ProofKind::StirA });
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
    if c.from_is_number() && !reg.owns_number(id, &c.from) {
        x.push(Contradiction::SenderNumberNotTheirs);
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
    if c.channel != Channel::Call && phone_numbers(&c.body).iter().any(|n| !reg.owns_number(id, n)) {
        x.push(Contradiction::CallbackNotTheirs);
    }
    if beacon_denied {
        x.push(Contradiction::BeaconDenied);
    }
    let proven = proofs.iter().any(|p| p.institution == id);
    let mut cautions = Vec::new();
    if proven {
        // A proof of origin outranks where the message was routed from: institutions send
        // through mail providers and texting platforms. Only signals that contradict the
        // proof itself stay hard.
        let soft = [
            Contradiction::LinkNotTheirs,
            Contradiction::CallbackNotTheirs,
            Contradiction::SenderDomainNotTheirs,
            Contradiction::SenderNumberNotTheirs,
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
