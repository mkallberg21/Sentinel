//! The Trusted Sender Pass (step S3, strongest proof of origin).
//!
//! An institution attaches a pass to an email, an in-app message or a rich text message.
//! The pass names the institution and the key that signed it, and is bound to:
//! * a short time epoch, so it cannot be replayed later;
//! * a recipient commitment, so a pass made for one customer cannot be shown to another;
//! * a random nonce, so the same pass is accepted once per device.
//!
//! This build signs passes with P-256 (small enough for a header). The zero-knowledge
//! form described in the design (proving "a registered institution sent this" without
//! naming it) is planned for milestone 5 on the Project ROBZ proof engine.

use crate::registry::Registry;
use crate::sig::{self, KeyPair};
use crate::Reason;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

pub const FORMAT: u32 = 1;
/// An agent pass: signed by one of the institution's listed agents (docs/AGENT-CONTACT.md).
/// Apps from before agent contact refuse it as `malformed`, so it is never shown as verified
/// on them.
pub const FORMAT_AGENT: u32 = 2;
/// Length of a pass epoch. A pass is valid in its own epoch and the next one, which
/// allows for clock skew and delivery delay without a long replay window.
pub const EPOCH_SECS: u64 = 600;

pub fn epoch_of(t: u64) -> u64 {
    t / EPOCH_SECS
}

/// What the device and the institution both know about the recipient.
#[derive(Clone, Debug)]
pub enum RecipientBinding<'a> {
    /// The pairwise secret set up when the customer enrolled with the institution.
    Enrolled(&'a [u8]),
    /// The address the message was sent to (an email address or phone number), for
    /// customers who have not enrolled.
    Address(&'a str),
}

/// Recipient commitment carried in the pass.
pub fn recipient_commitment(institution: &str, b: &RecipientBinding) -> String {
    match b {
        RecipientBinding::Enrolled(k) => {
            hex::encode(crate::hmac256(k, &[b"sentinel-recipient/v1", b"enrolled", institution.as_bytes()]))
        }
        RecipientBinding::Address(a) => {
            let a = a.trim().to_ascii_lowercase();
            hex::encode(crate::hmac256(b"sentinel-recipient/v1", &[b"address", institution.as_bytes(), a.as_bytes()]))
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PassBody {
    pub format: u32,
    pub institution: String,
    pub key_id: String,
    pub epoch: u64,
    pub recipient: String,
    /// The channel the pass is for: "email", "sms", "app", "call".
    pub channel: String,
    pub nonce: String,
    /// The agent that sent it (format 2 only). Absent from the signed form of format 1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SenderPass {
    pub body: PassBody,
    pub sig: String,
}

fn message(b: &PassBody) -> String {
    format!("sentinel-pass/v1|{}", crate::canon(b))
}

impl SenderPass {
    pub fn issue(key: &KeyPair, institution: &str, recipient: &RecipientBinding, channel: &str, now: u64) -> Self {
        Self::try_issue(key, institution, recipient, channel, now).expect("a key in memory always signs")
    }

    /// [`Self::issue`] with any signer, including a key in an HSM; fails only if it does.
    pub fn try_issue(
        key: &dyn crate::sig::KeySigner,
        institution: &str,
        recipient: &RecipientBinding,
        channel: &str,
        now: u64,
    ) -> Result<Self, String> {
        Self::try_issue_as(key, institution, None, recipient, channel, now)
    }

    fn try_issue_as(
        key: &dyn crate::sig::KeySigner,
        institution: &str,
        agent: Option<&str>,
        recipient: &RecipientBinding,
        channel: &str,
        now: u64,
    ) -> Result<Self, String> {
        let mut n = [0u8; 16];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut n);
        let body = PassBody {
            format: if agent.is_some() { FORMAT_AGENT } else { FORMAT },
            institution: institution.into(),
            key_id: key.key_id().to_string(),
            epoch: epoch_of(now),
            recipient: recipient_commitment(institution, recipient),
            channel: channel.into(),
            nonce: hex::encode(n),
            agent: agent.map(Into::into),
        };
        let sig = key.try_sign(message(&body).as_bytes())?;
        Ok(Self { body, sig })
    }

    /// A pass from one of the institution's agents, signed with that agent's key.
    pub fn issue_agent(
        key: &KeyPair,
        institution: &str,
        agent: &str,
        recipient: &RecipientBinding,
        channel: &str,
        now: u64,
    ) -> Self {
        Self::try_issue_agent(key, institution, agent, recipient, channel, now).expect("a key in memory always signs")
    }

    /// [`Self::issue_agent`] with any signer, including a key in an HSM; fails only if it does.
    pub fn try_issue_agent(
        key: &dyn crate::sig::KeySigner,
        institution: &str,
        agent: &str,
        recipient: &RecipientBinding,
        channel: &str,
        now: u64,
    ) -> Result<Self, String> {
        Self::try_issue_as(key, institution, Some(agent), recipient, channel, now)
    }

    /// Verify on the device. `bindings` are every way this device could be the recipient
    /// (its enrollment secret for the institution, its addresses). `seen` holds nonces
    /// already accepted in the current and previous epoch.
    pub fn verify(
        &self,
        registry: &Registry,
        bindings: &[RecipientBinding],
        channel: &str,
        now: u64,
        seen: &mut HashSet<String>,
    ) -> Result<(), Reason> {
        let b = &self.body;
        if !crate::canonical_hex(&b.nonce) || b.nonce.len() != 32 {
            return Err(Reason::Malformed);
        }
        let key = match (b.format, &b.agent) {
            (FORMAT, None) => registry.active_key(&b.institution, &b.key_id)?,
            (FORMAT_AGENT, Some(agent)) => {
                let a = registry.active_agent(&b.institution, agent, &b.key_id)?;
                if !a.channels.iter().any(|c| c == channel) {
                    return Err(Reason::WrongRecipient);
                }
                &a.key
            }
            _ => return Err(Reason::Malformed),
        };
        if !sig::verify(key, message(b), &self.sig) {
            return Err(Reason::BadSignature);
        }
        let e = epoch_of(now);
        if b.epoch > e {
            return Err(Reason::NotYetValid);
        }
        if b.epoch + 1 < e {
            return Err(Reason::Expired);
        }
        if b.channel != channel {
            return Err(Reason::WrongRecipient);
        }
        if !bindings.iter().any(|r| recipient_commitment(&b.institution, r) == b.recipient) {
            return Err(Reason::WrongRecipient);
        }
        if !seen.insert(b.nonce.clone()) {
            return Err(Reason::Replayed);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hybrid::HybridKeyPair;
    use crate::registry::{tests::sample, SignedRegistry};

    #[test]
    fn pass_is_bound_to_key_epoch_recipient_channel_and_nonce() {
        let root = HybridKeyPair::generate();
        let k = KeyPair::generate();
        let reg = SignedRegistry::sign(&root, sample(&k, 1)).verify(&root.public(), 2_000, None).unwrap();
        let secret = [7u8; 32];
        let me = [RecipientBinding::Enrolled(&secret), RecipientBinding::Address("pat@example.com")];
        let now = 3_000;
        let p = SenderPass::issue(&k, "harbor-financial", &RecipientBinding::Enrolled(&secret), "email", now);
        let mut seen = HashSet::new();
        assert_eq!(p.verify(&reg, &me, "email", now + 30, &mut seen), Ok(()));
        assert_eq!(p.verify(&reg, &me, "email", now + 30, &mut seen), Err(Reason::Replayed));

        let mut seen = HashSet::new();
        assert_eq!(p.verify(&reg, &me, "email", now + 3 * EPOCH_SECS, &mut seen), Err(Reason::Expired));
        assert_eq!(p.verify(&reg, &me, "sms", now, &mut seen), Err(Reason::WrongRecipient));
        let other = [8u8; 32];
        assert_eq!(
            p.verify(&reg, &[RecipientBinding::Enrolled(&other)], "email", now, &mut seen),
            Err(Reason::WrongRecipient)
        );
        // address binding, case-insensitive
        let q = SenderPass::issue(&k, "harbor-financial", &RecipientBinding::Address("Pat@Example.com"), "email", now);
        assert_eq!(q.verify(&reg, &me, "email", now, &mut seen), Ok(()));

        let mut t = p.clone();
        t.body.epoch += 1;
        assert_eq!(t.verify(&reg, &me, "email", now, &mut HashSet::new()), Err(Reason::BadSignature));
        let rogue = KeyPair::generate();
        let r = SenderPass::issue(&rogue, "harbor-financial", &RecipientBinding::Enrolled(&secret), "email", now);
        assert_eq!(r.verify(&reg, &me, "email", now, &mut HashSet::new()), Err(Reason::UnknownSigner));
    }

    #[test]
    fn a_revoked_key_is_refused() {
        let root = HybridKeyPair::generate();
        let k = KeyPair::generate();
        let mut body = sample(&k, 2);
        body.revoked.push(k.public.id.clone());
        let reg = SignedRegistry::sign(&root, body).verify(&root.public(), 2_000, None).unwrap();
        let p = SenderPass::issue(&k, "harbor-financial", &RecipientBinding::Address("a@b.c"), "email", 3_000);
        assert_eq!(
            p.verify(&reg, &[RecipientBinding::Address("a@b.c")], "email", 3_000, &mut HashSet::new()),
            Err(Reason::RevokedKey)
        );
    }
}
