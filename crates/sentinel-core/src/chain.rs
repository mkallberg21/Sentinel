//! Step S6: the cross-channel chain, kept without a history.
//!
//! Entities (the claimed institution, numbers, link domains) are never stored. Each is
//! stored as `HMAC(E, kind, value)` truncated to 128 bits, where `E` is an epoch key held
//! only in the locked [`KeyStore`]. Keys rotate every window; the current and previous
//! keys are kept, so a chain can span one window boundary. When a key is destroyed, every
//! token made with it stops matching anything (crypto-shredding), and its events are
//! dropped.

use zeroize::{Zeroize, Zeroizing};
use crate::item::Channel;
use crate::origin::Tier;
use crate::stage::{self, Stage};
use sentinel_erasure::KeyStore;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;

pub type Token = [u8; 16];

/// Length of one epoch-key window.
pub const WINDOW_SECS: u64 = 3600;
/// Most events kept (a ring; the oldest is dropped first).
pub const MAX_EVENTS: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EntityKind {
    Institution,
    Number,
    Domain,
}

impl EntityKind {
    fn label(self) -> &'static [u8] {
        match self {
            Self::Institution => b"inst",
            Self::Number => b"num",
            Self::Domain => b"dom",
        }
    }
}

/// Tokens of one item under the current and the previous key.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Tokens {
    pub current: Vec<Token>,
    pub previous: Vec<Token>,
}
// SAFETY: two Vecs of 16-byte arrays; clone copies every byte into new buffers.
unsafe impl sentinel_erasure::Export for Tokens {}

// Tokens outlive nothing: a freed token list would keep its bytes on the heap after the key
// that made them is destroyed, and a memory dump would still link the chain (milestone 2
// sign-off, scripts/chain-memory-dump.py). Wipe every copy when it is dropped.
impl Drop for Tokens {
    fn drop(&mut self) {
        self.current.zeroize();
        self.previous.zeroize();
    }
}

#[derive(Clone, Debug)]
pub struct Event {
    pub at: u64,
    pub window: u64,
    pub channel: Channel,
    pub stages: u8,
    pub tier: Tier,
    pub tokens: Vec<Token>,
}

impl Drop for Event {
    fn drop(&mut self) {
        self.tokens.zeroize();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Risk {
    None,
    Low,
    Medium,
    High,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ChainView {
    /// Linked events, this one included.
    pub events: usize,
    pub channels: usize,
    pub stages: Vec<Stage>,
    pub worst_tier: Tier,
    pub risk: Risk,
}

pub struct Chain {
    keys: KeyStore,
    /// Window of the key in each slot.
    slot_window: [Option<u64>; 2],
    events: VecDeque<Event>,
    /// Key destructions that read back as zero, and those that did not.
    pub shred_ok: u64,
    pub shred_failed: u64,
}

impl Chain {
    pub fn new() -> Result<Self, String> {
        Ok(Self {
            keys: KeyStore::create(2)?,
            slot_window: [None, None],
            events: VecDeque::new(),
            shred_ok: 0,
            shred_failed: 0,
        })
    }

    pub fn window(now: u64) -> u64 {
        now / WINDOW_SECS
    }

    fn destroy(&mut self, slot: usize) {
        if self.slot_window[slot].take().is_some() {
            if self.keys.destroy(slot) {
                self.shred_ok += 1;
            } else {
                self.shred_failed += 1;
            }
        }
    }

    /// Advance to the window of `now`: destroy keys older than the previous window, drop
    /// their events, and create the current key if needed.
    pub fn rotate(&mut self, now: u64) {
        let w = Self::window(now);
        for slot in 0..2 {
            if self.slot_window[slot].is_some_and(|sw| sw + 1 < w) {
                self.destroy(slot);
            }
        }
        self.events.retain(|e| e.window + 1 >= w);
        if !self.slot_window.contains(&Some(w)) {
            let slot = (w % 2) as usize;
            self.destroy(slot);
            self.keys.generate(slot);
            self.slot_window[slot] = Some(w);
        }
    }

    fn key(&self, window: u64) -> Option<&[u8; 32]> {
        let slot = (window % 2) as usize;
        if self.slot_window[slot] == Some(window) {
            self.keys.get(slot)
        } else {
            None
        }
    }

    fn token_with(k: &[u8; 32], kind: EntityKind, value: &str) -> Token {
        let h = sentinel_trust::hmac256(k, &[b"sentinel-chain/v1", kind.label(), value.as_bytes()]);
        let mut t = [0u8; 16];
        t.copy_from_slice(&h[..16]);
        t
    }

    /// Tokens for entities under the current and previous keys. Call [`Chain::rotate`]
    /// first. Runs inside the gate; the values never leave it.
    pub fn tokens(&self, now: u64, entities: &[(EntityKind, String)]) -> Tokens {
        let w = Self::window(now);
        let mut t = Tokens::default();
        if let Some(k) = self.key(w) {
            t.current = entities.iter().map(|(kind, v)| Self::token_with(k, *kind, v)).collect();
        }
        if let Some(k) = w.checked_sub(1).and_then(|p| self.key(p)) {
            t.previous = entities.iter().map(|(kind, v)| Self::token_with(k, *kind, v)).collect();
        }
        t
    }

    /// The chain an item with these tokens belongs to, with the item's own contribution.
    pub fn view(&self, now: u64, tokens: &Tokens, channel: Channel, stages: u8, tier: Tier) -> ChainView {
        let w = Self::window(now);
        let mut bits = stages;
        let mut channels = vec![channel];
        let mut worst = tier;
        let mut n = 1;
        for e in &self.events {
            let mine = if e.window == w { &tokens.current } else { &tokens.previous };
            if e.tokens.iter().any(|t| mine.contains(t)) {
                n += 1;
                bits |= e.stages;
                if !channels.contains(&e.channel) {
                    channels.push(e.channel);
                }
                worst = worst.max(e.tier);
            }
        }
        let st = stage::from_bits(bits);
        let risk = score(&st, channels.len(), worst);
        ChainView { events: n, channels: channels.len(), stages: st, worst_tier: worst, risk }
    }

    /// Every token of the events linked to these tokens (in their own window's key).
    /// Sized exactly (a growing list would free partial copies) and wiped when dropped.
    pub fn linked_tokens(&self, now: u64, tokens: &Tokens) -> Zeroizing<Vec<Token>> {
        let w = Self::window(now);
        let linked = |e: &Event| {
            let mine = if e.window == w { &tokens.current } else { &tokens.previous };
            e.tokens.iter().any(|t| mine.contains(t))
        };
        let n = self.events.iter().filter(|e| linked(e)).map(|e| e.tokens.len()).sum();
        let mut out = Zeroizing::new(Vec::with_capacity(n));
        for e in self.events.iter().filter(|e| linked(e)) {
            out.extend_from_slice(&e.tokens);
        }
        out
    }

    pub fn record(&mut self, now: u64, mut tokens: Tokens, channel: Channel, stages: u8, tier: Tier) {
        if tokens.current.is_empty() {
            return;
        }
        if self.events.len() == MAX_EVENTS {
            self.events.pop_front();
        }
        self.events.push_back(Event {
            at: now,
            window: Self::window(now),
            channel,
            stages,
            tier,
            tokens: std::mem::take(&mut tokens.current),
        });
    }

    /// Every token held in the chain right now. Test builds only (`reviewer-test`), for the
    /// memory-dump check: it must find these before the windows end and none after.
    #[cfg(feature = "reviewer-test")]
    pub fn held_tokens(&self) -> Vec<Token> {
        // sized exactly: a growing list frees partial copies, which the dump would then find
        let mut out = Vec::with_capacity(self.events.iter().map(|e| e.tokens.len()).sum());
        for e in &self.events {
            out.extend_from_slice(&e.tokens);
        }
        out
    }

    pub fn len(&self) -> usize {
        self.events.len()
    }
    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }
}

/// Risk of a chain. An "ask" after a setup on another channel by an institution the
/// sender could not prove is the pattern this whole step exists to catch.
pub fn score(stages: &[Stage], channels: usize, worst: Tier) -> Risk {
    let has = |s| stages.contains(&s);
    let claim_weight = match worst {
        Tier::Contradicted => 2,
        Tier::Unproven => 1,
        _ => 0,
    };
    let s = stages.len() as u32 + (channels.saturating_sub(1) as u32) + claim_weight;
    let pattern = has(Stage::Ask) && claim_weight > 0 && (has(Stage::Pretext) || has(Stage::Pressure)) && channels >= 2;
    if pattern || s >= 5 {
        Risk::High
    } else if s >= 3 {
        Risk::Medium
    } else if s >= 1 {
        Risk::Low
    } else {
        Risk::None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn links_across_channels_and_shreds_on_rotation() {
        let mut c = Chain::new().unwrap();
        let t0 = 10 * WINDOW_SECS + 100;
        c.rotate(t0);
        let ents = vec![(EntityKind::Institution, "harbor-financial".to_string())];
        let a = c.tokens(t0, &ents);
        c.record(t0, a, Channel::Sms, Stage::Pretext.bit(), Tier::Contradicted);
        // same window, other channel, same institution
        let b = c.tokens(t0 + 60, &ents);
        let v = c.view(t0 + 60, &b, Channel::Call, Stage::Contact.bit(), Tier::Contradicted);
        assert_eq!((v.events, v.channels), (2, 2));
        // a different entity does not link
        let other = c.tokens(t0 + 60, &[(EntityKind::Institution, "other".to_string())]);
        assert_eq!(c.view(t0 + 60, &other, Channel::Call, 0, Tier::NoClaim).events, 1);

        // next window: the previous key still links
        let t1 = t0 + WINDOW_SECS;
        c.rotate(t1);
        let b = c.tokens(t1, &ents);
        assert_eq!(c.view(t1, &b, Channel::Link, Stage::Ask.bit(), Tier::Contradicted).events, 2);

        // two windows on: the key that made the first token is destroyed, nothing links
        let t2 = t0 + 2 * WINDOW_SECS;
        c.rotate(t2);
        assert_eq!(c.len(), 0);
        let b = c.tokens(t2, &ents);
        assert_eq!(c.view(t2, &b, Channel::Link, Stage::Ask.bit(), Tier::Contradicted).events, 1);
        assert!(c.shred_ok >= 1 && c.shred_failed == 0);
    }

    #[test]
    fn scoring() {
        use Stage::*;
        assert_eq!(score(&[Pretext, Contact, Ask], 3, Tier::Contradicted), Risk::High);
        assert_eq!(score(&[Pretext], 1, Tier::Contradicted), Risk::Medium);
        assert_eq!(score(&[Contact], 1, Tier::NoClaim), Risk::Low);
        assert_eq!(score(&[], 1, Tier::Proven), Risk::None);
    }
}
