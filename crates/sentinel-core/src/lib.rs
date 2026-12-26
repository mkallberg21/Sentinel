//! Project ROBZ Sentinel: the verified-origin process.
//!
//! | Step | Module |
//! |---|---|
//! | S1 locked intake | `sentinel_erasure::Gate` |
//! | S2 asserted identity | [`origin::asserted_identity`] |
//! | S3 proven identity | [`origin::proven_identity`] |
//! | S4 impersonation delta | [`origin::delta`] |
//! | S5 contact beacon | [`beacon`] |
//! | S6 cross-channel chain | [`chain`] |
//! | S7 harm-point interlock | [`engine::Sentinel::check_action`] |
//! | S8 erase before settle | `sentinel_erasure::Gate` plus [`engine::SignedReceipt`] |
//! | S9 guardian signal | [`guardian`] |
//!
//! A binary that uses this crate must install the domain allocator:
//! `#[global_allocator] static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;`
//! Without it the gate refuses every item (`GateError::AllocatorMissing`).

pub mod advisory;
pub mod agent;
pub mod ask;
pub mod beacon;
pub mod chain;
pub mod challenge;
pub mod conformance;
pub mod demo;
pub mod engine;
pub mod eval;
pub mod guardian;
pub mod item;
pub mod member_verify;
pub mod model;
pub mod origin;
pub mod report;
pub mod safecode;
pub mod shop;
pub mod signal;
pub mod staff_risk;
pub mod stage;
pub mod subscription;
pub mod support;
pub mod verify;
pub mod voice;
pub mod voice_cnn;
pub mod workforce;

pub use engine::{
    Action, ActionKind, ActionOutcome, Decision, Durable, Intervention, Mode, Outcome, Sentinel, ShopOutcome,
    VoiceOutcome,
};
pub use item::{Channel, Communication, Evidence, Stir};

#[cfg(test)]
#[global_allocator]
static TEST_ALLOCATOR: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;
