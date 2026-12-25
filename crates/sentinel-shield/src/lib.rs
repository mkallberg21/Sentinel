//! Sentinel Shield: device protection that sits beside the scam engine.
//!
//! | Module | What it does |
//! |---|---|
//! | [`scan`] | Safety scan of the phone or computer from facts the platform collects; spots a scam in progress (remote access or screen sharing during a call) |
//! | [`catalog`] | Remote-access tools that let someone else control the device |
//! | [`accounts`] | Account security check: a checklist the member answers about bank and email settings; nothing is read from the accounts and nothing is sent |
//! | [`exposure`] | Email and phone breach check by k-anonymity: 6 of 64 hash characters leave the device (data source: GAP, test fixture until licensed) |
//! | [`breach`] | Password breach check by k-anonymity: only 5 hex characters of a hash leave the device |
//!
//! Patent guardrails (docs/SHIELD.md): no rule here listens to a call, reads its content, or
//! scores the calling number; "call in progress" is a yes or no from the platform.

#![forbid(unsafe_code)]

pub mod accounts;
pub mod breach;
pub mod catalog;
pub mod exposure;
pub mod scan;

/// Re-exported so apps can overwrite a password after checking it without their own dependency.
pub use zeroize;

pub use scan::{scan, scan_json, scan_json_with, scan_with, App, Finding, Level, Report, Severity, Snapshot};
