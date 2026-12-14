//! Hash-chained audit log of institution API calls.
//!
//! One JSON line per call: time, system, route, status, and a keyed hash of the customer
//! reference (so the log can answer "what happened to customer X" for someone holding the
//! audit key, without listing customer references). Each line carries the SHA-256 of the
//! line before it, so deleting or editing a line breaks the chain from that point
//! ([`verify`]). Secrets, enrollment links, numbers and addresses are never written.
//!
//! Limits (review SR-10): the chain shows edits by someone who changes a line but does not
//! recompute the lines after it. Whoever holds the file can still remove the newest lines
//! or write a whole new chain, and [`verify`] cannot tell. Making the log evidence against
//! its own holder needs entries or periodic checkpoints signed by a key the holder does not
//! have (an HSM), or checkpoints sent to an outside party. Not built.

use crate::Scope;
use serde::{Deserialize, Serialize};
use std::io::{BufRead, Write};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Entry {
    pub t: u64,
    pub system: String,
    pub route: Scope,
    /// First 16 bytes of HMAC(audit key, customer reference), hex.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub customer: Option<String>,
    pub status: u16,
    /// SHA-256 of the previous line (64 zeros for the first).
    pub prev: String,
}

pub struct AuditLog {
    out: Option<std::fs::File>,
    key: [u8; 32],
    prev: [u8; 32],
    /// Lines written by this process (kept in memory for tests and the status route).
    pub lines: Vec<String>,
}

pub fn customer_tag(key: &[u8; 32], customer_ref: &str) -> String {
    hex::encode(&sentinel_trust::hmac256(key, &[b"sentinel-audit-customer/v1", customer_ref.as_bytes()])[..16])
}

impl AuditLog {
    /// In memory only.
    pub fn memory(key: [u8; 32]) -> Self {
        AuditLog { out: None, key, prev: [0; 32], lines: vec![] }
    }

    /// Append to `path`, continuing the chain from its last line. Refuses a log whose chain
    /// is already broken.
    pub fn open(path: &std::path::Path, key: [u8; 32]) -> Result<Self, String> {
        let mut prev = [0u8; 32];
        if path.exists() {
            verify(path)?;
            let f = std::fs::File::open(path).map_err(|e| e.to_string())?;
            if let Some(last) = std::io::BufReader::new(f).lines().map_while(Result::ok).last() {
                prev = sentinel_trust::sha256(&last);
            }
        }
        let out = std::fs::OpenOptions::new().create(true).append(true).open(path).map_err(|e| e.to_string())?;
        Ok(AuditLog { out: Some(out), key, prev, lines: vec![] })
    }

    pub fn record(&mut self, t: u64, system: &str, route: Scope, customer_ref: Option<&str>, status: u16) {
        let e = Entry {
            t,
            system: system.into(),
            route,
            customer: customer_ref.map(|c| customer_tag(&self.key, c)),
            status,
            prev: hex::encode(self.prev),
        };
        let line = serde_json::to_string(&e).expect("serializable");
        self.prev = sentinel_trust::sha256(&line);
        if let Some(f) = self.out.as_mut() {
            // a failed audit write must not pass silently
            if writeln!(f, "{line}").and_then(|_| f.flush()).is_err() {
                eprintln!("audit log write failed");
            }
        }
        self.lines.push(line);
    }
}

/// Check a log's chain. Ok(number of entries), or Err naming the first bad line.
pub fn verify_lines<'a>(lines: impl Iterator<Item = &'a str>) -> Result<usize, String> {
    let mut prev = [0u8; 32];
    let mut n = 0;
    for (i, line) in lines.enumerate() {
        let e: Entry = serde_json::from_str(line).map_err(|_| format!("line {}: not an audit entry", i + 1))?;
        if e.prev != hex::encode(prev) {
            return Err(format!("line {}: chain broken (a line before it was changed or removed)", i + 1));
        }
        prev = sentinel_trust::sha256(line);
        n += 1;
    }
    Ok(n)
}

pub fn verify(path: &std::path::Path) -> Result<usize, String> {
    let t = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    verify_lines(t.lines())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chain_detects_edits_and_removals() {
        let mut a = AuditLog::memory([7; 32]);
        a.record(1, "dialer", Scope::Contacts, Some("cust-1"), 200);
        a.record(2, "mail", Scope::Pass, None, 200);
        a.record(3, "dialer", Scope::Enroll, Some("cust-2"), 403);
        assert_eq!(verify_lines(a.lines.iter().map(|s| s.as_str())), Ok(3));
        assert!(!a.lines.join("\n").contains("cust-1"), "customer references are not written");
        let mut edited = a.lines.clone();
        edited[1] = edited[1].replace("\"status\":200", "\"status\":201");
        assert!(verify_lines(edited.iter().map(|s| s.as_str())).unwrap_err().starts_with("line 3"));
        let removed = [a.lines[0].clone(), a.lines[2].clone()];
        assert!(verify_lines(removed.iter().map(|s| s.as_str())).unwrap_err().starts_with("line 2"));
    }

    #[test]
    fn reopening_continues_the_chain() {
        let p = std::env::temp_dir().join(format!("sentinel-audit-{}.jsonl", std::process::id()));
        let _ = std::fs::remove_file(&p);
        AuditLog::open(&p, [1; 32]).unwrap().record(1, "a", Scope::Pass, None, 200);
        AuditLog::open(&p, [1; 32]).unwrap().record(2, "a", Scope::Pass, None, 200);
        assert_eq!(verify(&p), Ok(2));
        let _ = std::fs::remove_file(&p);
    }
}
