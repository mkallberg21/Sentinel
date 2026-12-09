//! Computes the measurement of the erasure code: SHA-256 over the source of this crate
//! (sorted file list, line endings normalized) plus the enabled feature set. The value is
//! compiled in as `SENTINEL_ERASURE_MEASUREMENT` and written into every erasure receipt,
//! so a changed or fault-injection build can be told apart from an approved one.
//! (From Project ROBZ `robz-erasure/build.rs`.)

use sha2::{Digest, Sha256};
use std::path::Path;

fn walk(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            walk(&p, out);
        } else if p.extension().map(|x| x == "rs").unwrap_or(false) {
            out.push(p);
        }
    }
}

fn main() {
    let src = Path::new("src");
    let mut files = Vec::new();
    walk(src, &mut files);
    files.sort();
    let mut h = Sha256::new();
    h.update(b"sentinel-erasure-measurement/v1\n");
    for f in &files {
        let rel = f.strip_prefix(src).unwrap().to_string_lossy().replace('\\', "/");
        // normalise line endings so a checkout on any OS measures the same
        let body = std::fs::read_to_string(f).unwrap().replace("\r\n", "\n");
        h.update(rel.as_bytes());
        h.update(b"\0");
        h.update(body.as_bytes());
        h.update(b"\0");
        println!("cargo:rerun-if-changed={}", f.display());
    }
    let fi = std::env::var("CARGO_FEATURE_FAULT_INJECTION").is_ok();
    h.update(if fi { b"features:fault-injection".as_slice() } else { b"features:".as_slice() });
    println!("cargo:rustc-env=SENTINEL_ERASURE_MEASUREMENT={}", hex::encode(h.finalize()));
    println!("cargo:rerun-if-changed=build.rs");
}
