//! Milestone 2 sign-off check: "After the rotating key's window ends, a memory dump taken by the
//! reviewer contains none of the earlier tokens, and an erasure receipt exists for every item
//! checked." Driven by `scripts/chain-memory-dump.py`, which takes the dumps.
//!
//! Usage: chain_memory <tokens-out-file> <items-file>
//! The items file holds one item JSON per line, then a last line with the link the person opens.
//! It is read at run time (not compiled in), so a dump finding the text would mean a real copy.
//! 1. Checks the items and the link (one chain), writes the chain tokens (16 raw bytes each) to
//!    the tokens file, wipes its own copies, and prints `HOLDING`.
//! 2. On a line from stdin, moves the clock past both key windows (the key that made the tokens
//!    and the one after it are destroyed), checks one harmless item so the engine rotates, and
//!    prints `AFTER` with the receipts. Waits for one more line, then exits.
//!
//! Test builds only (`--features reviewer-test`): the token accessor is not in app builds.
#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;

use sentinel_core::chain::WINDOW_SECS;
use sentinel_core::demo::{fixture, T0};
use sentinel_core::{Action, ActionKind, Mode, Sentinel};
use std::io::{BufRead, Write};
use zeroize::Zeroize;

fn line() {
    let mut s = String::new();
    std::io::stdin().lock().read_line(&mut s).unwrap();
}

fn main() {
    let mut args = std::env::args().skip(1);
    let out = args.next().expect("tokens file");
    let items_path = args.next().expect("items file");
    let f = fixture(T0);
    let mut s = Sentinel::new(f.root.public(), &f.registry, T0, Mode::Balanced).unwrap();

    let mut file = std::fs::read(&items_path).unwrap();
    std::fs::remove_file(&items_path).unwrap();
    let mut lines: Vec<Vec<u8>> = Vec::with_capacity(8);
    for l in file.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
        let mut v = Vec::with_capacity(l.len());
        v.extend_from_slice(l);
        lines.push(v);
    }
    file.zeroize();
    let link_bytes = lines.pop().expect("link line");
    let mut checked = 0;
    for (i, raw) in lines.into_iter().enumerate() {
        let o = s.receive(raw, T0 + 60 * (i as u64 + 1)).unwrap();
        assert!(o.receipt.verify() && o.receipt.report.verified, "receipt for item {i}");
        checked += 1;
    }
    let act = Action { kind: ActionKind::OpenLink, target: String::from_utf8(link_bytes).unwrap() };
    let o = s.check_action(&act, T0 + 240).unwrap();
    drop(act);
    assert!(o.receipt.verify() && o.receipt.report.verified, "receipt for the link");
    checked += 1;

    let mut tokens = s.held_tokens();
    let mut raw: Vec<u8> = Vec::with_capacity(tokens.len() * 16);
    for t in &tokens {
        raw.extend_from_slice(t);
    }
    std::fs::write(&out, &raw).unwrap();
    let n = tokens.len();
    raw.zeroize();
    for t in tokens.iter_mut() {
        t.zeroize();
    }
    drop(tokens);
    println!("HOLDING {n} tokens, {checked} items checked, {} receipts", s.receipts().count());
    std::io::stdout().flush().unwrap();
    line();

    // past the window of the tokens and the one after it: both keys destroyed
    let later = (T0 / WINDOW_SECS + 2) * WINDOW_SECS + 30;
    let o = s.receive(br#"{"channel":"sms","from":"+1 202 555 0100","body":"ok"}"#.to_vec(), later).unwrap();
    assert!(o.receipt.verify());
    let (ok, failed) = s.shreds();
    println!(
        "AFTER chain events {}, held tokens {}, key destructions read back zero {ok} failed {failed}, receipts {} (all verified: {})",
        s.chain_len(),
        s.held_tokens().len(),
        s.receipts().count(),
        s.receipts().all(|r| r.verify() && r.report.verified)
    );
    std::io::stdout().flush().unwrap();
    line();
}
