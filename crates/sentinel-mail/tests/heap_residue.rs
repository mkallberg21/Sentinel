//! Review finding SR-08: raw links, numbers, names and email text must not survive,
//! un-wiped, in ordinary heap memory that Sentinel's code allocated and freed. Adapted from
//! the independent reviewer's test: the global allocator is the erasure allocator wrapped by
//! a spy that, just before a block outside the inspection domain is freed, counts blocks
//! that still hold a marker, including the old block of a buffer that grew and moved (a
//! reallocation frees it inside the allocator, never through dealloc). Each path below
//! mirrors what the FFI does (`sentinel-ffi`).
use sentinel_core::demo;
use sentinel_core::{Action, Mode, Sentinel};
use std::alloc::{GlobalAlloc, Layout};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

struct Spy;
static ARMED: AtomicBool = AtomicBool::new(false);
static HITS: AtomicUsize = AtomicUsize::new(0);
static MARKER: std::sync::Mutex<[u8; 16]> = std::sync::Mutex::new([0; 16]);
static MARKER_LEN: AtomicUsize = AtomicUsize::new(0);

// SAFETY: a test wrapper that forwards every call to DomainAllocator unchanged; it only
// reads blocks the caller still owns before forwarding.
unsafe impl GlobalAlloc for Spy {
    // SAFETY: forwarded with the caller's layout.
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        sentinel_erasure::DomainAllocator.alloc(l)
    }
    // SAFETY: `p` is a live block of `l.size()` bytes until the forwarded dealloc, so
    // reading it first is in bounds.
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        if ARMED.load(Ordering::Relaxed) && !sentinel_erasure::arena::in_domain() {
            let n = MARKER_LEN.load(Ordering::Relaxed);
            if n > 0 && l.size() >= n {
                if let Ok(m) = MARKER.try_lock() {
                    let block = std::slice::from_raw_parts(p, l.size());
                    if block.windows(n).any(|w| w == &m[..n]) {
                        HITS.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }
        sentinel_erasure::DomainAllocator.dealloc(p, l)
    }
    // SAFETY: the old block is read while still live, then the call is forwarded.
    unsafe fn realloc(&self, p: *mut u8, l: Layout, new: usize) -> *mut u8 {
        // A growing buffer that moves leaves its old block freed inside realloc, never seen
        // by dealloc above. Check the old block first; count it if the block moved.
        let held = ARMED.load(Ordering::Relaxed) && !sentinel_erasure::arena::in_domain() && {
            let n = MARKER_LEN.load(Ordering::Relaxed);
            n > 0
                && l.size() >= n
                && MARKER
                    .try_lock()
                    .is_ok_and(|m| std::slice::from_raw_parts(p, l.size()).windows(n).any(|w| w == &m[..n]))
        };
        let q = sentinel_erasure::DomainAllocator.realloc(p, l, new);
        if held && q != p {
            HITS.fetch_add(1, Ordering::Relaxed);
        }
        q
    }
}

#[global_allocator]
static A: Spy = Spy;

fn arm(marker: &str) {
    let mut m = MARKER.lock().unwrap();
    m[..marker.len()].copy_from_slice(marker.as_bytes());
    MARKER_LEN.store(marker.len(), Ordering::Relaxed);
    HITS.store(0, Ordering::Relaxed);
    drop(m);
    ARMED.store(true, Ordering::SeqCst);
}
fn disarm() -> usize {
    ARMED.store(false, Ordering::SeqCst);
    HITS.load(Ordering::Relaxed)
}

fn engine() -> Sentinel {
    let f = demo::fixture(demo::T0);
    Sentinel::new(f.root.public(), &f.registry, demo::T0, Mode::Balanced).unwrap()
}

/// Freed, un-wiped blocks holding the marker, per entry point.
fn measure() -> [usize; 5] {
    let mut s = engine();
    let t = demo::T0;

    let item =
        serde_json::json!({"channel":"sms","from":"+1 555 0199","body":"pay at zq-marker-r1.example now"}).to_string();
    arm("zq-marker-r1");
    let _ = s.receive(item.into_bytes(), t).unwrap();
    let receive_hits = disarm();

    // what SentinelEngine::check_action in sentinel-ffi does
    let action_json = r#"{"kind":"open-link","target":"https://zq-marker-a1.example/pay?acct=12345678"}"#.to_string();
    arm("zq-marker-a1");
    {
        let mut action_json = action_json;
        let a: Action = serde_json::from_str(&action_json).unwrap();
        zeroize::Zeroize::zeroize(&mut action_json);
        let _ = s.check_action(&a, t + 60).unwrap();
    }
    let action_hits = disarm();

    // what SentinelEngine::verify_caller in sentinel-ffi does
    let number = "+1 212 867 5309".to_string();
    let claimed = "Harbor Financial fraud team".to_string();
    arm("867 5309");
    {
        let (mut number, mut claimed) = (number, claimed);
        let _ = s.verify_caller(&number, &claimed, t + 120).unwrap();
        zeroize::Zeroize::zeroize(&mut number);
        zeroize::Zeroize::zeroize(&mut claimed);
    }
    let caller_hits = disarm();

    let raw = b"From: Pat Doe <pat.doe@example.com>
Subject: zq-marker-m1 subject
Content-Type: text/html

<p>zq-marker-m1 body text</p><a href=\"https://zq-marker-m1.example/x\">go</a>&nbsp;with account 12345678
"
    .to_vec();
    let cell = std::cell::RefCell::new(&mut s);
    let check = |item: String| -> Result<serde_json::Value, String> {
        let o = cell.borrow_mut().receive(item.into_bytes(), t + 180).map_err(|e| e.to_string())?;
        Ok(serde_json::json!({"level": format!("{:?}", o.decision)}))
    };
    arm("zq-marker-m1");
    let _ = sentinel_mail::check_raw(raw, 1, "pat.doe@example.com", &check);
    let mail_hits = disarm();
    // most real mail is encoded: base64 HTML and quoted-printable text
    let raw = b"From: Pat Doe <pat.doe@example.com>
Subject: =?utf-8?B?enEtbWFya2VyLW0y?=
Content-Type: text/html; charset=utf-8
Content-Transfer-Encoding: base64

PHA+enEtbWFya2VyLW0yIGVuY29kZWQgYm9keTwvcD48YSBocmVmPSJodHRwczovL3pxLW1hcmtlci1tMi5leGFtcGxlL3giPmdvPC9hPiBhY2NvdW50IDEyMzQ1Njc4
".to_vec();
    arm("zq-marker-m2");
    let _ = sentinel_mail::check_raw(raw, 2, "pat.doe@example.com", &check);
    let b64_hits = disarm();
    let raw = b"From: Pat Doe <pat.doe@example.com>
Subject: =?utf-8?Q?zq-marker-m3_your_account_needs_attention_caf=C3=A9_today?=
Content-Type: text/plain; charset=utf-8
Content-Transfer-Encoding: quoted-printable

zq-marker-m3 quoted=20printable body with caf=C3=A9 and https://zq-marker-m3.example/y. Your=
 account zq-marker-m3 was locked after an unusual sign-in. Confirm your details at the li=
nk above within 24 hours or zq-marker-m3 access will be suspended. Thank you, the security =
team, zq-marker-m3 support desk, reference zq-marker-m3-0042.
"
    .to_vec();
    arm("zq-marker-m3");
    let _ = sentinel_mail::check_raw(raw, 3, "pat.doe@example.com", &check);
    let qp_hits = disarm();
    println!("encoded mail: base64 html {b64_hits}, quoted-printable {qp_hits}");
    [receive_hits, action_hits, caller_hits, mail_hits + b64_hits, qp_hits]
}

#[test]
fn no_content_left_in_freed_heap_memory() {
    let [r, a, c, m, qp] = measure();
    println!("freed heap blocks still holding the marker: receive {r}, check_action {a}, verify_caller {c}, mail {m}, quoted-printable mail {qp}");
    assert_eq!(r, 0, "receive");
    assert_eq!(a, 0, "check_action");
    assert_eq!(c, 0, "verify_caller");
    assert_eq!(m, 0, "mail, plain and base64");
    // Finding F-14: mail-parser's quoted-printable decoders grew their buffers (patched in
    // third_party/mail-parser), and asking it for a text-only message as HTML grew another
    // string (mail_body reads the parts as they are). Both left freed partial copies.
    assert_eq!(qp, 0, "quoted-printable mail, body and Q-encoded subject");
}
