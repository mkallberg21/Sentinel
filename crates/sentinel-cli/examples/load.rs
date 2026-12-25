//! Load test for the hosted services (milestone 6 operations: "a load test").
//!
//!   cargo run --release -p sentinel-cli --example load -- <service> <oblivious relay> <institution> <seconds> <concurrency,...>
//!
//! Drives the paths member devices use, against running services (for example the pilot
//! test environment, `scripts/pilot-test-env.py --serve`):
//! - `beacon (oblivious)`: the ring-time path. An RFC 9458 request for `/v1/beacon/<id>`,
//!   encrypted to the gateway's key, posted to the oblivious relay, which forwards it to
//!   the service, which answers from its 20 s beacon cache (or the institution's server).
//! - `registry (oblivious)` and `intel list (oblivious)`: the daily fetches, same path.
//! - `health (direct)` and `registry (direct)`: the service alone, for comparison.
//!
//! Each concurrent worker is one simulated device in a loop with its own connection (kept
//! alive) and its own fresh encryption per request, as a phone does. The load generator
//! runs on the same machine as the services, so the figures are what that machine does
//! with both; they are not a hosting figure. Prints one JSON line per scenario and level.

use std::io::Read;
use std::time::{Duration, Instant};

#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;

fn body(r: ureq::Response) -> Result<Vec<u8>, String> {
    let mut b = vec![];
    r.into_reader().take(8 << 20).read_to_end(&mut b).map_err(|e| e.to_string())?;
    Ok(b)
}

/// One request; Ok(bytes received) or Err(reason).
fn once(
    agent: &ureq::Agent,
    keys: &[u8],
    service: &str,
    oblivious: &str,
    scenario: &str,
    inst: &str,
) -> Result<usize, String> {
    let direct = |path: &str| -> Result<usize, String> {
        let r = agent.get(&format!("{service}{path}")).call().map_err(|e| e.to_string())?;
        Ok(body(r)?.len())
    };
    let through = |path: &str| -> Result<usize, String> {
        let (enc, pending) = sentinel_oblivious::request(keys, "GET", path, "", &[]).map_err(|e| e.to_string())?;
        let r = agent
            .post(&format!("{oblivious}/"))
            .set("content-type", "message/ohttp-req")
            .send_bytes(&enc)
            .map_err(|e| e.to_string())?;
        let (status, b) = pending.response(&body(r)?).map_err(|e| e.to_string())?;
        if !(200..300).contains(&status) {
            return Err(format!("inner status {status}"));
        }
        Ok(b.len())
    };
    match scenario {
        "health (direct)" => direct("/healthz"),
        "registry (direct)" => direct("/v1/registry"),
        "beacon (oblivious)" => through(&format!("/v1/beacon/{inst}")),
        "registry (oblivious)" => through("/v1/registry"),
        "intel list (oblivious)" => through("/v1/intel/shops"),
        _ => Err("unknown scenario".into()),
    }
}

fn pct(v: &[u64], p: f64) -> f64 {
    if v.is_empty() {
        return 0.0;
    }
    v[((v.len() as f64 - 1.0) * p).round() as usize] as f64 / 1000.0
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a.len() < 6 {
        eprintln!("usage: load <service> <oblivious> <institution> <seconds> <concurrency,...> [scenario,...]");
        std::process::exit(2);
    }
    let (service, oblivious, inst) = (a[1].trim_end_matches('/'), a[2].trim_end_matches('/'), a[3].as_str());
    let secs: u64 = a[4].parse().expect("seconds");
    let levels: Vec<usize> = a[5].split(',').map(|x| x.parse().expect("concurrency")).collect();
    let all = [
        "health (direct)",
        "registry (direct)",
        "beacon (oblivious)",
        "registry (oblivious)",
        "intel list (oblivious)",
    ];
    let chosen: Vec<String> = a
        .get(6)
        .map(|s| s.split(',').map(|x| x.to_string()).collect())
        .unwrap_or_else(|| all.iter().map(|x| x.to_string()).collect());
    let keys =
        body(ureq::get(&format!("{oblivious}/ohttp-keys")).call().expect("ohttp-keys")).expect("ohttp-keys body");
    for scenario in &chosen {
        // one warm-up request, and a check that the path works at all
        let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(30)).build();
        if let Err(e) = once(&agent, &keys, service, oblivious, scenario, inst) {
            eprintln!("{scenario}: does not work before the test: {e}");
            std::process::exit(1);
        }
        for &c in &levels {
            let deadline = Instant::now() + Duration::from_secs(secs);
            let started = Instant::now();
            let workers: Vec<_> = (0..c)
                .map(|_| {
                    let (keys, service, oblivious, scenario, inst) =
                        (keys.clone(), service.to_string(), oblivious.to_string(), scenario.clone(), inst.to_string());
                    std::thread::spawn(move || {
                        let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(30)).build();
                        let (mut lat, mut errs, mut bytes, mut first_err) = (Vec::new(), 0u64, 0usize, None);
                        while Instant::now() < deadline {
                            let t = Instant::now();
                            match once(&agent, &keys, &service, &oblivious, &scenario, &inst) {
                                Ok(n) => {
                                    lat.push(t.elapsed().as_micros() as u64);
                                    bytes += n;
                                }
                                Err(e) => {
                                    errs += 1;
                                    first_err.get_or_insert(e);
                                }
                            }
                        }
                        (lat, errs, bytes, first_err)
                    })
                })
                .collect();
            let (mut lat, mut errs, mut bytes, mut first_err) = (Vec::new(), 0u64, 0usize, None);
            for w in workers {
                let (l, e, b, f) = w.join().expect("worker");
                lat.extend(l);
                errs += e;
                bytes += b;
                if first_err.is_none() {
                    first_err = f;
                }
            }
            let took = started.elapsed().as_secs_f64();
            lat.sort_unstable();
            let line = serde_json::json!({
                "scenario": scenario,
                "concurrency": c,
                "seconds": (took * 10.0).round() / 10.0,
                "ok": lat.len(),
                "errors": errs,
                "first_error": first_err,
                "per_second": (lat.len() as f64 / took).round(),
                "ms_p50": pct(&lat, 0.50),
                "ms_p95": pct(&lat, 0.95),
                "ms_p99": pct(&lat, 0.99),
                "ms_max": pct(&lat, 1.0),
                "bytes_per_answer": if lat.is_empty() { 0 } else { bytes / lat.len() },
            });
            println!("{line}");
        }
    }
}
