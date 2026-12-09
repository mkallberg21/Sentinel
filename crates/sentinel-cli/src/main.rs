//! `sentinel demo`   run the worked example and control cases; exit 1 if any check fails.
//! `sentinel check`  share-to-check: run one message through the engine (sample registry).
//! `sentinel faults` (fault-injection builds) show that broken erasure is refused.

use clap::{Parser, Subcommand};
use sentinel_core::{demo, Channel, Communication, Evidence, Mode, Sentinel};

#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;

#[derive(Parser)]
#[command(name = "sentinel", about = "Project ROBZ Sentinel: verified-origin consumer protection")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the worked example from the solution design and the control cases.
    Demo {
        /// Print the results as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Check one message against the sample registry (share-to-check).
    Check {
        #[arg(long, default_value = "sms")]
        channel: String,
        #[arg(long, default_value = "")]
        from: String,
        #[arg(long, default_value = "")]
        subject: String,
        #[arg(long)]
        body: String,
        /// Fortress mode instead of Balanced.
        #[arg(long)]
        fortress: bool,
    },
    /// Fault-injection builds only: break the erasure on purpose and show the refusal.
    #[cfg(feature = "fault-injection")]
    Faults,
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn main() {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Demo { json } => {
            let checks = demo::run();
            let failed = checks.iter().filter(|c| !c.pass).count();
            if json {
                println!("{}", serde_json::to_string_pretty(&checks).unwrap());
            } else {
                let lock = sentinel_erasure::Gate::shared().lock_status();
                println!("Sentinel worked example (fictional institutions, sample registry)");
                println!("erasure measurement {}", sentinel_erasure::MEASUREMENT);
                println!("intake memory: {}\n", lock.detail);
                for c in &checks {
                    println!("{} {:<3} {}", if c.pass { "PASS" } else { "FAIL" }, c.id, c.what);
                    if !c.pass {
                        println!("         expected {}\n         got      {}", c.expected, c.actual);
                    }
                }
                println!("\n{} of {} checks passed", checks.len() - failed, checks.len());
            }
            std::process::exit(if failed == 0 { 0 } else { 1 });
        }
        Cmd::Check { channel, from, subject, body, fortress } => {
            let channel: Channel = match serde_json::from_value(serde_json::Value::String(channel.clone())) {
                Ok(c) => c,
                Err(_) => {
                    eprintln!("unknown channel {channel}: use sms, call, email, link, qr or voip");
                    std::process::exit(2);
                }
            };
            let t = now();
            let f = demo::fixture(t);
            let mode = if fortress { Mode::Fortress } else { Mode::Balanced };
            let mut s = match Sentinel::new(f.root.public(), &f.registry, t, mode) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("{e}");
                    std::process::exit(2);
                }
            };
            let c = Communication {
                channel,
                from,
                to: String::new(),
                display_name: String::new(),
                subject,
                body,
                evidence: Evidence::default(),
            };
            match s.receive(serde_json::to_vec(&c).unwrap(), t) {
                Ok(o) => println!("{}", serde_json::to_string_pretty(&o).unwrap()),
                Err(e) => {
                    eprintln!("held: {e}");
                    std::process::exit(1);
                }
            }
        }
        #[cfg(feature = "fault-injection")]
        Cmd::Faults => {
            use sentinel_erasure::{Fault, Gate, GateError};
            let g = Gate::shared();
            let mut bad = 0;
            for fault in [Fault::SkipZero, Fault::PartialZero] {
                g.clear_poison();
                g.inject(fault);
                match g.inspect(b"Harbor Financial: call 555-0100".to_vec(), sentinel_erasure::gate::probe) {
                    Err(GateError::NotVerified(r)) => {
                        println!("PASS {fault:?}: refused, {} residue bytes found by read-back", r.residue_bytes)
                    }
                    Ok(st) => {
                        bad += 1;
                        println!(
                            "FAIL {fault:?}: settled; non-zero bytes before erasure {:?}, after {}; high water {}; {}",
                            st.report.pre_erasure_nonzero,
                            st.report.residue_bytes,
                            st.report.high_water,
                            st.report.steps[0].detail
                        )
                    }
                    other => {
                        bad += 1;
                        println!("FAIL {fault:?}: {other:?}")
                    }
                }
            }
            g.clear_poison();
            std::process::exit(if bad == 0 { 0 } else { 1 });
        }
    }
}
