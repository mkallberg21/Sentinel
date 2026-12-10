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
    /// Signed registry releases: root key, signing, checking.
    #[command(subcommand)]
    Registry(RegistryCmd),
    /// Fault-injection builds only: break the erasure on purpose and show the refusal.
    #[cfg(feature = "fault-injection")]
    Faults,
}

#[derive(Subcommand)]
enum RegistryCmd {
    /// Make a registry root key (hybrid P-256 + ML-DSA). Writes the secret to --out (keep it
    /// offline) and the public key to --out with .pub.json added; the public key is built
    /// into the apps.
    Keygen {
        #[arg(long)]
        out: String,
    },
    /// Sign a registry release from a source file with an `institutions` list.
    Sign {
        #[arg(long)]
        root_key: String,
        #[arg(long)]
        source: String,
        /// Must be higher than every earlier release (devices refuse lower serials).
        #[arg(long)]
        serial: u64,
        /// Days until devices stop trusting this release.
        #[arg(long, default_value_t = 90)]
        days: u64,
        /// Advisory signing keys (public key JSON files) to list.
        #[arg(long)]
        advisory_key: Vec<String>,
        /// Key ids to revoke.
        #[arg(long)]
        revoke: Vec<String>,
        #[arg(long)]
        out: String,
    },
    /// Check a signed release against a root public key, as a device would.
    Verify {
        #[arg(long)]
        root: String,
        registry: String,
    },
}

fn registry_cmd(c: RegistryCmd) -> Result<String, String> {
    use sentinel_trust::hybrid::{HybridKeyPair, HybridPublic};
    use sentinel_trust::registry::{Institution, RegistryBody, SignedRegistry, FORMAT};
    let read = |p: &str| std::fs::read_to_string(p).map_err(|e| format!("{p}: {e}"));
    match c {
        RegistryCmd::Keygen { out } => {
            if std::path::Path::new(&out).exists() {
                return Err(format!("{out} exists; not overwriting a root key"));
            }
            let k = HybridKeyPair::generate();
            std::fs::write(&out, k.to_dev_string()).map_err(|e| e.to_string())?;
            let pub_path = format!("{out}.pub.json");
            std::fs::write(&pub_path, serde_json::to_string_pretty(&k.public()).unwrap()).map_err(|e| e.to_string())?;
            Ok(format!("root key written to {out} (secret: keep offline) and {pub_path} (build into the apps)"))
        }
        RegistryCmd::Sign { root_key, source, serial, days, advisory_key, revoke, out } => {
            let root = HybridKeyPair::from_dev_string(read(&root_key)?.trim()).ok_or("not a root key file")?;
            let src: serde_json::Value = serde_json::from_str(&read(&source)?).map_err(|e| e.to_string())?;
            let institutions: Vec<Institution> =
                serde_json::from_value(src["institutions"].clone()).map_err(|e| format!("institutions: {e}"))?;
            let mut advisory_keys = vec![];
            for f in &advisory_key {
                advisory_keys.push(serde_json::from_str(&read(f)?).map_err(|e| format!("{f}: {e}"))?);
            }
            let mut revoked = revoke;
            revoked.sort();
            revoked.dedup();
            let t = now();
            let body = RegistryBody {
                format: FORMAT,
                serial,
                issued_at: t,
                expires_at: t + days * 86_400,
                institutions,
                revoked,
                advisory_keys,
            };
            let signed = SignedRegistry::sign(&root, body);
            // check it the way a device will before writing it
            signed.verify(&root.public(), t, None).map_err(|r| format!("refused by the device check: {r:?}"))?;
            std::fs::write(&out, serde_json::to_string_pretty(&signed).unwrap()).map_err(|e| e.to_string())?;
            Ok(format!("registry serial {serial} with {} institutions signed to {out}", signed.body.institutions.len()))
        }
        RegistryCmd::Verify { root, registry } => {
            let root: HybridPublic = serde_json::from_str(&read(&root)?).map_err(|e| e.to_string())?;
            let r: SignedRegistry = serde_json::from_str(&read(&registry)?).map_err(|e| e.to_string())?;
            r.verify(&root, now(), None).map_err(|e| format!("refused: {e:?}"))?;
            Ok(format!(
                "valid: serial {}, {} institutions, expires {}",
                r.body.serial,
                r.body.institutions.len(),
                r.body.expires_at
            ))
        }
    }
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn main() {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Registry(c) => match registry_cmd(c) {
            Ok(m) => println!("{m}"),
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(1);
            }
        },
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
