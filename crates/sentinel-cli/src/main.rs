//! `sentinel demo`   run the worked example and control cases; exit 1 if any check fails.
//! `sentinel check`  share-to-check: run one message through the engine (sample registry).
//! `sentinel faults` (fault-injection builds) show that broken erasure is refused.
//! `sentinel verify-call` the device side of a real Verify caller check: a given registry and
//!                   enrollment link, the beacon fetched through the service (and the oblivious
//!                   relay when given), as a phone does it (docs/pilot-package/TEST-ENVIRONMENT.md).

#![forbid(unsafe_code)]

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
    /// Company directories for the workforce edition (docs/workforce/PHASE0-DESIGN.md D1).
    #[command(subcommand)]
    Directory(DirectoryCmd),
    /// Verify caller as a device does it, against a real service: load a signed registry,
    /// enroll from a link, fetch the institution's beacon through the Sentinel service (and the
    /// oblivious relay when given), and say whether the call from `number` was really theirs.
    /// Prints JSON; exit 0 when a result was reached.
    VerifyCall {
        /// Registry root public key (JSON, from `registry keygen`).
        #[arg(long)]
        root: String,
        /// Signed registry release (from `registry sign`).
        #[arg(long)]
        registry: String,
        /// Enrollment link given by the institution (`sentinel://enroll?...`).
        #[arg(long)]
        enroll: String,
        /// Sentinel service address, for example http://127.0.0.1:8788.
        #[arg(long)]
        service: String,
        /// Oblivious relay address; when given, the service never sees this device.
        #[arg(long)]
        oblivious: Option<String>,
        /// The number that called.
        #[arg(long)]
        number: String,
        /// The name the caller gave, if any.
        #[arg(long, default_value = "")]
        claimed: String,
    },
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
        /// Subscription-signing keys (public key JSON files) to list (docs/BILLING.md).
        #[arg(long)]
        billing_key: Vec<String>,
        /// Key ids to revoke.
        #[arg(long)]
        revoke: Vec<String>,
        /// Operator emergency keys (public key JSON files) that may sign stop notices for
        /// any institution. Institutions list their own under `emergency_keys` in the source.
        #[arg(long)]
        emergency_key: Vec<String>,
        #[arg(long)]
        out: String,
    },
    /// Check a signed release against a root public key, as a device would.
    Verify {
        #[arg(long)]
        root: String,
        registry: String,
    },
    /// Federated releases (docs/spec/verified-contact.md section 9). Start one: an unsigned
    /// release from a source file, written to --out for each signer to sign in turn.
    QuorumStart {
        #[arg(long)]
        source: String,
        #[arg(long)]
        serial: u64,
        #[arg(long, default_value_t = 90)]
        days: u64,
        #[arg(long)]
        revoke: Vec<String>,
        #[arg(long)]
        out: String,
    },
    /// One signer adds its signature (hybrid key from `registry keygen`), on its own machine.
    QuorumSign {
        #[arg(long)]
        key: String,
        #[arg(long)]
        release: String,
    },
    /// Make a P-256 key for the transparency log or a witness: secret to --out, public key
    /// to --out with .pub.json added.
    LogKeygen {
        #[arg(long)]
        out: String,
    },
    /// The policy the apps pin: signers' public keys, threshold, log key and origin,
    /// witnesses' public keys and how many must cosign.
    Policy {
        #[arg(long)]
        signer: Vec<String>,
        #[arg(long, default_value_t = 2)]
        threshold: usize,
        #[arg(long)]
        log_key: String,
        #[arg(long)]
        origin: String,
        #[arg(long)]
        witness: Vec<String>,
        #[arg(long, default_value_t = 2)]
        witness_threshold: usize,
        #[arg(long)]
        out: String,
    },
    /// Append a signed release to the log (a JSON-lines file of every release), sign a
    /// checkpoint with the log key, have each witness check and cosign it (witness state kept
    /// next to each witness key, so a witness refuses a fork), and write the bundle devices
    /// download. Development form: production witnesses run on their operators' machines.
    Publish {
        #[arg(long)]
        log: String,
        #[arg(long)]
        log_key: String,
        #[arg(long)]
        origin: String,
        #[arg(long)]
        witness_key: Vec<String>,
        #[arg(long)]
        release: String,
        #[arg(long)]
        out: String,
    },
    /// Check a bundle as a device would, against a policy (and optionally the checkpoint a
    /// device already accepted, from an earlier bundle).
    VerifyFederated {
        #[arg(long)]
        policy: String,
        #[arg(long)]
        since: Option<String>,
        bundle: String,
    },
}

#[derive(Subcommand)]
enum DirectoryCmd {
    /// Make the company's directory key: secret to --out (keep offline), public key to
    /// --out.pub.json (goes into the device management configuration as the pin).
    Keygen {
        #[arg(long)]
        out: String,
    },
    /// Sign a directory from a source file ({"tenant", "company", "entries", "policy"?,
    /// "emergency_keys"?}).
    Sign {
        #[arg(long)]
        key: String,
        #[arg(long)]
        source: String,
        #[arg(long)]
        serial: u64,
        #[arg(long, default_value_t = 30)]
        days: u64,
        /// Key ids to revoke (entry keys or device keys).
        #[arg(long)]
        revoke: Vec<String>,
        #[arg(long)]
        out: String,
    },
    /// Check a signed directory as a device would: against the pinned key and tenant and the
    /// public registry (whose root is given), listing entries left out because they would
    /// vouch for a public institution.
    Verify {
        #[arg(long)]
        key: String,
        #[arg(long)]
        tenant: String,
        /// The registry institution this is the staff directory of, if any.
        #[arg(long)]
        institution: Option<String>,
        #[arg(long)]
        root: String,
        #[arg(long)]
        registry: String,
        directory: String,
        /// Emergency stops to apply after verifying (as a device that has received them).
        #[arg(long)]
        stop: Vec<String>,
    },
    /// Add an entry to a directory source file, or replace the entry with the same id with
    /// --replace. The entry is checked against the directory format first.
    Add {
        #[arg(long)]
        source: String,
        /// The entry as JSON (id, name, role, numbers?, addresses?, domains?, keys?,
        /// safe_route, may_ask?).
        #[arg(long)]
        entry: String,
        #[arg(long)]
        replace: bool,
    },
    /// Remove the entry with this id from a directory source file.
    Remove {
        #[arg(long)]
        source: String,
        #[arg(long)]
        id: String,
    },
    /// Make an emergency key for stop notices: secret to --out (keep offline, apart from the
    /// directory key), public key to --out.pub.json (add it to the source's
    /// `emergency_keys`, then sign a new directory).
    EmergencyKeygen {
        #[arg(long)]
        out: String,
    },
    /// Sign an emergency stop that revokes keys (entry keys, employee device keys or the
    /// directory key) on every device that reads it, without waiting for a new directory.
    Stop {
        #[arg(long)]
        emergency_key: String,
        #[arg(long)]
        tenant: String,
        #[arg(long, required = true)]
        revoke: Vec<String>,
        #[arg(long)]
        out: String,
    },
}

fn directory_cmd(c: DirectoryCmd) -> Result<String, String> {
    use sentinel_trust::directory::{DirectoryBody, DirectoryPin, Policy, SignedDirectory, FORMAT};
    use sentinel_trust::hybrid::{HybridKeyPair, HybridPublic};
    use sentinel_trust::registry::SignedRegistry;
    let read = |p: &str| std::fs::read_to_string(p).map_err(|e| format!("{p}: {e}"));
    match c {
        DirectoryCmd::Keygen { out } => {
            if std::path::Path::new(&out).exists() {
                return Err(format!("{out} exists; not overwriting a directory key"));
            }
            let k = HybridKeyPair::generate();
            std::fs::write(&out, k.to_dev_string()).map_err(|e| e.to_string())?;
            let pub_path = format!("{out}.pub.json");
            std::fs::write(&pub_path, serde_json::to_string_pretty(&k.public()).unwrap()).map_err(|e| e.to_string())?;
            Ok(format!(
                "directory key written to {out} (secret: keep offline) and {pub_path} (the pin for device management)"
            ))
        }
        DirectoryCmd::Sign { key, source, serial, days, revoke, out } => {
            let k = HybridKeyPair::from_dev_string(read(&key)?.trim()).ok_or("not a directory key file")?;
            let src: serde_json::Value = serde_json::from_str(&read(&source)?).map_err(|e| e.to_string())?;
            let field = |n: &str| src.get(n).cloned().ok_or(format!("source has no {n}"));
            let t = now();
            let body = DirectoryBody {
                format: FORMAT,
                tenant: serde_json::from_value(field("tenant")?).map_err(|e| format!("tenant: {e}"))?,
                company: serde_json::from_value(field("company")?).map_err(|e| format!("company: {e}"))?,
                serial,
                issued_at: t,
                expires_at: t + days * 86_400,
                entries: serde_json::from_value(field("entries")?).map_err(|e| format!("entries: {e}"))?,
                revoked: revoke,
                emergency_keys: match src.get("emergency_keys") {
                    Some(v) => serde_json::from_value(v.clone()).map_err(|e| format!("emergency_keys: {e}"))?,
                    None => vec![],
                },
                policy: match src.get("policy") {
                    Some(v) => serde_json::from_value(v.clone()).map_err(|e| format!("policy: {e}"))?,
                    None => Policy::default(),
                },
            };
            let n = body.entries.len();
            let s = SignedDirectory::sign(&k, body);
            std::fs::write(&out, serde_json::to_string_pretty(&s).unwrap()).map_err(|e| e.to_string())?;
            Ok(format!("directory serial {serial} for {} with {n} entries written to {out}", s.body.tenant))
        }
        DirectoryCmd::Verify { key, tenant, institution, root, registry, directory, stop } => {
            let key: HybridPublic = serde_json::from_str(&read(&key)?).map_err(|e| e.to_string())?;
            let root: HybridPublic = serde_json::from_str(&read(&root)?).map_err(|e| e.to_string())?;
            let r: SignedRegistry = serde_json::from_str(&read(&registry)?).map_err(|e| e.to_string())?;
            let public = r.verify(&root, now(), None).map_err(|e| format!("registry refused: {e:?}"))?;
            let d: SignedDirectory = serde_json::from_str(&read(&directory)?).map_err(|e| e.to_string())?;
            let pin = DirectoryPin { tenant, key, institution };
            let mut v = d.verify(&pin, &public, now(), None).map_err(|e| format!("refused: {e:?}"))?;
            let mut msg = format!("valid: {} serial {}, {} entries", v.tenant(), v.serial(), v.entries().len());
            for f in &stop {
                let st: sentinel_trust::directory::SignedDirectoryStop =
                    serde_json::from_str(&read(f)?).map_err(|e| format!("{f}: {e}"))?;
                let added = v.apply_stop(&st).map_err(|e| format!("stop {f} refused: {e:?}"))?;
                msg.push_str(&format!("\nstop applied: {} key(s) revoked", added.len()));
            }
            for (id, why) in v.refused() {
                msg.push_str(&format!("\nleft out: {id} ({})", serde_json::to_value(why).unwrap().as_str().unwrap()));
            }
            Ok(msg)
        }
        DirectoryCmd::Add { source, entry, replace } => {
            use sentinel_trust::directory::Entry;
            let mut src: serde_json::Value = serde_json::from_str(&read(&source)?).map_err(|e| e.to_string())?;
            let e: Entry = serde_json::from_str(&entry).map_err(|e| format!("entry: {e}"))?;
            let list = src.get_mut("entries").and_then(|v| v.as_array_mut()).ok_or("source has no entries list")?;
            let at = list.iter().position(|x| x.get("id").and_then(|i| i.as_str()) == Some(e.id.as_str()));
            let id = e.id.clone();
            match (at, replace) {
                (Some(_), false) => return Err(format!("{id} is already in the directory; use --replace")),
                (Some(i), true) => list[i] = serde_json::to_value(&e).unwrap(),
                (None, true) => return Err(format!("{id} is not in the directory; nothing to replace")),
                (None, false) => list.push(serde_json::to_value(&e).unwrap()),
            }
            let n = list.len();
            std::fs::write(&source, serde_json::to_string_pretty(&src).unwrap()).map_err(|e| e.to_string())?;
            Ok(format!(
                "{} {id} in {source} ({n} entries); sign a new serial to publish it",
                if replace { "replaced" } else { "added" }
            ))
        }
        DirectoryCmd::Remove { source, id } => {
            let mut src: serde_json::Value = serde_json::from_str(&read(&source)?).map_err(|e| e.to_string())?;
            let list = src.get_mut("entries").and_then(|v| v.as_array_mut()).ok_or("source has no entries list")?;
            let before = list.len();
            list.retain(|x| x.get("id").and_then(|i| i.as_str()) != Some(id.as_str()));
            if list.len() == before {
                return Err(format!("{id} is not in the directory"));
            }
            let n = list.len();
            std::fs::write(&source, serde_json::to_string_pretty(&src).unwrap()).map_err(|e| e.to_string())?;
            Ok(format!(
                "removed {id} from {source} ({n} entries); sign a new serial to publish it, and revoke its keys with --revoke or a stop"
            ))
        }
        DirectoryCmd::EmergencyKeygen { out } => {
            if std::path::Path::new(&out).exists() {
                return Err(format!("{out} exists; not overwriting an emergency key"));
            }
            let k = sentinel_trust::sig::KeyPair::generate();
            std::fs::write(&out, k.secret_hex_dev_only()).map_err(|e| e.to_string())?;
            let pub_path = format!("{out}.pub.json");
            std::fs::write(&pub_path, serde_json::to_string_pretty(&k.public).unwrap()).map_err(|e| e.to_string())?;
            Ok(format!("emergency key written to {out} (secret: keep offline) and {pub_path} (add to emergency_keys)"))
        }
        DirectoryCmd::Stop { emergency_key, tenant, revoke, out } => {
            let k = sentinel_trust::sig::KeyPair::from_secret_hex(read(&emergency_key)?.trim())
                .ok_or("not an emergency key file")?;
            if revoke.len() > sentinel_trust::directory::STOP_MAX_REVOKE {
                return Err(format!("at most {} keys per stop", sentinel_trust::directory::STOP_MAX_REVOKE));
            }
            if !revoke.iter().all(|r| r.len() == 64 && sentinel_trust::canonical_hex(r)) {
                return Err("each --revoke is a key id: 64 lower-case hex characters".into());
            }
            let s = sentinel_trust::directory::SignedDirectoryStop::sign(&k, &tenant, &revoke, now());
            std::fs::write(&out, serde_json::to_string_pretty(&s).unwrap()).map_err(|e| e.to_string())?;
            Ok(format!("stop for {tenant} revoking {} key(s) written to {out}", s.stop.revoke.len()))
        }
    }
}

/// Optional in a registry source: the oldest app build each platform may still use
/// (docs/REGISTRY-RELEASES.md, "Minimum app versions"), sorted by platform as devices require.
fn min_app_versions(src: &serde_json::Value) -> Result<Vec<sentinel_trust::registry::MinAppVersion>, String> {
    let mut v: Vec<sentinel_trust::registry::MinAppVersion> = match src.get("min_app_versions") {
        Some(v) => serde_json::from_value(v.clone()).map_err(|e| format!("min_app_versions: {e}"))?,
        None => vec![],
    };
    v.sort_by(|a, b| a.platform.cmp(&b.platform));
    Ok(v)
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
        RegistryCmd::Sign { root_key, source, serial, days, advisory_key, billing_key, revoke, emergency_key, out } => {
            let root = HybridKeyPair::from_dev_string(read(&root_key)?.trim()).ok_or("not a root key file")?;
            let src: serde_json::Value = serde_json::from_str(&read(&source)?).map_err(|e| e.to_string())?;
            let institutions: Vec<Institution> =
                serde_json::from_value(src["institutions"].clone()).map_err(|e| format!("institutions: {e}"))?;
            let mut advisory_keys = vec![];
            for f in &advisory_key {
                advisory_keys.push(serde_json::from_str(&read(f)?).map_err(|e| format!("{f}: {e}"))?);
            }
            let mut billing_keys = vec![];
            for f in &billing_key {
                billing_keys.push(serde_json::from_str(&read(f)?).map_err(|e| format!("{f}: {e}"))?);
            }
            let mut emergency_keys = vec![];
            for f in &emergency_key {
                emergency_keys.push(serde_json::from_str(&read(f)?).map_err(|e| format!("{f}: {e}"))?);
            }
            // optional: remote-access tools added since the apps were built (device safety)
            let remote_access: Vec<sentinel_trust::registry::RemoteTool> = match src.get("remote_access") {
                Some(v) => serde_json::from_value(v.clone()).map_err(|e| format!("remote_access: {e}"))?,
                None => vec![],
            };
            let min_app_versions = min_app_versions(&src)?;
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
                min_app_versions,
                remote_access,
                billing_keys,
                emergency_keys,
            };
            let signed = SignedRegistry::sign(&root, body);
            // check it the way a device will before writing it
            signed.verify(&root.public(), t, None).map_err(|r| format!("refused by the device check: {r:?}"))?;
            std::fs::write(&out, serde_json::to_string_pretty(&signed).unwrap()).map_err(|e| e.to_string())?;
            Ok(format!(
                "registry serial {serial} with {} institutions and {} added remote-access tools signed to {out}",
                signed.body.institutions.len(),
                signed.body.remote_access.len()
            ))
        }
        RegistryCmd::QuorumStart { source, serial, days, revoke, out } => {
            use sentinel_trust::transparency::QuorumRelease;
            let src: serde_json::Value = serde_json::from_str(&read(&source)?).map_err(|e| e.to_string())?;
            let institutions: Vec<Institution> =
                serde_json::from_value(src["institutions"].clone()).map_err(|e| format!("institutions: {e}"))?;
            let remote_access: Vec<sentinel_trust::registry::RemoteTool> = match src.get("remote_access") {
                Some(v) => serde_json::from_value(v.clone()).map_err(|e| format!("remote_access: {e}"))?,
                None => vec![],
            };
            let t = now();
            let body = RegistryBody {
                format: FORMAT,
                serial,
                issued_at: t,
                expires_at: t + days * 86_400,
                institutions,
                revoked: revoke,
                advisory_keys: vec![],
                min_app_versions: min_app_versions(&src)?,
                remote_access,
                billing_keys: vec![],
                emergency_keys: vec![],
            };
            let r = QuorumRelease::new(body);
            std::fs::write(&out, serde_json::to_string_pretty(&r).unwrap()).map_err(|e| e.to_string())?;
            Ok(format!(
                "unsigned release serial {serial} with {} institutions written to {out}",
                r.body.institutions.len()
            ))
        }
        RegistryCmd::QuorumSign { key, release } => {
            use sentinel_trust::transparency::QuorumRelease;
            let k = HybridKeyPair::from_dev_string(read(&key)?.trim()).ok_or("not a signer key file")?;
            let mut r: QuorumRelease = serde_json::from_str(&read(&release)?).map_err(|e| e.to_string())?;
            if r.sigs.iter().any(|s| s.signer == k.ec.public.id) {
                return Err("this signer already signed".into());
            }
            r.add_signature(&k);
            std::fs::write(&release, serde_json::to_string_pretty(&r).unwrap()).map_err(|e| e.to_string())?;
            Ok(format!("signed by {}; {} signature(s) now", k.ec.public.id, r.sigs.len()))
        }
        RegistryCmd::LogKeygen { out } => {
            if std::path::Path::new(&out).exists() {
                return Err(format!("{out} exists; not overwriting a key"));
            }
            let k = sentinel_trust::sig::KeyPair::generate();
            std::fs::write(&out, k.secret_hex_dev_only()).map_err(|e| e.to_string())?;
            let pub_path = format!("{out}.pub.json");
            std::fs::write(&pub_path, serde_json::to_string_pretty(&k.public).unwrap()).map_err(|e| e.to_string())?;
            Ok(format!("key written to {out} and {pub_path}"))
        }
        RegistryCmd::Policy { signer, threshold, log_key, origin, witness, witness_threshold, out } => {
            use sentinel_trust::transparency::FederationPolicy;
            let mut signers = vec![];
            for f in &signer {
                signers.push(serde_json::from_str(&read(f)?).map_err(|e| format!("{f}: {e}"))?);
            }
            let mut witnesses = vec![];
            for f in &witness {
                witnesses.push(serde_json::from_str(&read(f)?).map_err(|e| format!("{f}: {e}"))?);
            }
            let log = serde_json::from_str(&read(&log_key)?).map_err(|e| format!("{log_key}: {e}"))?;
            let p = FederationPolicy { signers, threshold, log, origin, witnesses, witness_threshold };
            if !p.well_formed() {
                return Err(
                    "policy refused: needs a threshold of at least 2 distinct signers and at least 1 witness".into()
                );
            }
            std::fs::write(&out, serde_json::to_string_pretty(&p).unwrap()).map_err(|e| e.to_string())?;
            Ok(format!(
                "policy: {threshold} of {} signers, {witness_threshold} of {} witnesses, written to {out}",
                signer.len(),
                witness.len()
            ))
        }
        RegistryCmd::Publish { log, log_key, origin, witness_key, release, out } => {
            use sentinel_trust::sig::KeyPair;
            use sentinel_trust::transparency::{CheckpointBody, Log, QuorumRelease, Witness};
            let new: QuorumRelease = serde_json::from_str(&read(&release)?).map_err(|e| e.to_string())?;
            let mut all: Vec<QuorumRelease> = match std::fs::read_to_string(&log) {
                Ok(t) => t
                    .lines()
                    .filter(|l| !l.trim().is_empty())
                    .map(serde_json::from_str)
                    .collect::<Result<_, _>>()
                    .map_err(|e| e.to_string())?,
                Err(_) => vec![],
            };
            let lk = KeyPair::from_secret_hex(read(&log_key)?.trim()).ok_or("not a log key file")?;
            all.push(new.clone());
            let l = Log::from_releases(lk, &origin, &all);
            let index = l.size() - 1;
            let mut cp = l.checkpoint(now());
            for wf in &witness_key {
                let wk = KeyPair::from_secret_hex(read(wf)?.trim()).ok_or("not a witness key file")?;
                let state = format!("{wf}.state.json");
                let last: Option<CheckpointBody> =
                    std::fs::read_to_string(&state).ok().and_then(|t| serde_json::from_str(&t).ok());
                let proof = last.as_ref().map(|c| l.consistency(c.size)).unwrap_or_default();
                let mut w = Witness { key: wk, log: l.key.public.clone(), origin: origin.clone(), last };
                let c = w.cosign(&cp, &proof).map_err(|r| format!("witness {wf} refused: {r:?}"))?;
                cp.cosigs.push(c);
                std::fs::write(&state, serde_json::to_string(&w.last).unwrap()).map_err(|e| e.to_string())?;
            }
            let b = l.bundle(&new, index, cp);
            let line = serde_json::to_string(&new).unwrap();
            let mut text = std::fs::read_to_string(&log).unwrap_or_default();
            text.push_str(&line);
            text.push('\n');
            std::fs::write(&log, text).map_err(|e| e.to_string())?;
            std::fs::write(&out, serde_json::to_string_pretty(&b).unwrap()).map_err(|e| e.to_string())?;
            Ok(format!("release serial {} logged at index {index}, checkpoint cosigned by {} witness(es), bundle written to {out}", new.body.serial, witness_key.len()))
        }
        RegistryCmd::VerifyFederated { policy, since, bundle } => {
            use sentinel_trust::transparency::{Accepted, Bundle, FederationPolicy};
            let p: FederationPolicy = serde_json::from_str(&read(&policy)?).map_err(|e| e.to_string())?;
            let b: Bundle = serde_json::from_str(&read(&bundle)?).map_err(|e| e.to_string())?;
            let prior = match &since {
                Some(f) => {
                    let earlier: Bundle = serde_json::from_str(&read(f)?).map_err(|e| e.to_string())?;
                    Accepted {
                        serial: Some(earlier.federated.release.body.serial),
                        checkpoint: Some(earlier.federated.checkpoint.body),
                    }
                }
                None => Accepted::default(),
            };
            let (r, kept) = b.verify(&p, now(), &prior).map_err(|e| format!("refused: {e:?}"))?;
            Ok(format!(
                "valid: serial {}, {} institutions, {} signers, log size {}",
                r.serial(),
                r.institutions().len(),
                b.federated.release.sigs.len(),
                kept.checkpoint.map(|c| c.size).unwrap_or(0)
            ))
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
        Cmd::VerifyCall { root, registry, enroll, service, oblivious, number, claimed } => {
            match verify_call(&root, &registry, &enroll, &service, oblivious.as_deref(), &number, &claimed) {
                Ok(v) => println!("{}", serde_json::to_string_pretty(&v).unwrap()),
                Err(e) => {
                    eprintln!("{e}");
                    std::process::exit(1);
                }
            }
        }
        Cmd::Directory(c) => match directory_cmd(c) {
            Ok(m) => println!("{m}"),
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(1);
            }
        },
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

fn http_get(url: &str) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let r = ureq::get(url).timeout(std::time::Duration::from_secs(15)).call().map_err(|e| format!("{url}: {e}"))?;
    let mut b = vec![];
    r.into_reader().take(4 << 20).read_to_end(&mut b).map_err(|e| e.to_string())?;
    Ok(b)
}

/// GET `path` on the service, directly or through the oblivious relay (RFC 9458).
fn service_get(service: &str, oblivious: Option<&str>, path: &str) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let Some(o) = oblivious else { return http_get(&format!("{service}{path}")) };
    let keys = http_get(&format!("{o}/ohttp-keys"))?;
    let (enc, pending) = sentinel_oblivious::request(&keys, "GET", path, "", &[]).map_err(|e| e.to_string())?;
    let r = ureq::post(&format!("{o}/"))
        .timeout(std::time::Duration::from_secs(15))
        .set("content-type", "message/ohttp-req")
        .send_bytes(&enc)
        .map_err(|e| format!("oblivious relay: {e}"))?;
    let mut b = vec![];
    r.into_reader().take(4 << 20).read_to_end(&mut b).map_err(|e| e.to_string())?;
    let (status, body) = pending.response(&b).map_err(|e| e.to_string())?;
    if !(200..300).contains(&status) {
        return Err(format!("{path}: status {status} through the oblivious relay"));
    }
    Ok(body)
}

fn verify_call(
    root: &str,
    registry: &str,
    enroll: &str,
    service: &str,
    oblivious: Option<&str>,
    number: &str,
    claimed: &str,
) -> Result<serde_json::Value, String> {
    use sentinel_trust::hybrid::HybridPublic;
    use sentinel_trust::registry::SignedRegistry;
    let read = |p: &str| std::fs::read_to_string(p).map_err(|e| format!("{p}: {e}"));
    let root: HybridPublic = serde_json::from_str(&read(root)?).map_err(|e| format!("root: {e}"))?;
    let reg: SignedRegistry = serde_json::from_str(&read(registry)?).map_err(|e| format!("registry: {e}"))?;
    let t = now();
    let mut s = Sentinel::new(root, &reg, t, Mode::Balanced).map_err(|e| format!("registry refused: {e:?}"))?;
    let (inst, secret) = sentinel_core::beacon::parse_enrollment_uri(enroll).ok_or("not an enrollment link")?;
    s.enroll(&inst, secret).map_err(|e| format!("enroll: {e:?}"))?;
    let path = format!("/v1/beacon/{inst}");
    let body = service_get(service.trim_end_matches('/'), oblivious.map(|o| o.trim_end_matches('/')), &path)?;
    let beacon = serde_json::from_slice(&body).map_err(|e| format!("beacon: {e}"))?;
    s.add_beacon(&beacon).map_err(|e| format!("beacon refused: {e:?}"))?;
    let (v, _) = s.verify_caller(number, claimed, t).map_err(|e| format!("{e:?}"))?;
    Ok(serde_json::json!({
        "institution": inst,
        "number": number,
        "through_oblivious_relay": oblivious.is_some(),
        "check": v,
    }))
}
