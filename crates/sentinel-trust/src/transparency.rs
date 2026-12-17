//! Registry transparency and federation (docs/spec/verified-contact.md, sections 7 and 8).
//!
//! A federated registry release is valid on a device only when:
//!
//! 1. at least `threshold` of the pinned signers (for example 2 of 3: K6 Labs, an independent
//!    operator, an institution council) signed it, each with a hybrid P-256 plus ML-DSA key;
//! 2. it is included in the registry transparency log, shown by an inclusion proof to a
//!    checkpoint the log signed and at least `witness_threshold` independent witnesses
//!    cosigned; and
//! 3. that checkpoint extends the last one this device accepted (a consistency proof), so
//!    the log cannot show this device a history different from everyone else's.
//!
//! Nothing here is new cryptography: the log is the Merkle tree of RFC 9162 (Certificate
//! Transparency version 2.0) with its inclusion and consistency proofs, checkpoints are
//! signed with the existing P-256 keys, and "threshold signing" is k-of-n independent
//! hybrid signatures (a multisignature policy, not a threshold signature scheme), so each
//! signer keeps its own key and no key share or dealer exists. All checks run offline.

use crate::hybrid::{self, HybridKeyPair, HybridPublic, HybridSig};
use crate::registry::{Registry, RegistryBody, SignedRegistry};
use crate::sig::{self, KeyPair, PublicKey};
use crate::{canon, canonical_hex, sha256, Reason};
use serde::{Deserialize, Serialize};

pub const FORMAT: u32 = 1;
/// Hybrid kind of a quorum signature, distinct from the single-root `registry` kind so a
/// signature made for one can never count as the other.
pub const QUORUM_KIND: &str = "registry-quorum";
const LEAF_LABEL: &str = "sentinel-registry-leaf/v1|";
const CHECKPOINT_LABEL: &str = "sentinel-checkpoint/v1|";
const COSIGN_LABEL: &str = "sentinel-cosign/v1|";
/// The longest inclusion or consistency proof a device accepts (a tree of 2^64 leaves).
pub const MAX_PROOF: usize = 64;

// ---------------------------------------------------------------- Merkle tree (RFC 9162)

pub type Hash = [u8; 32];

/// `HASH(0x00 || data)`.
pub fn leaf_hash(data: &[u8]) -> Hash {
    let mut v = Vec::with_capacity(data.len() + 1);
    v.push(0);
    v.extend_from_slice(data);
    sha256(v)
}

/// `HASH(0x01 || left || right)`.
pub fn node_hash(l: &Hash, r: &Hash) -> Hash {
    let mut v = [0u8; 65];
    v[0] = 1;
    v[1..33].copy_from_slice(l);
    v[33..].copy_from_slice(r);
    sha256(v)
}

/// Largest power of two smaller than `n` (n > 1).
fn split(n: usize) -> usize {
    let mut k = 1;
    while k << 1 < n {
        k <<= 1;
    }
    k
}

/// Merkle tree head over leaf hashes (RFC 9162 section 2.1.1).
pub fn root_of(leaves: &[Hash]) -> Hash {
    match leaves.len() {
        0 => sha256(b""),
        1 => leaves[0],
        n => {
            let k = split(n);
            node_hash(&root_of(&leaves[..k]), &root_of(&leaves[k..]))
        }
    }
}

/// Inclusion path of leaf `m` (section 2.1.3.1).
pub fn inclusion_path(m: usize, leaves: &[Hash]) -> Vec<Hash> {
    let n = leaves.len();
    if n <= 1 {
        return vec![];
    }
    let k = split(n);
    if m < k {
        let mut p = inclusion_path(m, &leaves[..k]);
        p.push(root_of(&leaves[k..]));
        p
    } else {
        let mut p = inclusion_path(m - k, &leaves[k..]);
        p.push(root_of(&leaves[..k]));
        p
    }
}

/// Consistency proof between the first `m` leaves and all of them (section 2.1.4.1).
pub fn consistency_path(m: usize, leaves: &[Hash]) -> Vec<Hash> {
    fn sub(m: usize, d: &[Hash], b: bool) -> Vec<Hash> {
        let n = d.len();
        if m == n {
            return if b { vec![] } else { vec![root_of(d)] };
        }
        let k = split(n);
        if m <= k {
            let mut p = sub(m, &d[..k], b);
            p.push(root_of(&d[k..]));
            p
        } else {
            let mut p = sub(m - k, &d[k..], false);
            p.push(root_of(&d[..k]));
            p
        }
    }
    if m == 0 || m > leaves.len() {
        return vec![];
    }
    sub(m, leaves, true)
}

/// Verify an inclusion proof (section 2.1.3.2).
pub fn verify_inclusion(index: u64, size: u64, leaf: &Hash, path: &[Hash], root: &Hash) -> bool {
    if index >= size || path.len() > MAX_PROOF {
        return false;
    }
    let (mut f, mut s) = (index, size - 1);
    let mut r = *leaf;
    for p in path {
        if s == 0 {
            return false;
        }
        if f & 1 == 1 || f == s {
            r = node_hash(p, &r);
            while f & 1 == 0 && f != 0 {
                f >>= 1;
                s >>= 1;
            }
        } else {
            r = node_hash(&r, p);
        }
        f >>= 1;
        s >>= 1;
    }
    s == 0 && &r == root
}

/// Verify a consistency proof that the tree of size `first` (root `first_root`) is a prefix
/// of the tree of size `second` (root `second_root`) (section 2.1.4.2).
pub fn verify_consistency(first: u64, second: u64, first_root: &Hash, second_root: &Hash, path: &[Hash]) -> bool {
    if first > second || path.len() > MAX_PROOF {
        return false;
    }
    if first == second {
        return path.is_empty() && first_root == second_root;
    }
    if first == 0 {
        // the empty tree is a prefix of every tree
        return path.is_empty();
    }
    if path.is_empty() {
        return false;
    }
    let mut proof: Vec<Hash> = Vec::with_capacity(path.len() + 1);
    if first.is_power_of_two() {
        proof.push(*first_root);
    }
    proof.extend_from_slice(path);
    let (mut f, mut s) = (first - 1, second - 1);
    while f & 1 == 1 {
        f >>= 1;
        s >>= 1;
    }
    let (mut fr, mut sr) = (proof[0], proof[0]);
    for c in &proof[1..] {
        if s == 0 {
            return false;
        }
        if f & 1 == 1 || f == s {
            fr = node_hash(c, &fr);
            sr = node_hash(c, &sr);
            while f & 1 == 0 && f != 0 {
                f >>= 1;
                s >>= 1;
            }
        } else {
            sr = node_hash(&sr, c);
        }
        f >>= 1;
        s >>= 1;
    }
    &fr == first_root && &sr == second_root && s == 0
}

// ---------------------------------------------------------------- checkpoints and witnesses

/// What the log commits to at one moment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckpointBody {
    pub format: u32,
    /// Names the log, so a checkpoint of another log can never be presented as this one.
    pub origin: String,
    pub size: u64,
    /// Root hash, lower-case hex.
    pub root: String,
    pub timestamp: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cosignature {
    /// Witness key id.
    pub witness: String,
    pub sig: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedCheckpoint {
    pub body: CheckpointBody,
    /// The log's P-256 signature over `sentinel-checkpoint/v1|` + canonical body.
    pub sig: String,
    /// Witness signatures over `sentinel-cosign/v1|` + canonical body.
    pub cosigs: Vec<Cosignature>,
}

fn decode(h: &str) -> Option<Hash> {
    if h.len() != 64 || !canonical_hex(h) {
        return None;
    }
    hex::decode(h).ok()?.try_into().ok()
}

impl CheckpointBody {
    pub fn root_hash(&self) -> Option<Hash> {
        decode(&self.root)
    }
}

/// A witness: it cosigns a checkpoint only after checking the log's signature and that the
/// new tree extends the last one it cosigned. Several independent witnesses make a split
/// view (one history for some devices, another for the rest) need all of them to collude.
pub struct Witness {
    pub key: KeyPair,
    pub log: PublicKey,
    pub origin: String,
    /// The last checkpoint this witness cosigned.
    pub last: Option<CheckpointBody>,
}

impl Witness {
    pub fn cosign(&mut self, cp: &SignedCheckpoint, consistency: &[Hash]) -> Result<Cosignature, Reason> {
        let b = &cp.body;
        if b.format != FORMAT || b.origin != self.origin {
            return Err(Reason::Malformed);
        }
        if !sig::verify(&self.log, format!("{CHECKPOINT_LABEL}{}", canon(b)), &cp.sig) {
            return Err(Reason::BadSignature);
        }
        let root = b.root_hash().ok_or(Reason::Malformed)?;
        if let Some(prev) = &self.last {
            let prev_root = prev.root_hash().ok_or(Reason::Malformed)?;
            if b.size < prev.size || b.timestamp < prev.timestamp {
                return Err(Reason::Stale);
            }
            if !verify_consistency(prev.size, b.size, &prev_root, &root, consistency) {
                return Err(Reason::NotLogged);
            }
        }
        self.last = Some(b.clone());
        Ok(Cosignature {
            witness: self.key.public.id.clone(),
            sig: self.key.sign(format!("{COSIGN_LABEL}{}", canon(b))),
        })
    }
}

// ---------------------------------------------------------------- the log

/// An append-only log of registry releases. The server side keeps every leaf; devices keep
/// only the last checkpoint they accepted.
pub struct Log {
    pub key: KeyPair,
    pub origin: String,
    leaves: Vec<Hash>,
}

impl Log {
    pub fn new(key: KeyPair, origin: &str) -> Self {
        Self { key, origin: origin.into(), leaves: vec![] }
    }
    pub fn size(&self) -> u64 {
        self.leaves.len() as u64
    }
    /// Append a release; returns its index.
    pub fn append(&mut self, release: &QuorumRelease) -> u64 {
        self.leaves.push(release.leaf());
        self.size() - 1
    }
    pub fn checkpoint(&self, timestamp: u64) -> SignedCheckpoint {
        let body = CheckpointBody {
            format: FORMAT,
            origin: self.origin.clone(),
            size: self.size(),
            root: hex::encode(root_of(&self.leaves)),
            timestamp,
        };
        let sig = self.key.sign(format!("{CHECKPOINT_LABEL}{}", canon(&body)));
        SignedCheckpoint { body, sig, cosigs: vec![] }
    }
    pub fn inclusion(&self, index: u64) -> Vec<String> {
        inclusion_path(index as usize, &self.leaves).iter().map(hex::encode).collect()
    }
    pub fn consistency(&self, first: u64) -> Vec<Hash> {
        consistency_path(first as usize, &self.leaves)
    }
}

// ---------------------------------------------------------------- policy and release

/// What the app pins at build time, in place of the single registry root.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FederationPolicy {
    /// The registry signers (for example K6 Labs, an independent operator, an institution council).
    pub signers: Vec<HybridPublic>,
    /// How many distinct signers must sign a release.
    pub threshold: usize,
    pub log: PublicKey,
    pub origin: String,
    pub witnesses: Vec<PublicKey>,
    pub witness_threshold: usize,
}

impl FederationPolicy {
    /// A policy where one party alone can never sign or hide a release.
    pub fn well_formed(&self) -> bool {
        let distinct = |ids: Vec<&String>| {
            let mut v = ids.clone();
            v.sort();
            v.dedup();
            v.len() == ids.len()
        };
        self.threshold >= 2
            && self.threshold <= self.signers.len()
            && self.witness_threshold >= 1
            && self.witness_threshold <= self.witnesses.len()
            && distinct(self.signers.iter().map(|s| &s.ec.id).collect())
            && distinct(self.witnesses.iter().map(|w| &w.id).collect())
    }
}

/// A registry body plus the signers' signatures.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuorumRelease {
    pub body: RegistryBody,
    /// One hybrid signature per signer that signed, each over `registry-quorum`.
    pub sigs: Vec<QuorumSig>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuorumSig {
    /// The signer's P-256 key id.
    pub signer: String,
    pub sig: HybridSig,
}

impl QuorumRelease {
    pub fn new(mut body: RegistryBody) -> Self {
        body.revoked.sort();
        body.revoked.dedup();
        Self { body, sigs: vec![] }
    }
    /// One signer adds its signature (each signer runs this on its own machine).
    pub fn add_signature(&mut self, signer: &HybridKeyPair) {
        let sig = signer.sign(QUORUM_KIND, &canon(&self.body));
        self.sigs.push(QuorumSig { signer: signer.ec.public.id.clone(), sig });
    }
    /// The log leaf: the body and every signature, so the log also shows who signed.
    pub fn leaf(&self) -> Hash {
        leaf_hash(format!("{LEAF_LABEL}{}", canon(self)).as_bytes())
    }
}

/// What a device downloads: the release, its place in the log and the cosigned checkpoint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FederatedRegistry {
    pub format: u32,
    pub release: QuorumRelease,
    pub index: u64,
    pub inclusion: Vec<String>,
    pub checkpoint: SignedCheckpoint,
}

/// What a device keeps between updates.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Accepted {
    pub serial: Option<u64>,
    pub checkpoint: Option<CheckpointBody>,
}

impl FederatedRegistry {
    /// The device check, entirely offline. `consistency` proves the new checkpoint extends
    /// `prior.checkpoint` (served with the release; empty when the device has none or the
    /// size is unchanged). On success returns the registry and what to keep for next time.
    pub fn verify(
        &self,
        policy: &FederationPolicy,
        now: u64,
        prior: &Accepted,
        consistency: &[String],
    ) -> Result<(Registry, Accepted), Reason> {
        if self.format != FORMAT || !policy.well_formed() {
            return Err(Reason::Malformed);
        }
        // 1. quorum of distinct pinned signers
        let msg = canon(&self.release.body);
        let mut good: Vec<&str> = vec![];
        for q in &self.release.sigs {
            let Some(signer) = policy.signers.iter().find(|s| s.ec.id == q.signer) else {
                return Err(Reason::UnknownSigner);
            };
            if !hybrid::verify(signer, QUORUM_KIND, &msg, &q.sig) {
                return Err(Reason::BadSignature);
            }
            if !good.contains(&q.signer.as_str()) {
                good.push(&q.signer);
            }
        }
        if good.len() < policy.threshold {
            return Err(Reason::Quorum);
        }
        // 2. checkpoint signed by the log and cosigned by enough witnesses
        let cp = &self.checkpoint;
        if cp.body.format != FORMAT || cp.body.origin != policy.origin {
            return Err(Reason::Malformed);
        }
        let cmsg = canon(&cp.body);
        if !sig::verify(&policy.log, format!("{CHECKPOINT_LABEL}{cmsg}"), &cp.sig) {
            return Err(Reason::BadSignature);
        }
        let mut witnessed: Vec<&str> = vec![];
        let cosign_msg = format!("{COSIGN_LABEL}{cmsg}");
        for c in &cp.cosigs {
            let valid = policy.witnesses.iter().any(|w| w.id == c.witness && sig::verify(w, &cosign_msg, &c.sig));
            if valid && !witnessed.contains(&c.witness.as_str()) {
                witnessed.push(&c.witness);
            }
        }
        if witnessed.len() < policy.witness_threshold {
            return Err(Reason::NotLogged);
        }
        // 3. the release is in the log
        let root = cp.body.root_hash().ok_or(Reason::Malformed)?;
        let path = hashes(&self.inclusion)?;
        if !verify_inclusion(self.index, cp.body.size, &self.release.leaf(), &path, &root) {
            return Err(Reason::NotLogged);
        }
        // 4. the log did not fork away from what this device saw before
        if let Some(prev) = &prior.checkpoint {
            if prev.origin != cp.body.origin || cp.body.size < prev.size {
                return Err(Reason::Stale);
            }
            let prev_root = prev.root_hash().ok_or(Reason::Malformed)?;
            if !verify_consistency(prev.size, cp.body.size, &prev_root, &root, &hashes(consistency)?) {
                return Err(Reason::NotLogged);
            }
        }
        // 5. the usual registry checks (time, serial, structure)
        let registry = registry_checks(&self.release.body, now, prior.serial)?;
        Ok((registry, Accepted { serial: Some(self.release.body.serial), checkpoint: Some(cp.body.clone()) }))
    }
}

/// What a service serves and a device downloads: a federated release plus a consistency
/// proof from every earlier size of the log, so a device that accepted any earlier checkpoint
/// can check this one offline without asking for a proof made for it (which would tell the
/// server which release it had).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bundle {
    pub format: u32,
    pub federated: FederatedRegistry,
    /// Earlier log size (decimal) to the consistency proof from it to this checkpoint.
    pub consistency: std::collections::BTreeMap<String, Vec<String>>,
}

impl Bundle {
    /// The device check for a downloaded bundle (see [`FederatedRegistry::verify`]).
    pub fn verify(
        &self,
        policy: &FederationPolicy,
        now: u64,
        prior: &Accepted,
    ) -> Result<(Registry, Accepted), Reason> {
        if self.format != FORMAT || self.consistency.len() > 4096 {
            return Err(Reason::Malformed);
        }
        let proof = match &prior.checkpoint {
            Some(cp) if cp.size < self.federated.checkpoint.body.size => {
                self.consistency.get(&cp.size.to_string()).ok_or(Reason::NotLogged)?.as_slice()
            }
            _ => &[],
        };
        self.federated.verify(policy, now, prior, proof)
    }
}

impl Log {
    /// The log rebuilt from every release ever appended, oldest first.
    pub fn from_releases(key: KeyPair, origin: &str, releases: &[QuorumRelease]) -> Self {
        let mut l = Self::new(key, origin);
        for r in releases {
            l.append(r);
        }
        l
    }

    /// A bundle for the release at `index`, with a checkpoint cosigned elsewhere.
    pub fn bundle(&self, release: &QuorumRelease, index: u64, checkpoint: SignedCheckpoint) -> Bundle {
        let size = checkpoint.body.size;
        let consistency =
            (1..size).map(|m| (m.to_string(), self.consistency(m).iter().map(hex::encode).collect())).collect();
        Bundle {
            format: FORMAT,
            federated: FederatedRegistry {
                format: FORMAT,
                release: release.clone(),
                index,
                inclusion: self.inclusion(index),
                checkpoint,
            },
            consistency,
        }
    }
}

fn hashes(v: &[String]) -> Result<Vec<Hash>, Reason> {
    if v.len() > MAX_PROOF {
        return Err(Reason::Malformed);
    }
    v.iter().map(|h| decode(h).ok_or(Reason::Malformed)).collect()
}

/// Time, serial and structure checks shared with single-root releases.
fn registry_checks(body: &RegistryBody, now: u64, last_serial: Option<u64>) -> Result<Registry, Reason> {
    SignedRegistry::check_body(body, now, last_serial)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::tests::sample;

    /// Leaves and roots from the Certificate Transparency reference implementation's Merkle
    /// tree tests (RFC 6962 hashing, which RFC 9162 keeps).
    const CT_LEAVES: [&str; 8] =
        ["", "00", "10", "2021", "3031", "40414243", "5051525354555657", "606162636465666768696a6b6c6d6e6f"];
    const CT_ROOTS: [&str; 8] = [
        "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
        "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
        "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
        "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
        "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
        "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
        "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
        "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
    ];

    #[test]
    fn merkle_roots_match_the_certificate_transparency_vectors() {
        assert_eq!(hex::encode(root_of(&[])), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        let leaves: Vec<Hash> = CT_LEAVES.iter().map(|l| leaf_hash(&hex::decode(l).unwrap())).collect();
        for n in 1..=8 {
            assert_eq!(hex::encode(root_of(&leaves[..n])), CT_ROOTS[n - 1], "tree of {n}");
        }
    }

    #[test]
    fn every_inclusion_and_consistency_proof_verifies_and_no_wrong_one_does() {
        let leaves: Vec<Hash> = (0u32..40).map(|i| leaf_hash(&i.to_be_bytes())).collect();
        for n in 1..=leaves.len() {
            let root = root_of(&leaves[..n]);
            for m in 0..n {
                let p = inclusion_path(m, &leaves[..n]);
                assert!(verify_inclusion(m as u64, n as u64, &leaves[m], &p, &root), "inclusion {m} of {n}");
                // wrong leaf, wrong index, truncated or extended path
                assert!(!verify_inclusion(m as u64, n as u64, &leaf_hash(b"x"), &p, &root));
                if n > 1 {
                    let other = (m + 1) % n;
                    assert!(!verify_inclusion(other as u64, n as u64, &leaves[m], &p, &root));
                    // (A wrong size with the right root is not tested: RFC 9162 paths for n and
                    // n + 1 can have the same shape, so such a proof may verify. It cannot be
                    // used, because a checkpoint signs the size and the root together.)
                    assert!(!verify_inclusion(m as u64, n as u64, &leaves[m], &p[..p.len() - 1], &root));
                }
                let mut longer = p.clone();
                longer.push(leaves[0]);
                assert!(!verify_inclusion(m as u64, n as u64, &leaves[m], &longer, &root));
            }
            for m in 1..=n {
                let first_root = root_of(&leaves[..m]);
                let c = consistency_path(m, &leaves[..n]);
                assert!(verify_consistency(m as u64, n as u64, &first_root, &root, &c), "consistency {m} to {n}");
                if m < n {
                    // a forked history (one earlier leaf changed) is not consistent
                    let mut forked = leaves[..m].to_vec();
                    forked[0] = leaf_hash(b"forged");
                    assert!(!verify_consistency(m as u64, n as u64, &root_of(&forked), &root, &c), "fork {m} to {n}");
                    assert!(!verify_consistency(m as u64, n as u64, &first_root, &root_of(&leaves[..n - 1]), &c));
                }
            }
        }
    }

    struct World {
        signers: Vec<HybridKeyPair>,
        witnesses: Vec<Witness>,
        log: Log,
        policy: FederationPolicy,
    }

    fn world() -> World {
        let signers: Vec<HybridKeyPair> = (0..3).map(|_| HybridKeyPair::generate()).collect();
        let log = Log::new(KeyPair::generate(), "registry.sentinel.example/log");
        let witnesses: Vec<Witness> = (0..3)
            .map(|_| Witness {
                key: KeyPair::generate(),
                log: log.key.public.clone(),
                origin: log.origin.clone(),
                last: None,
            })
            .collect();
        let policy = FederationPolicy {
            signers: signers.iter().map(|s| s.public()).collect(),
            threshold: 2,
            log: log.key.public.clone(),
            origin: log.origin.clone(),
            witnesses: witnesses.iter().map(|w| w.key.public.clone()).collect(),
            witness_threshold: 2,
        };
        World { signers, witnesses, log, policy }
    }

    /// Sign by the given signers, log, checkpoint, cosign by the first `cosigners` witnesses.
    fn publish(w: &mut World, serial: u64, by: &[usize], cosigners: usize, at: u64) -> FederatedRegistry {
        let mut r = QuorumRelease::new(sample(&KeyPair::generate(), serial));
        for &i in by {
            r.add_signature(&w.signers[i]);
        }
        let index = w.log.append(&r);
        let mut cp = w.log.checkpoint(at);
        for wit in w.witnesses.iter_mut().take(cosigners) {
            let c = wit.last.as_ref().map(|l| w.log.consistency(l.size)).unwrap_or_default();
            cp.cosigs.push(wit.cosign(&cp, &c).unwrap());
        }
        FederatedRegistry { format: FORMAT, release: r, index, inclusion: w.log.inclusion(index), checkpoint: cp }
    }

    #[test]
    fn two_of_three_signers_and_two_witnesses_are_needed_and_enough() {
        let mut w = world();
        let fed = publish(&mut w, 1, &[0, 2], 2, 2_000);
        let (reg, kept) = fed.verify(&w.policy, 2_000, &Accepted::default(), &[]).unwrap();
        assert_eq!(reg.serial(), 1);
        assert_eq!(kept.checkpoint.as_ref().unwrap().size, 1);

        // one signer alone (or the same signer twice) is not a quorum
        let one = publish(&mut w, 2, &[1], 2, 2_001);
        assert_eq!(one.verify(&w.policy, 2_001, &kept, &[]).unwrap_err(), Reason::Quorum);
        let twice = publish(&mut w, 3, &[1, 1], 2, 2_002);
        assert_eq!(twice.verify(&w.policy, 2_002, &kept, &[]).unwrap_err(), Reason::Quorum);
        // a signer that is not pinned is refused by code, even alongside two real ones
        let mut stranger = publish(&mut w, 4, &[0, 1], 2, 2_003);
        let outsider = HybridKeyPair::generate();
        stranger.release.sigs.push(QuorumSig {
            signer: outsider.ec.public.id.clone(),
            sig: outsider.sign(QUORUM_KIND, &canon(&stranger.release.body)),
        });
        assert_eq!(stranger.verify(&w.policy, 2_003, &Accepted::default(), &[]).unwrap_err(), Reason::UnknownSigner);
        // a single-root `registry` signature does not count toward the quorum
        let mut cross = publish(&mut w, 5, &[0, 1], 2, 2_004);
        cross.release.sigs[1].sig = w.signers[1].sign("registry", &canon(&cross.release.body));
        assert_eq!(cross.verify(&w.policy, 2_004, &Accepted::default(), &[]).unwrap_err(), Reason::BadSignature);
        // one witness is not enough
        let lonely = publish(&mut w, 6, &[0, 1], 1, 2_005);
        assert_eq!(lonely.verify(&w.policy, 2_005, &Accepted::default(), &[]).unwrap_err(), Reason::NotLogged);
    }

    #[test]
    fn a_forged_or_unlogged_registry_is_refused_offline() {
        let mut w = world();
        let good = publish(&mut w, 1, &[0, 1], 3, 2_000);
        assert!(good.verify(&w.policy, 2_000, &Accepted::default(), &[]).is_ok());

        // forged: a number added after signing
        let mut forged = good.clone();
        forged.release.body.institutions[0].numbers.push("+1 555 0199".into());
        assert_eq!(forged.verify(&w.policy, 2_000, &Accepted::default(), &[]).unwrap_err(), Reason::BadSignature);

        // signed by a quorum but never logged: shown with the checkpoint of a log that holds
        // other releases, the inclusion proof fails
        let mut unlogged = good.clone();
        let mut hidden = QuorumRelease::new(sample(&KeyPair::generate(), 9));
        hidden.add_signature(&w.signers[0]);
        hidden.add_signature(&w.signers[1]);
        unlogged.release = hidden;
        assert_eq!(unlogged.verify(&w.policy, 2_000, &Accepted::default(), &[]).unwrap_err(), Reason::NotLogged);

        // a private log made by a thief holding the log key: its checkpoint has no witness
        // cosignatures, so it is refused even though everything else checks out
        let mut private = Log::new(KeyPair::from_secret_hex(&w.log.key.secret_hex_dev_only()).unwrap(), &w.log.origin);
        let idx = private.append(&unlogged.release);
        let secret = FederatedRegistry {
            format: FORMAT,
            release: unlogged.release.clone(),
            index: idx,
            inclusion: private.inclusion(idx),
            checkpoint: private.checkpoint(2_000),
        };
        assert_eq!(secret.verify(&w.policy, 2_000, &Accepted::default(), &[]).unwrap_err(), Reason::NotLogged);

        // a cosignature copied onto another checkpoint does not count
        let mut copied = secret.clone();
        copied.checkpoint.cosigs = good.checkpoint.cosigs.clone();
        assert_eq!(copied.verify(&w.policy, 2_000, &Accepted::default(), &[]).unwrap_err(), Reason::NotLogged);

        // a log of another origin
        let mut elsewhere = good.clone();
        elsewhere.checkpoint.body.origin = "other.example/log".into();
        assert_eq!(elsewhere.verify(&w.policy, 2_000, &Accepted::default(), &[]).unwrap_err(), Reason::Malformed);
    }

    #[test]
    fn a_device_only_moves_forward_along_one_history() {
        let mut w = world();
        let first = publish(&mut w, 1, &[0, 1], 2, 2_000);
        let (_, kept) = first.verify(&w.policy, 2_000, &Accepted::default(), &[]).unwrap();
        let second = publish(&mut w, 2, &[1, 2], 2, 2_100);
        let proof: Vec<String> = w.log.consistency(1).iter().map(hex::encode).collect();
        let (_, kept2) = second.verify(&w.policy, 2_100, &kept, &proof).unwrap();
        assert_eq!(kept2.checkpoint.as_ref().unwrap().size, 2);
        // no proof, a wrong proof, or going back to the older checkpoint are refused
        assert_eq!(second.verify(&w.policy, 2_100, &kept, &[]).unwrap_err(), Reason::NotLogged);
        let wrong = vec![hex::encode(leaf_hash(b"x"))];
        assert_eq!(second.verify(&w.policy, 2_100, &kept, &wrong).unwrap_err(), Reason::NotLogged);
        assert_eq!(first.verify(&w.policy, 2_100, &kept2, &[]).unwrap_err(), Reason::Stale);
        // malformed proof entries are refused by code
        assert_eq!(second.verify(&w.policy, 2_100, &kept, &["ZZ".into()]).unwrap_err(), Reason::Malformed);
    }

    #[test]
    fn witnesses_refuse_to_cosign_a_fork() {
        let mut w = world();
        publish(&mut w, 1, &[0, 1], 3, 2_000);
        publish(&mut w, 2, &[0, 1], 3, 2_100);
        // the log operator builds a second history of the same size with a different release
        let mut fork = Log::new(KeyPair::from_secret_hex(&w.log.key.secret_hex_dev_only()).unwrap(), &w.log.origin);
        for s in [1, 7, 8] {
            let mut r = QuorumRelease::new(sample(&KeyPair::generate(), s));
            r.add_signature(&w.signers[0]);
            r.add_signature(&w.signers[1]);
            fork.append(&r);
        }
        let cp = fork.checkpoint(2_200);
        let proof = fork.consistency(2);
        for wit in w.witnesses.iter_mut() {
            assert_eq!(wit.cosign(&cp, &proof).unwrap_err(), Reason::NotLogged);
        }
        // a checkpoint not signed by the log is refused
        let mut unsigned = w.log.checkpoint(2_300);
        unsigned.sig = KeyPair::generate().sign("x");
        assert_eq!(w.witnesses[0].cosign(&unsigned, &[]).unwrap_err(), Reason::BadSignature);
    }

    #[test]
    fn policies_where_one_party_decides_are_refused() {
        let w = world();
        let mut p = w.policy.clone();
        p.threshold = 1;
        assert!(!p.well_formed());
        let mut p = w.policy.clone();
        p.signers[1] = p.signers[0].clone();
        assert!(!p.well_formed(), "the same signer listed twice");
        let mut p = w.policy.clone();
        p.witness_threshold = 0;
        assert!(!p.well_formed());
        assert!(w.policy.well_formed());
    }
}
