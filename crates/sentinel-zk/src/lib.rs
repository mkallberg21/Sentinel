//! Zero-knowledge predicate proofs over committed integers.
//!
//! Copied from Project ROBZ `crates/robz-zk/src/lib.rs` at commit 19a5928 (docs/PROVENANCE.md):
//! the Bulletproofs scheme only, with Sentinel's own domain strings so a proof made for one
//! product never verifies in the other.
//!
//! A [`Circuit`] declares integer variables, product relations and range constraints of
//! the form `linear combination of variables + constant` in `[0, 2^bits)`. Prover and
//! verifier build the identical circuit from public inputs; only the prover holds the
//! witness. The proof is:
//!
//! * a Pedersen commitment (Ristretto255) to every variable;
//! * a Sigma-protocol proof for every product relation `out = a * b`;
//! * aggregated Bulletproofs range proofs for every range constraint, each evaluated on
//!   the homomorphic combination of the variable commitments.
//!
//! Every challenge comes from a Merlin transcript that first absorbs the circuit digest
//! and a caller-supplied context (job nonce, predicate id, registry root, commitments
//! root), so a proof cannot be reused for another job, predicate or registry epoch.
//!
//! All randomness comes from the operating system (`OsRng`), never a thread-local
//! generator, so no generator state that could reproduce blinding factors outlives the
//! proving domain.
//!
//! Soundness of each product relation over the integers relies on both inputs being
//! range bounded; every statement in [`statements`] bounds them explicitly.

#![forbid(unsafe_code)]

use bulletproofs::{BulletproofGens, PedersenGens, RangeProof};
use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::Identity;
use merlin::Transcript;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Var(pub usize);

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Lin {
    pub terms: Vec<(Var, i64)>,
    pub c: i64,
}
impl Lin {
    pub fn var(v: Var) -> Self {
        Self { terms: vec![(v, 1)], c: 0 }
    }
    /// `v - k`
    pub fn minus_const(v: Var, k: i64) -> Self {
        Self { terms: vec![(v, 1)], c: -k }
    }
    /// `k - v`
    pub fn const_minus(k: i64, v: Var) -> Self {
        Self { terms: vec![(v, -1)], c: k }
    }
    pub fn new(terms: Vec<(Var, i64)>, c: i64) -> Self {
        Self { terms, c }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct RangeC {
    pub name: String,
    pub lin: Lin,
    pub bits: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct MulC {
    pub name: String,
    pub a: Var,
    pub b: Var,
    pub out: Var,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Circuit {
    pub names: Vec<String>,
    pub ranges: Vec<RangeC>,
    pub muls: Vec<MulC>,
}

impl Circuit {
    pub fn var(&mut self, name: impl Into<String>) -> Var {
        self.names.push(name.into());
        Var(self.names.len() - 1)
    }
    pub fn range(&mut self, name: impl Into<String>, lin: Lin, bits: usize) {
        assert!(matches!(bits, 8 | 16 | 32 | 64), "bits must be 8, 16, 32 or 64");
        self.ranges.push(RangeC { name: name.into(), lin, bits });
    }
    /// `lo <= v <= hi`
    pub fn between(&mut self, name: &str, v: Var, lo: i64, hi: i64, bits: usize) {
        self.range(format!("{name}>={lo}"), Lin::minus_const(v, lo), bits);
        self.range(format!("{name}<={hi}"), Lin::const_minus(hi, v), bits);
    }
    /// `a == b`, as two 8-bit ranges on the difference.
    pub fn equal(&mut self, name: &str, a: Lin, b: Lin) {
        let mut d1 = a.terms.clone();
        d1.extend(b.terms.iter().map(|(v, k)| (*v, -k)));
        let d2: Vec<(Var, i64)> = d1.iter().map(|(v, k)| (*v, -k)).collect();
        self.range(format!("{name}:eq+"), Lin::new(d1, a.c - b.c), 8);
        self.range(format!("{name}:eq-"), Lin::new(d2, b.c - a.c), 8);
    }
    pub fn mul(&mut self, name: impl Into<String>, a: Var, b: Var) -> Var {
        let name = name.into();
        let out = self.var(name.clone());
        self.muls.push(MulC { name, a, b, out });
        out
    }
    /// Digest of the circuit shape, absorbed into the transcript.
    pub fn digest(&self) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        Sha256::digest(serde_json::to_vec(self).unwrap()).into()
    }
}

/// Witness: one non-negative integer per variable. Zeroized on drop.
pub struct Witness {
    pub values: Vec<u64>,
}
impl Drop for Witness {
    fn drop(&mut self) {
        self.values.zeroize();
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct MulProof {
    a1: String,
    a2: String,
    z1: String,
    z2: String,
    z3: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct RangeChunk {
    pub bits: usize,
    /// Indices into `Circuit::ranges`.
    pub members: Vec<usize>,
    pub proof: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Proof {
    pub scheme: String,
    pub commitments: Vec<String>,
    pub muls: Vec<MulProof>,
    pub ranges: Vec<RangeChunk>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ZkError {
    /// The witness does not satisfy the named constraint: no proof can be generated.
    Unsatisfied(String),
    /// The proof does not verify; the string names the failing part.
    Invalid(String),
    Malformed(String),
}
impl std::fmt::Display for ZkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ZkError::Unsatisfied(s) => write!(f, "unsatisfied: {s}"),
            ZkError::Invalid(s) => write!(f, "invalid proof: {s}"),
            ZkError::Malformed(s) => write!(f, "malformed proof: {s}"),
        }
    }
}
impl std::error::Error for ZkError {}

pub const SCHEME: &str = "sentinel-zk/pedersen-ristretto255+bulletproofs+sigma-mul/v1";

const CHUNK: usize = 64;

fn sc(i: i64) -> Scalar {
    if i >= 0 {
        Scalar::from(i as u64)
    } else {
        -Scalar::from(i.unsigned_abs())
    }
}
fn enc(p: &RistrettoPoint) -> String {
    hex::encode(p.compress().as_bytes())
}
fn dec_point(h: &str) -> Result<RistrettoPoint, ZkError> {
    let b = hex::decode(h).map_err(|_| ZkError::Malformed("hex".into()))?;
    let c = CompressedRistretto::from_slice(&b).map_err(|_| ZkError::Malformed("point length".into()))?;
    c.decompress().ok_or_else(|| ZkError::Malformed("point".into()))
}
fn dec_scalar(h: &str) -> Result<Scalar, ZkError> {
    let b = hex::decode(h).map_err(|_| ZkError::Malformed("hex".into()))?;
    let a: [u8; 32] = b.try_into().map_err(|_| ZkError::Malformed("scalar length".into()))?;
    Option::from(Scalar::from_canonical_bytes(a)).ok_or_else(|| ZkError::Malformed("scalar".into()))
}
fn challenge(t: &mut Transcript, label: &'static [u8]) -> Scalar {
    let mut b = [0u8; 64];
    t.challenge_bytes(label, &mut b);
    Scalar::from_bytes_mod_order_wide(&b)
}

fn transcript(circuit: &Circuit, context: &[u8]) -> Transcript {
    let mut t = Transcript::new(b"sentinel-zk/v1");
    t.append_message(b"circuit", &circuit.digest());
    t.append_message(b"context", context);
    t
}

/// Group range constraints into chunks with a common bit width.
fn chunks(c: &Circuit) -> Vec<(usize, Vec<usize>)> {
    let mut out = Vec::new();
    for bits in [8usize, 16, 32, 64] {
        let idx: Vec<usize> = (0..c.ranges.len()).filter(|&i| c.ranges[i].bits == bits).collect();
        for ch in idx.chunks(CHUNK) {
            out.push((bits, ch.to_vec()));
        }
    }
    out
}

fn lin_point(lin: &Lin, cm: &[RistrettoPoint], pc: &PedersenGens) -> RistrettoPoint {
    let mut p = pc.B * sc(lin.c);
    for (v, k) in &lin.terms {
        p += cm[v.0] * sc(*k);
    }
    p
}

/// Check the witness against every constraint over the integers. Returns the name of
/// the first unsatisfied constraint.
pub fn check(circuit: &Circuit, witness: &Witness) -> Result<(), ZkError> {
    if witness.values.len() != circuit.names.len() {
        return Err(ZkError::Malformed(format!(
            "witness has {} values, circuit {}",
            witness.values.len(),
            circuit.names.len()
        )));
    }
    for m in &circuit.muls {
        let (a, b, o) = (witness.values[m.a.0] as u128, witness.values[m.b.0] as u128, witness.values[m.out.0] as u128);
        if a * b != o {
            return Err(ZkError::Unsatisfied(m.name.clone()));
        }
    }
    for r in &circuit.ranges {
        let v = lin_val(&r.lin, witness);
        if v < 0 || (r.bits < 64 && v >= 1i128 << r.bits) || v > u64::MAX as i128 {
            return Err(ZkError::Unsatisfied(r.name.clone()));
        }
    }
    Ok(())
}

fn lin_val(l: &Lin, w: &Witness) -> i128 {
    l.terms.iter().map(|(v, k)| w.values[v.0] as i128 * *k as i128).sum::<i128>() + l.c as i128
}

pub fn prove_with(
    circuit: &Circuit,
    witness: &Witness,
    context: &[u8],
    runner: &dyn ChunkRunner,
) -> Result<Proof, ZkError> {
    check(circuit, witness)?;
    let n = circuit.names.len();
    let pc = PedersenGens::default();
    let mut t = transcript(circuit, context);
    let mut blind: Vec<Scalar> = (0..n).map(|_| Scalar::random(&mut OsRng)).collect();
    let cm: Vec<RistrettoPoint> = (0..n).map(|i| pc.commit(Scalar::from(witness.values[i]), blind[i])).collect();
    let commitments: Vec<String> = cm.iter().map(enc).collect();
    for c in &commitments {
        t.append_message(b"C", c.as_bytes());
    }
    // product proofs: C_a = a*G + r_a*H and C_out = a*C_b + delta*H
    let mut muls = Vec::new();
    for m in &circuit.muls {
        let mut a = Scalar::from(witness.values[m.a.0]);
        let (ra, rb, ro) = (blind[m.a.0], blind[m.b.0], blind[m.out.0]);
        let mut delta = ro - a * rb;
        let (mut x1, mut x2, mut x3) =
            (Scalar::random(&mut OsRng), Scalar::random(&mut OsRng), Scalar::random(&mut OsRng));
        let a1 = pc.B * x1 + pc.B_blinding * x2;
        let a2 = cm[m.b.0] * x1 + pc.B_blinding * x3;
        t.append_message(b"mul", m.name.as_bytes());
        t.append_message(b"A1", enc(&a1).as_bytes());
        t.append_message(b"A2", enc(&a2).as_bytes());
        let c = challenge(&mut t, b"c-mul");
        muls.push(MulProof {
            a1: enc(&a1),
            a2: enc(&a2),
            z1: hex::encode((x1 + c * a).as_bytes()),
            z2: hex::encode((x2 + c * ra).as_bytes()),
            z3: hex::encode((x3 + c * delta).as_bytes()),
        });
        for s in [&mut a, &mut delta, &mut x1, &mut x2, &mut x3] {
            s.zeroize();
        }
    }
    // range proofs, aggregated per chunk. Each chunk gets its own fork of the transcript
    // (bound to everything absorbed so far plus the chunk index) so chunks can be proved
    // in parallel on the domain's cores.
    let plan = chunks(circuit);
    let gens = gens_for(&plan);
    let base = t;
    let blind_ref = &blind;
    let one = |ci: usize| -> Result<RangeChunk, ZkError> {
        let (bits, members) = &plan[ci];
        let (bits, m) = (*bits, members.len().next_power_of_two());
        let bp = &gens.iter().find(|g| g.0 == (bits, m)).unwrap().1;
        let mut vals: Vec<u64> = Vec::with_capacity(m);
        let mut bls: Vec<Scalar> = Vec::with_capacity(m);
        for &i in members {
            let r = &circuit.ranges[i];
            vals.push(lin_val(&r.lin, witness) as u64);
            let mut b = Scalar::ZERO;
            for (v, k) in &r.lin.terms {
                b += blind_ref[v.0] * sc(*k);
            }
            bls.push(b);
        }
        while vals.len() < m {
            vals.push(0);
            bls.push(Scalar::ZERO);
        }
        let mut tc = base.clone();
        tc.append_u64(b"range-chunk", ci as u64);
        let r = RangeProof::prove_multiple_with_rng(bp, &pc, &mut tc, &vals, &bls, bits, &mut OsRng)
            .map_err(|e| ZkError::Invalid(format!("range prover: {e:?}")));
        vals.zeroize();
        bls.zeroize();
        let (proof, _) = r?;
        Ok(RangeChunk { bits, members: members.clone(), proof: hex::encode(proof.to_bytes()) })
    };
    let ranges = runner.run(plan.len(), &one).into_iter().collect::<Result<Vec<_>, _>>()?;
    blind.zeroize();
    Ok(Proof { scheme: SCHEME.into(), commitments, muls, ranges })
}

fn gens_for(plan: &[(usize, Vec<usize>)]) -> Vec<((usize, usize), BulletproofGens)> {
    let mut g: Vec<((usize, usize), BulletproofGens)> = Vec::new();
    for (bits, members) in plan {
        let key = (*bits, members.len().next_power_of_two());
        if !g.iter().any(|x| x.0 == key) {
            g.push((key, BulletproofGens::new(key.0, key.1)));
        }
    }
    g
}

/// Runs independent range-proof chunks. The proving domain supplies a runner that uses
/// its own reserved cores, so every allocation stays in the domain arena.
pub trait ChunkRunner {
    fn run(
        &self,
        n: usize,
        f: &(dyn Fn(usize) -> Result<RangeChunk, ZkError> + Sync),
    ) -> Vec<Result<RangeChunk, ZkError>>;
}

pub struct Sequential;
impl ChunkRunner for Sequential {
    fn run(
        &self,
        n: usize,
        f: &(dyn Fn(usize) -> Result<RangeChunk, ZkError> + Sync),
    ) -> Vec<Result<RangeChunk, ZkError>> {
        (0..n).map(f).collect()
    }
}

pub fn prove(circuit: &Circuit, witness: &Witness, context: &[u8]) -> Result<Proof, ZkError> {
    prove_with(circuit, witness, context, &Sequential)
}

pub fn verify(circuit: &Circuit, proof: &Proof, context: &[u8]) -> Result<(), ZkError> {
    verify_par(circuit, proof, context, 1)
}

/// Verify, checking range chunks on up to `threads` threads. Verification handles no
/// secrets, so ordinary threads are fine.
pub fn verify_par(circuit: &Circuit, proof: &Proof, context: &[u8], threads: usize) -> Result<(), ZkError> {
    if proof.scheme != SCHEME {
        return Err(ZkError::Malformed("scheme".into()));
    }
    let n = circuit.names.len();
    if proof.commitments.len() != n || proof.muls.len() != circuit.muls.len() {
        return Err(ZkError::Malformed("shape".into()));
    }
    let pc = PedersenGens::default();
    let mut t = transcript(circuit, context);
    let cm: Vec<RistrettoPoint> = proof.commitments.iter().map(|c| dec_point(c)).collect::<Result<_, _>>()?;
    for c in &proof.commitments {
        t.append_message(b"C", c.as_bytes());
    }
    for (m, p) in circuit.muls.iter().zip(&proof.muls) {
        let (a1, a2) = (dec_point(&p.a1)?, dec_point(&p.a2)?);
        let (z1, z2, z3) = (dec_scalar(&p.z1)?, dec_scalar(&p.z2)?, dec_scalar(&p.z3)?);
        t.append_message(b"mul", m.name.as_bytes());
        t.append_message(b"A1", p.a1.as_bytes());
        t.append_message(b"A2", p.a2.as_bytes());
        let c = challenge(&mut t, b"c-mul");
        let ok1 = pc.B * z1 + pc.B_blinding * z2 == a1 + cm[m.a.0] * c;
        let ok2 = cm[m.b.0] * z1 + pc.B_blinding * z3 == a2 + cm[m.out.0] * c;
        if !(ok1 && ok2) {
            return Err(ZkError::Invalid(m.name.clone()));
        }
    }
    let expected = chunks(circuit);
    if expected.len() != proof.ranges.len() {
        return Err(ZkError::Malformed("range chunk count".into()));
    }
    for ((bits, members), ch) in expected.iter().zip(&proof.ranges) {
        if ch.bits != *bits || ch.members != *members {
            return Err(ZkError::Malformed("range chunk layout".into()));
        }
    }
    let gens = gens_for(&expected);
    let base = t;
    let one = |ci: usize| -> Result<(), ZkError> {
        let (bits, members) = &expected[ci];
        let (bits, m) = (*bits, members.len().next_power_of_two());
        let bp = &gens.iter().find(|g| g.0 == (bits, m)).unwrap().1;
        let mut pts: Vec<CompressedRistretto> =
            members.iter().map(|&i| lin_point(&circuit.ranges[i].lin, &cm, &pc).compress()).collect();
        while pts.len() < m {
            pts.push(RistrettoPoint::identity().compress());
        }
        let mut tc = base.clone();
        tc.append_u64(b"range-chunk", ci as u64);
        let ch = &proof.ranges[ci];
        let rp = RangeProof::from_bytes(&hex::decode(&ch.proof).map_err(|_| ZkError::Malformed("hex".into()))?)
            .map_err(|_| ZkError::Malformed("range proof bytes".into()))?;
        rp.verify_multiple_with_rng(bp, &pc, &mut tc, &pts, bits, &mut OsRng).map_err(|_| {
            let first = &circuit.ranges[members[0]].name;
            ZkError::Invalid(format!("range chunk of {} constraints ({bits}-bit, first: {first})", members.len()))
        })
    };
    let threads = threads.max(1).min(expected.len().max(1));
    let next = std::sync::atomic::AtomicUsize::new(0);
    let first_err: std::sync::Mutex<Option<(usize, ZkError)>> = std::sync::Mutex::new(None);
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| loop {
                let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if i >= expected.len() {
                    break;
                }
                if let Err(e) = one(i) {
                    let mut g = first_err.lock().unwrap();
                    if g.as_ref().map(|(j, _)| i < *j).unwrap_or(true) {
                        *g = Some((i, e));
                    }
                }
            });
        }
    });
    match first_err.into_inner().unwrap() {
        Some((_, e)) => Err(e),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn small() -> Circuit {
        let mut c = Circuit::default();
        let a = c.var("a");
        let b = c.var("b");
        c.between("a", a, 10, 100, 16);
        c.between("b", b, 0, 1000, 16);
        let p = c.mul("a*b", a, b);
        c.range("p<=5000", Lin::const_minus(5000, p), 32);
        c
    }
    #[test]
    fn honest_proof_verifies_and_is_context_bound() {
        let c = small();
        let p = prove(&c, &Witness { values: vec![20, 200, 4000] }, b"ctx").unwrap();
        assert_eq!(verify(&c, &p, b"ctx"), Ok(()));
        assert!(verify(&c, &p, b"other").is_err());
    }
    #[test]
    fn unsatisfied_is_named() {
        let c = small();
        assert_eq!(
            prove(&c, &Witness { values: vec![5, 200, 1000] }, b"x").unwrap_err(),
            ZkError::Unsatisfied("a>=10".into())
        );
        assert_eq!(
            prove(&c, &Witness { values: vec![20, 300, 6000] }, b"x").unwrap_err(),
            ZkError::Unsatisfied("p<=5000".into())
        );
        assert_eq!(
            prove(&c, &Witness { values: vec![20, 200, 4001] }, b"x").unwrap_err(),
            ZkError::Unsatisfied("a*b".into())
        );
    }
    #[test]
    fn tampering_is_caught() {
        let c = small();
        let p = prove(&c, &Witness { values: vec![20, 200, 4000] }, b"ctx").unwrap();
        let mut q = p.clone();
        q.commitments[0] = enc(&PedersenGens::default().commit(Scalar::from(5u64), Scalar::from(9u64)));
        assert!(verify(&c, &q, b"ctx").is_err());
        let mut q = p.clone();
        let mut b = hex::decode(&q.ranges[0].proof).unwrap();
        b[40] ^= 1;
        q.ranges[0].proof = hex::encode(b);
        assert!(verify(&c, &q, b"ctx").is_err());
        // a looser predicate cannot reuse the proof
        let mut c2 = c.clone();
        c2.ranges[0].lin.c = -5;
        assert!(verify(&c2, &p, b"ctx").is_err());
    }
    #[test]
    fn equality_constraint() {
        let mut c = Circuit::default();
        let a = c.var("a");
        let b = c.var("b");
        c.between("a", a, 0, 100, 8);
        c.between("b", b, 0, 100, 8);
        c.equal("a=b", Lin::var(a), Lin::var(b));
        assert!(prove(&c, &Witness { values: vec![7, 7] }, b"").is_ok());
        assert!(prove(&c, &Witness { values: vec![7, 8] }, b"").is_err());
    }
}
