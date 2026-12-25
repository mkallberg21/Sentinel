//! NIST ACVP known-answer tests for ML-DSA signature verification (FIPS 204), at the exact
//! interface `pq.rs` uses: the `fips204` crate's pure ML-DSA-65 and ML-DSA-87 `verify` with a
//! context string. Vectors: `testdata/acvp-mldsa-sigver.json`, the "external, pure" test
//! groups of NIST's ACVP-Server `ML-DSA-sigVer-FIPS204` (prompt plus expected results), hex
//! lower-cased and nothing else changed. 30 cases: 6 valid signatures and 24 that must be
//! refused (changed message, signature, hint or commitment). Closes the gap named in
//! docs/audit/CRYPTO-AUDIT-PACK.md section 3.2.

use fips204::traits::{SerDes, Verifier};
use fips204::{ml_dsa_65, ml_dsa_87};
use serde_json::Value;

#[test]
fn ml_dsa_verification_matches_nist_acvp() {
    let v: Value = serde_json::from_str(include_str!("../testdata/acvp-mldsa-sigver.json")).unwrap();
    let (mut ran, mut valid) = (0, 0);
    for g in v["groups"].as_array().unwrap() {
        let set = g["parameterSet"].as_str().unwrap();
        for t in g["tests"].as_array().unwrap() {
            let h = |k: &str| hex::decode(t[k].as_str().unwrap()).unwrap();
            let (pk, msg, ctx, sig) = (h("pk"), h("message"), h("context"), h("signature"));
            let want = t["testPassed"].as_bool().unwrap();
            let got = match set {
                "ML-DSA-65" => {
                    let pk = ml_dsa_65::PublicKey::try_from_bytes(pk.try_into().unwrap()).unwrap();
                    <[u8; ml_dsa_65::SIG_LEN]>::try_from(sig).is_ok_and(|s| pk.verify(&msg, &s, &ctx))
                }
                "ML-DSA-87" => {
                    let pk = ml_dsa_87::PublicKey::try_from_bytes(pk.try_into().unwrap()).unwrap();
                    <[u8; ml_dsa_87::SIG_LEN]>::try_from(sig).is_ok_and(|s| pk.verify(&msg, &s, &ctx))
                }
                other => panic!("unexpected parameter set {other}"),
            };
            assert_eq!(got, want, "{set} test group {} case {}", g["tgId"], t["tcId"]);
            ran += 1;
            valid += want as usize;
        }
    }
    assert_eq!((ran, valid), (30, 6), "every vector ran");
}
