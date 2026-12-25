//! Project Wycheproof vectors for ECDSA P-256 with SHA-256, through Sentinel's own strict
//! verifier (`sig::verify`: compressed SEC1 key, key id, canonical hex, 64-byte r || s), which
//! every institution key, pass, beacon, receipt and device signature goes through.
//! Vectors: `testdata/wycheproof-p256-sha256-p1363.json` (C2SP/wycheproof
//! `ecdsa_secp256r1_sha256_p1363_test.json`, hex lower-cased and nothing else changed): edge
//! cases of r and s, wrong lengths, the point at infinity, modified signatures and arithmetic
//! corner cases. Every "invalid" vector must be refused and every "valid" one accepted.

use p256::ecdsa::VerifyingKey;
use sentinel_trust::sig::{self, PublicKey};
use serde_json::Value;

#[test]
fn p256_verification_matches_wycheproof() {
    let v: Value = serde_json::from_str(include_str!("../testdata/wycheproof-p256-sha256-p1363.json")).unwrap();
    let (mut valid, mut invalid) = (0, 0);
    for g in v["groups"].as_array().unwrap() {
        let raw = hex::decode(g["uncompressed"].as_str().unwrap()).unwrap();
        let vk = VerifyingKey::from_sec1_bytes(&raw).expect("every Wycheproof key in this file is a valid point");
        let pk = PublicKey::from_sec1(vk.to_sec1_point(true).as_bytes());
        for t in g["tests"].as_array().unwrap() {
            let msg = hex::decode(t["msg"].as_str().unwrap()).unwrap();
            let got = sig::verify(&pk, &msg, t["sig"].as_str().unwrap());
            match t["result"].as_str().unwrap() {
                "valid" => {
                    assert!(got, "valid vector {} refused ({})", t["tcId"], t["flags"]);
                    valid += 1;
                }
                "invalid" => {
                    assert!(!got, "invalid vector {} accepted ({})", t["tcId"], t["flags"]);
                    invalid += 1;
                }
                other => panic!("vector {} has result {other}; decide how Sentinel treats it", t["tcId"]),
            }
        }
    }
    assert_eq!((valid, invalid), (173, 89), "every vector ran");
}
