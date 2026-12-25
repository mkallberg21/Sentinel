//! Project Wycheproof vectors for AES-256-GCM with a 96-bit nonce and 128-bit tag, the
//! parameters guardian alerts and the institution service's sealed state use, through the
//! same `aes-gcm` crate and calls. Vectors: `testdata/wycheproof-aes256gcm.json` (C2SP/wycheproof
//! `aes_gcm_test.json`, the matching group only, nothing else changed). Every "valid" vector
//! must encrypt to the expected ciphertext and tag and decrypt back; every "invalid" one (a
//! modified tag, ciphertext or nonce) must be refused.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use serde_json::Value;

#[test]
fn aes_256_gcm_matches_wycheproof() {
    let v: Value = serde_json::from_str(include_str!("../testdata/wycheproof-aes256gcm.json")).unwrap();
    let (mut valid, mut invalid) = (0, 0);
    for t in v["tests"].as_array().unwrap() {
        let h = |k: &str| hex::decode(t[k].as_str().unwrap()).unwrap();
        let (key, iv, aad, msg) = (h("key"), h("iv"), h("aad"), h("msg"));
        let mut sealed = h("ct");
        sealed.extend(h("tag"));
        let c = Aes256Gcm::new_from_slice(&key).unwrap();
        let nonce = Nonce::from_slice(&iv);
        let opened = c.decrypt(nonce, Payload { msg: &sealed, aad: &aad });
        match t["result"].as_str().unwrap() {
            "valid" => {
                assert_eq!(opened.as_deref().ok(), Some(&msg[..]), "valid vector {} did not open", t["tcId"]);
                assert_eq!(
                    c.encrypt(nonce, Payload { msg: &msg, aad: &aad }).unwrap(),
                    sealed,
                    "vector {} sealed differently",
                    t["tcId"]
                );
                valid += 1;
            }
            "invalid" => {
                assert!(opened.is_err(), "invalid vector {} opened ({})", t["tcId"], t["flags"]);
                invalid += 1;
            }
            other => panic!("vector {} has result {other}", t["tcId"]),
        }
    }
    assert_eq!((valid, invalid), (39, 27), "every vector ran");
}
