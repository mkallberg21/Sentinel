//! The Rust voice features and model match scripts/voice (features.py, train.py) on real
//! ASVspoof 2019 audio: same 140 numbers, same score.

#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;

use sentinel_core::voice;

#[test]
fn features_and_scores_match_the_training_code() {
    let v: serde_json::Value = serde_json::from_str(include_str!("../testdata/voice-vectors.json")).unwrap();
    let cases = v.as_array().unwrap();
    assert!(cases.len() >= 4);
    for c in cases {
        let pcm: Vec<f64> =
            c["pcm16"].as_array().unwrap().iter().map(|x| x.as_i64().unwrap() as f64 / 32767.0).collect();
        let want: Vec<f64> = c["features"].as_array().unwrap().iter().map(|x| x.as_f64().unwrap()).collect();
        let got = voice::features(&pcm);
        assert_eq!(got.len(), want.len());
        for (i, (g, w)) in got.iter().zip(&want).enumerate() {
            assert!((g - w).abs() <= 1e-6 * w.abs().max(1.0), "{} feature {i}: {g} vs {w}", c["id"]);
        }
        let s = voice::score_features(&got);
        let ws = c["score"].as_f64().unwrap();
        assert!((s - ws).abs() < 1e-6, "{} score {s} vs {ws}", c["id"]);
        let bytes: Vec<u8> =
            c["pcm16"].as_array().unwrap().iter().flat_map(|x| (x.as_i64().unwrap() as i16).to_le_bytes()).collect();
        assert!((voice::score_pcm16_v1(&bytes).unwrap() - ws).abs() < 1e-6);
    }
}
