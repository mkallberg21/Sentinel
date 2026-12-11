//! Checks the Rust voice model v3 against PyTorch (scripts/voice/train_cnn.py output).
//!
//!   cargo run --release -p sentinel-core --example voice_cnn_parity -- WEIGHTS.bin VECTORS.json [AUDIO.f64 FRAMES.f32]
//!
//! VECTORS.json holds frames and the PyTorch score for a few held-out clips. The optional
//! pair checks the frame features too: raw 16 kHz samples (little-endian f64) and the frames
//! scripts/voice/extract_lfb.py computes for them (little-endian f32, band-major).
use sentinel_core::voice_cnn::{frames, Model};

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let weights = std::fs::read(&a[0]).unwrap();
    let model = Model::from_le_bytes(&weights).expect("weights layout");
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(&a[1]).unwrap()).unwrap();
    let mut worst = 0f32;
    for c in v["vectors"].as_array().unwrap() {
        let input: Vec<f32> = c["input"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|r| r.as_array().unwrap())
            .map(|x| x.as_f64().unwrap() as f32)
            .collect();
        let want = c["score"].as_f64().unwrap() as f32;
        let got = model.score(&input);
        worst = worst.max((got - want).abs());
        println!("{} pytorch {want:.5} rust {got:.5}", c["uid"].as_str().unwrap());
    }
    println!("largest score difference {worst:.6}");
    if a.len() == 4 {
        let audio: Vec<f64> =
            std::fs::read(&a[2]).unwrap().as_chunks::<8>().0.iter().map(|b| f64::from_le_bytes(*b)).collect();
        let want: Vec<f32> =
            std::fs::read(&a[3]).unwrap().as_chunks::<4>().0.iter().map(|b| f32::from_le_bytes(*b)).collect();
        let got = frames(&audio);
        let d = got.iter().zip(&want).map(|(g, w)| (g - w).abs()).fold(0f32, f32::max);
        println!("frames: {} values, largest difference {d:.6}", got.len());
        println!("score from rust frames {:.5}, from python frames {:.5}", model.score(&got), model.score(&want));
    }
}
