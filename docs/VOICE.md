# Call voice check (synthetic voice detection)

Milestone 5: "A first synthetic voice model trained on public research datasets whose license allows commercial use, running inside the locked memory on desktop VoIP and meeting apps that allow audio access." Sign-off: "The voice model's detection and false-alarm rates on a held-out test set are reported and meet the target set at the start of the milestone."

## What it does

- **Desktop app, "Call voice check"**: listens to what the computer plays (the other side of a Zoom, Teams, WhatsApp or other call), 4-second windows, silent windows skipped. Windows: loopback of the default output (WASAPI). macOS 14.2 or later: Core Audio process tap. Linux: the default input (choose the output's monitor source).
- Each window goes to the engine (`check_voice`), which scores it **inside the erasure gate** and erases it, like a message; only the score leaves, with an erasure receipt. The capture buffer before the gate is zeroed after each hand-over. Nothing is recorded, saved or sent.
- **Call rule**: the call is flagged after two windows in a row score as synthetic, so one odd window (music, a cough, line noise) does not warn on its own.
- **Voice challenge** (with Fortress mode): Sentinel shows a fresh random phrase ("amber, tractor, 47, violin") to ask the caller to repeat; a recording cannot contain it, and the reply is scored. **Family code word**: agreed in person, kept only as a salted, slow hash in the OS key store; the user types what the caller said and Sentinel says whether it matches.

Phones: Android and iOS do not let an app hear call audio, so the voice check is desktop only. The code word and the challenge phrase work on any platform as prompts for the user.

## Data

ASVspoof 2019 logical access (University of Edinburgh, Open Data Commons Attribution License, commercial use allowed with attribution). A fixed sample (`scripts/voice/asvspoof2019-sample.tsv`, committed before any training): train 2,580 bona fide and 6,000 synthetic (attacks A01 to A06); dev 1,200 and 2,400 (same attacks, other speakers); **held-out eval 2,000 and 4,000 (attacks A07 to A19, most never seen in training, other speakers)**. Fetched by `scripts/voice/fetch_asvspoof.py` with range requests, without downloading the 7.6 GB archive.

Each training clip is used clean and once under a random call condition (phone band 8 kHz, or Opus at 16 kbit/s, a common VoIP codec), applied to both classes alike. Dev and eval are scored under all three conditions.

## Model v1 (replaced by v3): measured, held-out

140 statistics of linear-frequency cepstra and filter energies, one hidden layer of 32. Threshold set on dev at 2% of real speech flagged. `scripts/voice/train.py`, report `docs/voice-model-report.json`. Rust and Python agree to 1e-6 on real clips (`crates/sentinel-core/tests/voice_parity.rs`).

| Held-out eval (attacks A07 to A19) | Synthetic caught | Real speech flagged | Equal error rate |
|---|---|---|---|
| Clean | 45.0% | 0.55% | 20.6% |
| Phone band (8 kHz) | 27.1% | 2.5% | 31.8% |
| Opus 16 kbit/s | 27.7% | 2.2% | 27.0% |

On the attacks it was trained on (dev, clean) it catches 85% at 0.2% false alarms, so the drop on held-out attacks is the real measure of generalization. By attack (clean): A08, A09 above 99%; A16, A19, A07, A11, A14 between 54% and 75%; A10, A12, A13, A18 under 3%. These are per-window rates; the two-windows-in-a-row call rule lowers false alarms and also detection.

**This is not good enough to sign off.** No target was written down at the start of the milestone; it should be agreed now (a proposal: at least 80% caught at no more than 2% real speech flagged on the held-out set, clean audio).

## Model v2 (tried, not adopted)

The published ASVspoof 2019 baseline design: frame-level cepstra with deltas and two Gaussian mixtures of 512 components (`scripts/voice/train_gmm.py`). Chosen **after** seeing v1's held-out result, so the held-out set has now informed one design choice; the out-of-domain test below has not been used for any choice.

Result (`docs/voice-model-v2-report.json`, same held-out ASVspoof 2019 evaluation set, attacks not seen in training, 2,000 real and 4,000 synthetic clips):

| Held-out | v1 (shipped) equal error rate | v2 equal error rate | v2 caught at the dev threshold |
|---|---|---|---|
| Clean | 0.206 | 0.231 | 31%, 0% false alarms |
| Phone band | 0.318 | 0.307 | 38%, 3.5% false alarms |
| Opus 16 kHz | 0.270 | 0.248 | 35%, 0.7% false alarms |

v2 is worse on clean audio and only slightly better through a phone band or codec, so it was not adopted. Neither is near the proposed target (80% caught at 2% false alarms, clean). Per attack, both catch the same easy ones (A08, A09) and miss the same hard ones (A10, A12, A13, A16, A18), which points to the features, not the classifier: the next step is the small neural model on raw audio that the plan budgets a rented GPU for. The v2 weights are not kept in the repository; `scripts/voice/train_gmm.py` rebuilds them.

## Model v3 (shipped in this build): measured, held-out

A small convolutional network (24,865 weights) over 60 log filter-bank bands per 10 ms frame, 4 seconds: four blocks of 3x3 convolution, batch norm and pooling, then the mean and spread over time, then one linear layer. Trained on CPU in about an hour (`scripts/voice/extract_lfb.py`, `scripts/voice/train_cnn.py`, PyTorch), each training clip seen clean, through a phone band and through Opus. The epoch (29 of 30) and the threshold (2% of real dev speech flagged, all three conditions) were chosen on dev only. Report: `docs/voice-model-v3-report.json`.

| Held-out eval (attacks A07 to A19) | Synthetic caught | Real speech flagged | Equal error rate | v1 equal error rate |
|---|---|---|---|---|
| Clean | 49.9% | 0.2% | 17.8% | 20.6% |
| Phone band (8 kHz) | 47.0% | 4.4% | 25.4% | 31.8% |
| Opus 16 kbit/s | 48.2% | 2.4% | 18.6% | 27.0% |

Better than v1 in every condition, so it replaces v1. **Still well below the proposed target** (80% caught at 2% flagged, clean). By attack (clean): A07, A08, A09, A16, A19 at 96% to 100% (A16 was missed by v1 and v2), A17 85%, A13 35%; A10, A11, A12, A14, A15, A18 under 13%. The misses are mostly neural text-to-speech systems unlike anything in the training attacks, so more varied training data is the next lever, more than a bigger model.

Honesty notes: the held-out set has now informed two choices (trying v2, then v3), so it is no longer fully blind; the out-of-domain test below has informed none. On a phone band, v3 flags 4.4% of real speech, above the 2% the threshold was set for on dev.

How it runs: the Rust port (`crates/sentinel-core/src/voice_cnn.rs`) reads the weights in place (no heap memory of its own, since scoring runs inside the erasure gate) and matches PyTorch to 0.000002 in score and exactly in features on held-out clips (`examples/voice_cnn_parity.rs`; unit test against a stored clip). `tests/voice_gate.rs` scores six-second windows inside the gate on the desktop arena, erased with read-back, with the same score as outside it.

## Pretrained speech model probe (tried, not adopted)

`scripts/voice/extract_ssl.py`, `train_ssl_probe.py`: the pretrained facebook/wav2vec2-base (Apache 2.0, 94 million weights, revision 0b5b8e8), frozen, the mean over time of one layer, and a logistic regression on top, trained on clean training clips only. Layer (3) and threshold (2% of real dev speech flagged) chosen on dev. Report: `docs/voice-ssl-probe-report.json`.

| Held-out eval (attacks A07 to A19), clean | Synthetic caught | Real speech flagged | Equal error rate |
|---|---|---|---|
| v3 (shipped) | 49.9% | 0.2% | 17.8% |
| Probe | 98.3% | 1.95% | 1.8% |

Every held-out attack is caught at 99% or more except A10 (81%). On this set the probe meets the proposed target. The out-of-domain test below shows that this does not carry over to other recordings, so it is **not adopted**. The held-out set has now informed three choices.

## Out-of-domain test: measured

`scripts/voice/ood_compare.py`: 300 LibriSpeech test-clean recordings (audiobooks, CC BY 4.0) against the same 300 sentences read by Microsoft Edge neural text-to-speech voices (47 English voices in turn), 6 seconds each. Neither model was trained or tuned on any of it; each uses its own dev threshold. The generated audio is used for testing only and is not committed. Report: `docs/voice-ood-report.json`.

| Out of domain | v3 caught | v3 real flagged | v3 equal error rate | Probe caught | Probe real flagged | Probe equal error rate |
|---|---|---|---|---|---|---|
| Clean | 0.3% | 3.0% | 24% | 99.7% | 62.7% | 13.7% |
| Phone band | 3.0% | 1.3% | 32% | 100% | 93% | 22% |
| Opus 16 kbit/s | 0.3% | 2.7% | 41% | 100% | 93% | 17% |

**Neither model works on modern neural voices and ordinary recordings.** v3 lets nearly every Edge voice through. The probe ranks clips better (lower equal error rate) but flags most real audiobook speech, because it learned what ASVspoof 2019's recordings sound like rather than what synthetic speech sounds like (the probe was trained on clean audio only, so its phone and Opus columns are also outside its training conditions). Both models were trained on one corpus of real speech (VCTK recordings) and 2019-era synthesis; the fix is training data from many recording settings and modern generators whose licences allow commercial use, with a second unseen generator kept back as the blind test, because the Edge voices have now informed this decision.

## Model v4 candidates (tried, not adopted yet): measured

Plan, data and blind test fixed before training: `docs/VOICE-V4-PLAN.md`. Run on a rented GPU (Runpod A40, about 2 hours, 1.41 USD) with `scripts/voice/gpu_run.sh`. Two candidates, each with its threshold chosen on dev only (2% of real dev clips flagged); every test set scored once. Report: `docs/voice-model-v4-report.json`. Weights are not committed (not adopted).

- **v4-cnn**: v3's small on-device model (25k weights) retrained on the v4 data.
- **v4-ssl**: wav2vec2-base (95M weights, frozen) with a small trained head. Too large for the phone budget as is.

Blind test (Parler-TTS, never used in training, reading 300 LibriSpeech test-clean sentences against the 300 real recordings):

| Blind test | v3 caught / real flagged | v4-cnn caught / real flagged | v4-ssl caught / real flagged | v4-ssl equal error rate |
|---|---|---|---|---|
| Clean | 22% / 1.3% | 19% / 2.0% | **85% / 7.0%** | 12% |
| Phone band | 5% / 0% | 31% / 1.0% | **80% / 4.3%** | 12% |
| Opus 16 kbit/s | 6% / 1.3% | 25% / 1.0% | **90% / 10.7%** | 10% |

Other test sets (both informed earlier decisions, so weaker evidence than the blind test):

| Set, condition | v3 caught / flagged | v4-ssl caught / flagged |
|---|---|---|
| ASVspoof 2019 attacks A07 to A19, clean | 50% / 0.25% | 92% / 0.2% |
| same, phone band | 47% / 4.4% | 89% / 0.15% |
| same, Opus | 48% / 2.4% | 93% / 0.45% |
| Microsoft Edge voices, clean | 0.3% / 3.0% | 97% / 6.7% |
| same, phone band | 1.3% / 1.3% | 96% / 3.7% |
| same, Opus | 0.7% / 2.7% | 97% / 11.7% |

**What this shows.** v4-ssl meets the 80% catch target on every set and condition, and on ASVspoof meets the 2% false-alarm target too. On ordinary audiobook recordings it flags too much real speech (4 to 12% against the 2% target), so it is not adopted. With 300 real clips per set, 7% means 21 recordings; the 95% interval is roughly 4 to 11%. Its weakest generators on dev are BigVGAN (10% caught) and SpeechT5 HiFi-GAN copies (75%). v4-cnn did not learn to generalise: the small model is not the path to the target on its own.

**Next (v5).** More varied real speech so ordinary recordings stop looking unusual (more speakers, rooms and microphones from commercially licensed corpora); fine-tune the speech model instead of freezing it; more BigVGAN copies; then distil the result into a model small enough for phones. The Parler blind test has now informed a decision, so v5 needs a new unseen generator as its blind test.

## Not built yet

| Item | Why |
|---|---|
| Rates meeting an agreed target | v3 is shipped (50% caught at 0.25% flagged, clean, held out; 0.3% of modern Edge voices caught out of domain). A pretrained-model probe met the target on the held-out set but flagged 63% of real audiobook speech out of domain, so it is not adopted. Next: more varied synthetic speech in training (newer neural voices, licensed for commercial use) and a larger model on a rented GPU, as the plan budgets; target proposed in docs/M1-SCOPE-CONFIRMATION.md |
| A larger model on licensed recordings | Later upgrade in the plan; needs a data licence |
| Per-app capture (only the calling app, not all system sound) | Windows process loopback and macOS per-app taps; current build hears all output |
