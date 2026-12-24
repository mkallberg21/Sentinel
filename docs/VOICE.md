# Call voice check (synthetic voice detection)

Milestone 5: "A first synthetic voice model trained on public research datasets whose license allows commercial use, running inside the locked memory on desktop VoIP and meeting apps that allow audio access." Sign-off: "The voice model's detection and false-alarm rates on a held-out test set are reported and meet the target set at the start of the milestone."

## What it does

- **Desktop app, "Call voice check"**: listens to what the computer plays (the other side of a Zoom, Teams, WhatsApp or other call), 4-second windows, silent windows skipped. Windows: loopback of the default output (WASAPI). macOS 14.2 or later: Core Audio process tap. Linux: the default input (choose the output's monitor source).
- Each window goes to the engine (`check_voice`), which scores it **inside the erasure gate** and erases it, like a message; only the score leaves, with an erasure receipt. The capture buffer before the gate is zeroed after each hand-over. Nothing is recorded, saved or sent.
- **Call rule**: the call is flagged after two windows in a row score as synthetic, so one odd window (music, a cough, line noise) does not warn on its own.
- **Voice challenge** (with Fortress mode): Sentinel shows a fresh random phrase ("amber, tractor, 47, violin") to ask the caller to repeat; a recording cannot contain it, and the reply is scored. **Family code word**: agreed in person, kept only as a salted, slow hash in the OS key store; the user types what the caller said and Sentinel says whether it matches.

Phones: Android and iOS do not let an app hear call audio, so the voice check is desktop only. The code word and the challenge phrase are in all three apps as prompts for the user ("Challenge a caller" on Android and iPhone; code word in the Android Keystore-encrypted store and the iPhone Keychain, as a salted hash only; tests `CallerChallengeOnDeviceTest` and `testCodeWordIsKeptAsAHashInTheKeychain`). On the phones the reply is not scored, because the app cannot hear the call.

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

## Model v5 candidates (none adopted): measured, every test set scored once

Plan, data, blind test and adoption rule fixed before training: `docs/VOICE-V5-PLAN.md`. Run on a rented GPU (Runpod A40, 13 December 2026, about 12 hours and about 7 USD, including four restarts for faults found on the pod and about an hour idle after it finished) with `scripts/voice/gpu_run_v5.sh`. Thresholds chosen on dev only. Report: `docs/voice-model-v5-report.json`. Weights are not committed (not adopted).

- **v5-frozen**: wav2vec2-base, frozen, with a small trained head (v4-ssl retrained on v5 data).
- **ft-base**: wav2vec2-base fine-tuned end to end (94M weights, 189 MB).
- **ft-xlsr**: XLS-R 300M fine-tuned end to end (315M weights, 631 MB).

Each cell: synthetic clips caught / real clips flagged. Target: at least 80% caught at no more than 2% flagged.

| Test set | Condition | v3 (shipped) | v5-frozen | ft-base | ft-xlsr |
|---|---|---|---|---|---|
| **Blind: Chatterbox clones of held-out people (300 clones, 300 real)** | clean | 29.3% / 1.7% | 43.3% / 6.0% | 80.7% / 6.0% | 98.7% / 3.3% |
|  | phone band | 2.3% / 5.3% | 28.7% / 4.7% | 82.0% / 11.7% | 98.3% / 16.0% |
|  | opus 16k | 11.7% / 1.3% | 29.3% / 8.7% | 72.0% / 6.0% | 97.7% / 9.7% |
| Parler against LibriSpeech (v4 blind test; informed v5 choices) | clean | 22.3% / 1.3% | 87.3% / 5.3% | 87.3% / 1.3% | 96.0% / 0.3% |
|  | phone band | 5.0% / 0.0% | 77.0% / 5.0% | 86.7% / 4.3% | 95.3% / 0.7% |
|  | opus 16k | 5.7% / 1.3% | 88.7% / 9.7% | 83.3% / 3.3% | 95.7% / 1.3% |
| ASVspoof 2019 attacks A07 to A19 (6,000) | clean | 49.9% / 0.2% | 94.5% / 0.2% | 93.5% / 0.1% | 96.8% / 0.0% |
|  | phone band | 47.0% / 4.4% | 91.8% / 0.4% | 93.1% / 0.0% | 98.3% / 0.0% |
|  | opus 16k | 48.2% / 2.4% | 95.5% / 0.5% | 93.0% / 0.3% | 97.9% / 0.0% |
| Microsoft Edge voices against real speech (600) | clean | 0.3% / 3.0% | 99.3% / 3.0% | 100.0% / 3.0% | 99.3% / 0.7% |
|  | phone band | 1.3% / 1.3% | 99.3% / 4.3% | 100.0% / 6.0% | 100.0% / 2.0% |
|  | opus 16k | 0.7% / 2.7% | 98.3% / 8.7% | 100.0% / 3.7% | 99.7% / 2.0% |

**Adoption rule** (plan): a v5 model replaces v3 only if, on the blind test in every condition, it flags at most 2% of real clips and catches more than v3. **No candidate passes.** The best, ft-xlsr, catches 98% of the unseen voice clones but flags 3.3% of real clips clean, 16% in the phone band and 9.7% after Opus. With 300 real clips, 16% is 48 recordings. v3 stays in the desktop app.

**What this shows.** Fine-tuning closed the catch gap: ft-xlsr meets the target on every set that informed earlier choices (95 to 100% caught at 0 to 2% flagged), and catches 98% of a cloning system it never saw. The remaining problem is real speech that does not sound like the training data: the blind real clips are meeting recordings (AMI) and public speech (People's Speech), and band-limiting them to phone quality makes them look synthetic to the model. Next: more real speech recorded in rooms and over phone lines in training, and a threshold rule checked per condition; then distilling, since even ft-base (94M weights) is far above the phone budget. The Chatterbox blind test has now informed a decision, so the next round needs a new unseen generator and speakers.

**Faults found on the pod, fixed in the scripts** (each cost a restart, none changed the data): ONNX Runtime started 96 threads against about 8 CPUs (Kokoro 8 times slower); OpenVoice at the pinned commit rejected its own watermark argument; MeloTTS needed a newer huggingface_hub; PyAV's resampler kept FFmpeg threads alive until garbage collection, which exhausted the pod's thread limit after 4 epochs.

## Model v6 candidates (none adopted): measured, every test set scored once

Plan, data, blind test and adoption rule fixed before training: `docs/VOICE-V6-PLAN.md` (committed before the run, with its amendments). Run on a rented GPU (Runpod A40, 13 to 14 December 2026, about 8 hours and about 4.85 USD, including two restarts for setup faults before any training) with `scripts/voice/gpu_run_v6.sh`. New in v6: real speech recorded in rooms and over phone lines (VoxPopuli, CC0; Multilingual LibriSpeech, CC BY 4.0) in training, two more phone conditions (G.711, and G.711 with 3% packet loss), and two thresholds per model, one for wide-band and one for narrow-band audio, each set on dev only so that 2% of that band's real dev clips are flagged. The band is measured from the audio alone (share of energy above 4.6 kHz under 1e-4 is narrow). Report: `docs/voice-model-v6-report.json`. Weights are not committed (not adopted).

- **ft-base**: wav2vec2-base fine-tuned end to end (epoch 6 chosen on dev).
- **ft-xlsr**: XLS-R 300M fine-tuned end to end (epoch 5 chosen on dev).

Each cell: synthetic clips caught / real clips flagged. Target: at least 80% caught at no more than 2% flagged. v5 ft-xlsr is scored on the same sets for comparison.

| Test set | Condition | v3 (shipped) | v5 ft-xlsr | v6 ft-base | v6 ft-xlsr |
|---|---|---|---|---|---|
| **Blind: Zonos clones of held-out VoxPopuli and MLS speakers (600 clones, 600 real)** | clean | 4.7% / 10.8% | 56.8% / 2.7% | 62.5% / 3.7% | 47.3% / 2.5% |
|  | phone band | 4.7% / 3.5% | 73.8% / 4.5% | 63.7% / 3.2% | 58.8% / 1.3% |
|  | opus 16k | 4.2% / 8.2% | 61.3% / 6.0% | 60.0% / 7.2% | 49.7% / 2.5% |
|  | g711 | 2.8% / 1.0% | 73.3% / 4.2% | 58.8% / 3.2% | 52.3% / 1.3% |
|  | g711 3% loss | 1.8% / 0.8% | 93.2% / 13.8% | 58.0% / 2.7% | 55.0% / 2.0% |
| ASVspoof 2019 attacks A07 to A19 (6,000) | clean | 49.9% / 0.2% | 96.8% / 0.0% | 94.6% / 0.1% | 97.9% / 0.0% |
|  | phone band | 47.0% / 4.4% | 98.3% / 0.0% | 93.1% / 0.0% | 98.2% / 0.0% |
|  | opus 16k | 48.2% / 2.4% | 97.9% / 0.0% | 94.3% / 0.2% | 98.3% / 0.1% |
|  | g711 | 47.8% / 5.3% | 98.4% / 0.0% | 93.6% / 0.1% | 98.0% / 0.0% |
|  | g711 3% loss | 47.0% / 5.5% | 99.6% / 5.1% | 94.4% / 0.2% | 99.0% / 0.1% |
| Microsoft Edge voices against real speech (600) | clean | 0.3% / 3.0% | 99.3% / 0.7% | 97.7% / 1.7% | 98.0% / 0.3% |
|  | phone band | 1.3% / 1.3% | 100.0% / 2.0% | 99.0% / 5.0% | 99.0% / 1.0% |
|  | opus 16k | 0.7% / 2.7% | 99.7% / 2.0% | 98.7% / 4.0% | 98.7% / 1.0% |
|  | g711 | 1.7% / 1.3% | 99.7% / 1.0% | 95.3% / 4.3% | 97.3% / 0.7% |
|  | g711 3% loss | 1.7% / 1.3% | 100.0% / 11.0% | 95.0% / 4.0% | 98.7% / 0.7% |

**Adoption rule** (plan): a v6 model replaces v3 only if, on the blind test in every condition, it flags at most 2% of real clips and catches more than v3. **No candidate passes.** v6 ft-xlsr flags at most 2% in the phone band, G.711 and G.711 with loss, but 15 of 600 real clips (2.5%) clean and 15 of 600 (2.5%) after Opus; the 2% limit is 12 clips. v6 ft-base flags 2.7 to 7.2%. The thresholds were set on dev before the test and are not moved after it: doing so would tune on the test. v3 stays in the desktop app.

**What this shows.** The v6 change worked on its own target: on the same blind set, v5 ft-xlsr flags 2.7 to 13.8% of real speech, v6 ft-xlsr 1.3 to 2.5%, and v6 ft-xlsr is the best candidate so far on ASVspoof (98 to 99% caught at 0 to 0.1% flagged) and on Edge voices (97 to 99% at 0.3 to 1.0%). But it catches only 47 to 59% of Zonos clones, a cloning system it never saw, against 98% of Chatterbox clones for v5 (a different blind set, so not a like-for-like comparison). So the false-alarm problem is close to closed and the open problem is generalising to new cloning systems at that false-alarm level. Next: more and newer cloning systems in training (Zonos itself may now be used, since this blind test has informed a decision), and a new unseen generator and new speakers for the v7 blind test. With 600 real clips, 2.5% is 15 recordings; the 95% interval is roughly 1.4 to 4.1%.

## Model v7 candidates (none adopted): measured, every test set scored once

Plan, data, blind test and adoption rule fixed before training: `docs/VOICE-V7-PLAN.md` (committed before the run, with its amendment recorded before any result). Run on a rented GPU (Runpod A40, 20 to 21 December 2026, about 11.2 hours and about 6.60 USD, including two restarts for setup faults before any training) with `scripts/voice/gpu_run_v7.sh`. New in v7: zero-shot voice clones in training (Zonos 1,251 and Chatterbox 1,248, each copying a v6 training speaker within that speaker's split), dev thresholds set at 1.5% of real dev clips flagged, and a new blind test: CosyVoice2, a cloning system never used in training, cloning 600 held-out speakers' real recordings (200 each from VoxPopuli, Multilingual LibriSpeech and LibriSpeech test-other), scored against those 600 real recordings. Report: `docs/voice-model-v7-report.json`, table written from it by `scripts/voice/render_report.py`. Weights are not committed (not adopted).

- **ft-base**: wav2vec2-base fine-tuned end to end (epoch 5 chosen on dev).
- **ft-xlsr**: XLS-R 300M fine-tuned end to end (epoch 6 chosen on dev).

Each cell: synthetic clips caught / real clips flagged. v6 ft-xlsr is scored on the same sets for comparison.

| Test set | Condition | v3 (shipped) | v6 ft-xlsr | v7 ft-base | v7 ft-xlsr |
|---|---|---|---|---|---|
| **Blind: CosyVoice2 clones of held-out VoxPopuli, MLS and LibriSpeech speakers (600 synthetic, 600 real)** | clean | 9.2% / 4.8% | 95.2% / 1.7% | 68.2% / 3.5% | 94.5% / 2.5% |
|  | phone band | 2.0% / 2.2% | 93.0% / 1.3% | 64.3% / 6.3% | 95.0% / 2.7% |
|  | opus 16k | 8.0% / 3.8% | 94.0% / 2.7% | 61.2% / 4.2% | 95.3% / 4.0% |
|  | g711 | 0.8% / 2.2% | 91.7% / 1.0% | 63.2% / 6.0% | 95.3% / 2.2% |
|  | g711 3% loss | 0.5% / 1.7% | 92.2% / 1.5% | 63.0% / 6.3% | 95.7% / 2.8% |
| ASVspoof 2019 attacks A07 to A19 (4,000 synthetic, 2,000 real) | clean | 49.9% / 0.2% | 97.9% / 0.0% | 88.8% / 0.0% | 97.6% / 0.0% |
|  | phone band | 47.0% / 4.4% | 98.2% / 0.0% | 88.2% / 0.0% | 98.4% / 0.0% |
|  | opus 16k | 48.2% / 2.4% | 98.3% / 0.1% | 88.1% / 0.2% | 98.9% / 0.0% |
|  | g711 | 47.8% / 5.3% | 98.0% / 0.0% | 89.6% / 0.1% | 98.7% / 0.0% |
|  | g711 3% loss | 47.0% / 5.5% | 99.0% / 0.1% | 90.3% / 0.1% | 99.3% / 0.1% |
| Microsoft Edge voices against real speech (300 synthetic, 300 real) | clean | 0.3% / 3.0% | 98.0% / 0.3% | 97.0% / 1.7% | 98.3% / 0.0% |
|  | phone band | 1.3% / 1.3% | 99.0% / 1.0% | 97.0% / 3.0% | 99.7% / 0.7% |
|  | opus 16k | 0.7% / 2.7% | 98.7% / 1.0% | 97.0% / 2.3% | 98.7% / 1.0% |
|  | g711 | 1.7% / 1.3% | 97.3% / 0.7% | 92.7% / 2.7% | 98.7% / 0.3% |
|  | g711 3% loss | 1.7% / 1.3% | 98.7% / 0.7% | 94.0% / 3.0% | 99.0% / 1.0% |

**Adoption rule** (plan): a v7 model replaces v3 only if, on the blind test in every condition, it flags at most 2% of real clips and catches more than v3. **No candidate passes.** v7 ft-xlsr flags 13 to 24 of 600 real clips (2.2 to 4.0%; the limit is 12) and v7 ft-base 21 to 38 (3.5 to 6.3%). The thresholds were set on dev before the test and are not moved after it. v3 stays in the desktop app.

**Signed milestone 5 target** (docs/M1-SCOPE-CONFIRMATION.md: at least 80% caught at no more than 2% flagged, held-out ASVspoof 2019, clean): met as written by v7 ft-xlsr (97.6% at 0.0%) and v7 ft-base (88.8% at 0.0%), as it was by v6 ft-xlsr. Not met by v3, the shipped model. Our own stricter blind-test rule is what keeps them out.

**What this shows.**
1. Catching unseen cloning systems is no longer the main problem on this test. v6 ft-xlsr, which never saw a zero-shot clone, catches 91.7 to 95.2% of CosyVoice2 clones; on v6's own blind test it caught only 47 to 59% of Zonos clones. Generalisation depends on the cloning system, so one blind generator per round is not enough to describe it.
2. Adding zero-shot clones of the training speakers did not help and raised false alarms. v7 ft-xlsr catches about the same share as v6 ft-xlsr (94.5 to 95.7%) but flags more real speech (2.2 to 4.0% against 1.0 to 2.7%).
3. The false alarms are concentrated in one source. On clean audio, real Multilingual LibriSpeech clips are flagged at 4.5% (v6 ft-xlsr) and 7.0% (v7 ft-xlsr), against 0.0% on LibriSpeech test-other and 0.5% on VoxPopuli for both. Diagnosis (`scripts/voice/diag_v7_real.py`, CPU, the 600 real blind clips only; it tunes nothing and changes no threshold; output `docs/voice-v7-real-diagnosis.json`): rescoring reproduced the run's counts exactly (v6 ft-xlsr 9 MLS, 1 VoxPopuli, 0 LibriSpeech; v7 ft-xlsr 14, 1, 0). Two things stand out. First, the flags cluster by speaker: 5 of the 42 MLS speakers hold all 9 v6 flags and 6 speakers all 14 v7 flags, one speaker with 4 of 5 clips flagged. Second, the flagged recordings are band-limited: the share of energy above 4.6 kHz is about a quarter of the unflagged MLS clips' (0.0015 to 0.0019 against 0.0077) and the frequency below which 99.9% of the energy lies is about 5.3 kHz against 6.8 kHz (LibriSpeech 7.2 kHz, VoxPopuli 6.4 kHz). Length, level, clipping and silence do not separate them. The likeliest reading is that these speakers' audiobook recordings were made or encoded with little high-frequency content, and the models treat missing high frequencies as a sign of synthesis. This matters beyond the test: real phone calls are band-limited too. Not established: what produced the band limit in those recordings. Next step, before any GPU spend: train with real speech band-limited at random cut-offs on the training split only, and judge it on a new blind set; these 600 clips have now been examined and must not be used to choose a model.
4. v6 ft-xlsr on this blind test passes the 2% limit in 4 of 5 conditions and misses on Opus (16 of 600, 2.7%). It was not a candidate in this round and failed its own blind test, so this does not change its status.

With 600 real clips, 2% is 12 recordings; the 95% interval around 16 flagged (2.7%) is roughly 1.6 to 4.3%, so the gap between passing and failing is a handful of recordings.

## Model v8 candidate (not adopted): measured, every test set scored once

Plan, data, blind test and adoption rule fixed before training: `docs/VOICE-V8-PLAN.md` (committed before the run, with amendment 1 recorded before any result). Run on a rented GPU (Runpod A40, 24 December 2026, about 7.8 hours and about 4.62 USD, no restarts) with `scripts/voice/gpu_run_v8.sh`. New in v8: v6's training data and recipe plus random band limiting (half of all training clips, real and synthetic alike, low-passed at a cut-off between 3.4 and 7 kHz before the channel), and a new blind test: Dia 1.6B, a cloning system never used in training, cloning 600 held-out speakers whose recordings no earlier round downloaded (200 each from unseen Multilingual LibriSpeech training shards, LibriSpeech train-clean-100 and Earnings-22 company earnings calls), 600 of 600 clones made, scored against those 600 real recordings. The band-limited real stratum (under 0.25% of energy above 4.6 kHz, chosen from the audio alone before scoring) holds 165 of the 600. Report: `docs/voice-model-v8-report.json`, table written from it by `scripts/voice/render_report.py`. Weights are not committed (not adopted).

- **ft-xlsr**: XLS-R 300M fine-tuned end to end with band limiting (epoch 5 chosen on dev).

Each cell: synthetic clips caught / real clips flagged. v7 ft-xlsr is scored on the same sets for comparison.

| Test set | Condition | v3 (shipped) | v7 ft-xlsr | v8 ft-xlsr |
|---|---|---|---|---|
| **Blind: Dia clones of held-out MLS, LibriSpeech and Earnings-22 speakers (600 synthetic, 600 real)** | clean | 27.0% / 7.8% | 94.2% / 18.2% | 82.7% / 16.8% |
|  | phone band | 2.5% / 0.8% | 93.7% / 19.0% | 82.2% / 16.5% |
|  | opus 16k | 9.0% / 4.2% | 93.8% / 19.5% | 78.2% / 17.0% |
|  | g711 | 2.7% / 1.0% | 93.7% / 18.2% | 81.3% / 15.7% |
|  | g711 3% loss | 2.8% / 0.8% | 94.3% / 19.2% | 82.2% / 16.0% |
| ASVspoof 2019 attacks A07 to A19 (4,000 synthetic, 2,000 real) | clean | 49.9% / 0.2% | 97.6% / 0.0% | 97.4% / 0.0% |
|  | phone band | 47.0% / 4.4% | 98.4% / 0.0% | 97.9% / 0.0% |
|  | opus 16k | 48.2% / 2.4% | 98.9% / 0.0% | 98.0% / 0.1% |
|  | g711 | 47.8% / 5.3% | 98.7% / 0.0% | 98.1% / 0.0% |
|  | g711 3% loss | 47.0% / 5.5% | 99.3% / 0.1% | 98.8% / 0.1% |
| Microsoft Edge voices against real speech (300 synthetic, 300 real) | clean | 0.3% / 3.0% | 98.3% / 0.0% | 99.3% / 0.3% |
|  | phone band | 1.3% / 1.3% | 99.7% / 0.7% | 99.7% / 1.0% |
|  | opus 16k | 0.7% / 2.7% | 98.7% / 1.0% | 99.3% / 1.0% |
|  | g711 | 1.7% / 1.3% | 98.7% / 0.3% | 97.7% / 0.7% |
|  | g711 3% loss | 1.7% / 1.3% | 99.0% / 1.0% | 99.0% / 0.7% |

**Adoption rule** (plan): v8 replaces v3 only if, on the blind test in every condition, it flags at most 2% of real clips, at most 2% of the band-limited stratum, and catches more than v3. **It does not pass.** It flags 94 to 102 of 600 real clips (15.7 to 17.0%; the limit is 12) and 12 to 14 of the 165 band-limited clips (the limit is 3). The thresholds were set on dev before the test and are not moved after it. v3 stays in the desktop app.

**Signed milestone 5 target** (docs/M1-SCOPE-CONFIRMATION.md: at least 80% caught at no more than 2% flagged, held-out ASVspoof 2019, clean): met as written by v8 ft-xlsr (97.4% at 0.0%), as by v6 and v7 ft-xlsr. Not met by v3, the shipped model. Our own stricter blind-test rule is what keeps it out.

**A data fault in this blind test (finding F-30), found after the run.** The decoder for parquet corpora scaled integer PCM only if the samples were still integers after mixing channels, so stereo 16-bit files came out about 32768 times too loud and were clipped to a square wave. 79 of the 200 real Earnings-22 clips (13 of 33 calls, stored as stereo 16-bit WAV) were such square waves, and both models flagged all 79, correctly in a sense: they were not speech. The Dia clones of those calls were made from equally broken references. Earlier rounds were not affected (their parquet sources are mono float; LibriSpeech is copied, not decoded). The verdict above stands: the test was scored once and the rule applied as fixed, and the corrected figures below still fail it.

**What this shows.** Diagnosis on the CPU, after the run, on the 200 real Earnings-22 clips only (`scripts/voice/diag_v8_calls.py`; it tunes nothing and changes no threshold; output `docs/voice-v8-calls-diagnosis.json` with the clips as scored and `docs/voice-v8-calls-diagnosis-redecoded.json` with the decoder fixed). Rescoring the clips as scored reproduced the run's counts exactly (v8 91, v7 98 of 200).
1. Real calls are still the hardest real speech, at about a fifth of what the run showed. Re-decoded correctly, v8 flags 22 of the 200 real Earnings-22 clips (11.0%) and v7 ft-xlsr 29 (14.5%), against 1.5% on LibriSpeech and 3.5 to 4.0% on Multilingual LibriSpeech. With the corrected call clips, v8 would flag about 32 of 600 real blind clips on clean audio (5.3%); the limit is 12.
2. The remaining call false alarms are mostly phone-band audio. Of the 22 flagged correctly decoded calls, 91% are narrow band, against 67% of the unflagged; the flags are spread over 12 of the 33 calls (at most 4 of 6 clips in one call), not concentrated in a few. Level, clipping, noise floor and dynamic range do not separate flagged from unflagged clips.
3. Band limiting in training helped on real calls: on the correctly decoded calls v8 flags 22 against v7's 29, while catching fewer Dia clones (78.2 to 82.7% against 93.7 to 94.3%; part of that blind clone set was made from broken references, so the catch rates are approximate).
4. Next step, before any GPU spend: a v9 plan with real phone and conference-call speech in training and a rebuilt blind set (decoder fixed, new speakers and calls; these 600 real clips and the 13 broken calls have been examined and must not be used to choose a model).

With 600 real clips, 2% is 12 recordings; the 95% interval around v8's worst count (102, 17.0%) is about 14.2 to 20.2%, so this miss is far outside chance.

## Not built yet

| Item | Why |
|---|---|
| Rates meeting an agreed target | v3 is shipped (50% caught at 0.25% flagged, clean, held out; 0.3% of modern Edge voices caught out of domain). v5 fine-tuned candidates catch 95 to 100% but flag 3 to 16% of real clips on the blind test (above), so none is adopted yet. v6 (more real room and phone-line speech, per-band thresholds) brings real clips flagged on its blind test down to 1.3 to 2.5% but catches only 47 to 59% of an unseen cloning system, so none is adopted either. A pretrained-model probe met the target on the held-out set but flagged 63% of real audiobook speech out of domain, so it is not adopted. Next: more varied synthetic speech in training (newer neural voices, licensed for commercial use) and a larger model on a rented GPU, as the plan budgets; target proposed in docs/M1-SCOPE-CONFIRMATION.md |
| A larger model on licensed recordings | Later upgrade in the plan; needs a data licence |
| Per-app capture (only the calling app, not all system sound) | Windows process loopback and macOS per-app taps; current build hears all output |
