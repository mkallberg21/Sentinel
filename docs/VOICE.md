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

## Model v1 (shipped in this build): measured, held-out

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

v2 is worse on clean audio and only slightly better through a phone band or codec, so v1 stays. Neither is near the proposed target (80% caught at 2% false alarms, clean). Per attack, both catch the same easy ones (A08, A09) and miss the same hard ones (A10, A12, A13, A16, A18), which points to the features, not the classifier: the next step is the small neural model on raw audio that the plan budgets a rented GPU for. The v2 weights are not kept in the repository; `scripts/voice/train_gmm.py` rebuilds them.

## Out-of-domain test (prepared, not run)

`scripts/voice/ood_test.py`: LibriSpeech test-clean recordings (CC BY 4.0) against the same sentences read by Microsoft Edge neural text-to-speech voices, a generator family newer than anything in ASVspoof 2019. Expected to be much harder.

## Not built yet

| Item | Why |
|---|---|
| Rates meeting an agreed target | Needs a small neural model trained on a rented GPU, as the plan budgets (v2, the classic GMM baseline, did not beat v1); target proposed in docs/M1-SCOPE-CONFIRMATION.md |
| A larger model on licensed recordings | Later upgrade in the plan; needs a data licence |
| Per-app capture (only the calling app, not all system sound) | Windows process loopback and macOS per-app taps; current build hears all output |
