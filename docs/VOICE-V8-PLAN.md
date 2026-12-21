# Voice model v8: plan (draft, nothing trained)

Status: **plan only.** Nothing is trained and no GPU time is booked. A pod is created only after the owner approves the hourly price read live from Runpod that day. This plan is committed before any v8 training, as v6 and v7 were, so the test and the adoption rule cannot be fitted to results.

## Why

v7 (docs/VOICE.md, Model v7) adopted nothing: its best candidate flagged 2.2 to 4.0% of real speech on the blind test (limit 2%). The diagnosis (`scripts/voice/diag_v7_real.py`, `docs/voice-v7-real-diagnosis.json`) found:

1. The false alarms cluster in a few speakers: 5 to 6 of the 42 Multilingual LibriSpeech speakers hold all of them.
2. The flagged recordings are band-limited: about a quarter of the energy above 4.6 kHz of the unflagged clips from the same source, and 99.9% of their energy below about 5.3 kHz (unflagged 6.8 kHz).
3. Length, level, clipping and silence do not separate them.

The likeliest reading: the models learned "little high-frequency energy" as a sign of synthesis. That is a problem beyond the test set, because real phone calls are band-limited too. Not established: why those recordings are band-limited.

## The one change

**Random band limiting in training, applied equally to real and synthetic clips.** Each training clip, real or synthetic, is low-passed with probability 0.5 at a cut-off drawn uniformly from 3.4 to 7.0 kHz (before the existing phone channels). Applying it to both classes at the same rate is the point: if only real clips were band-limited, the model would learn "band-limited means real" and band-limited clones (a phone call) would pass.

Everything else is v6's ft-xlsr recipe (XLS-R 300M fine-tuned end to end, v6 data and channels, dev thresholds at 1.5% of real dev clips flagged). The v7 training clones are not used: in v7 they raised false alarms without catching more.

Optional second candidate, same data: ft-xlsr trained only on audio low-passed to 8 kHz bandwidth, so no clip carries information above 4 kHz. Cheaper to judge, and tells us whether high frequencies carry anything the model needs.

## Choices on dev only

Epoch and thresholds are chosen on the dev split, as in v6 and v7. The 600 real clips of the v7 blind test have now been examined and are **never** used to choose, tune or rank a model.

## Blind test (new, fixed before training)

1. **New held-out speakers**, 200 real clips each from sources not used in any earlier test: MLS English test speakers not in any v5 to v7 list, VoxPopuli English test speakers likewise, and LibriSpeech test-clean. Speakers are checked against every earlier list by script.
2. **A band-limited real stratum, chosen from the audio alone before any scoring:** of those real clips, the ones with under 0.25% of their energy above 4.6 kHz are reported as their own group, so the result the diagnosis points at is measured directly.
3. **Clones by a system absent from all training:** candidate OpenVoice V2 (MIT, **VERIFY** the code and weight licences on the day). If its licence does not allow commercial use, the next candidate is chosen by the same test before training and recorded here.
4. Every clip scored clean, phone band, Opus 16 kbit/s, G.711 and G.711 with 3% loss.

## Adoption rule

Unchanged from v7, plus the stratum: a v8 model replaces v3 only if, on the blind test in every condition, it flags at most 2% of real clips **and at most 2% of the band-limited real stratum**, and catches more synthetic clips than v3. The signed target (at least 80% caught at no more than 2% flagged, held-out ASVspoof 2019, clean) is checked and reported as before. Thresholds are set on dev and never moved after the test.

Adopting a model is a separate step: a 300-million-weight model needs an inference runtime inside the desktop's locked-memory gate, or a smaller student distilled from it (docs/VOICE-V7-PLAN.md).

## Patent guardrail

Unchanged: one check on the audio only. No calling number, call content, transcript, or second model fed number data (docs/SHIELD.md).

## Budget and run rules

| Item | Estimate |
|---|---|
| GPU | Runpod A40 secure cloud, about 0.59 USD an hour in December 2026 (**read live before asking for approval**) |
| Time | 7 to 9 hours: setup 1, data 2.6 (v6 measured), XLS-R training 2.1 per candidate, blind clones and scoring 1 to 2 |
| Cost | about 5 to 7 USD for one candidate, hard stop at 12 USD |
| Data | streamed on the pod; nothing kept in the repository except lists, scripts and reports |

Run rules (skill `sentinel-gpu-voice-runs`): the owner approves the price before the pod is created; the watcher downloads results and deletes only this run's pod, confirmed by its id being absent from the pod list; weights are committed only if a model is adopted.

## Before any GPU time

1. Write `train_v8.py` as `train_v6.py` plus the band limiter, and `eval_v8.py` with the stratum; smoke-test both on a CPU with a handful of clips, as for v7.
2. Build the new blind lists and check them against every earlier list.
3. Confirm the clone system's licence.

## Needs the owner

Approval of the live hourly price before the pod is created.
