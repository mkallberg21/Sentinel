# Voice model v8: plan (draft, nothing trained)

Status: **run done, 24 December 2026; not adopted.** Blind test: 15.7 to 17.0% of real speech flagged (limit 2%), 12 to 14 of 165 band-limited clips (limit 3), mostly real earnings calls, 79 of which our decoder had broken (F-30; re-decoded, v8 flags 11.0% of real calls, still over the limit); results in docs/VOICE.md (Model v8) and docs/voice-model-v8-report.json. Owner approved an A40 at 0.59 USD per hour; about 7.8 hours, about 4.62 USD. This plan is committed before any v8 training, as v6 and v7 were, so the test and the adoption rule cannot be fitted to results.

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

Status 23 December 2026: step 1 done and smoke-tested on the PC's CPU (real runs, toy data, results mean nothing about accuracy):
- `train_v8.py` (v6's `train_v6.py` with the band limiter; `--round v8` added there) ran end to end on 16 training and 16 dev clips, one epoch, wav2vec2-base, about 100 s.
- The limiter cut 49.9% of 2,000 test clips, left at most 1.7e-4 of their energy above 7.1 kHz, and never sees the label, so real and synthetic clips are limited at the same rate.
- `eval_v8.py` ran end to end on 6 real clips and 6 stand-in synthetic clips (Edge voices, not a blind set), with v3 only, since smoke runs save no model. Its adoption code for a v8 model has not run yet.
- The band-limited stratum measure, on 20 real dev clips: 0 of 20 clean, 4 of 20 after a 5.3 kHz low-pass, 20 of 20 after 4 kHz. The 0.25% line sits between the diagnosis's flagged clips (0.15 to 0.19%) and the unflagged ones (0.77%).


Status 23 December 2026, steps 2 and 3: done on the PC, recorded as amendment 1 below, before any training or scoring.

1. Write `train_v8.py` as `train_v6.py` plus the band limiter, and `eval_v8.py` with the stratum; smoke-test both on a CPU with a handful of clips, as for v7.
2. Build the new blind lists and check them against every earlier list.
3. Confirm the clone system's licence.

## Needs the owner

Approval of the live hourly price before the pod is created.

## Amendment 1, before any result (23 December 2026)

Made while building the blind lists, before any v8 model exists. Nothing here was chosen by looking at a model's scores.

**The planned speakers are used up (measured on the PC with the pinned files):**
- MLS English has 42 test and 42 dev speakers. The v6 blind test used all 42 test speakers, v7 all 42 dev speakers.
- VoxPopuli English: the v6 blind test used 138 test speakers and the other 84 are in v6 training. A training shard no round downloaded (train-00007) holds 441 speakers, of whom 6 are in no earlier file, so VoxPopuli cannot supply new people.
- LibriSpeech test-clean is scored every round (the Edge and Parler sets); test-other was v7's blind test.

**New blind real speech (600 clips, 200 each), people in no file any earlier round downloaded and in no earlier list:**

| Source | What | Licence | Band-limited share (smoke sample) |
|---|---|---|---|
| MLS English, training-split speakers from 12 shards no round downloaded (59, 177, ... 1357; midway between v6's) | audiobooks (LibriVox), the source of v7's false alarms | CC BY 4.0 | MLS dev and test earlier: 14 to 24% |
| LibriSpeech train-clean-100 (251 speakers, never downloaded; LibriSpeech subsets are speaker-disjoint) | audiobooks (LibriVox) | CC BY 4.0 | test-clean: 14% |
| Earnings-22 (distil-whisper/earnings22, chunked, 8 of 38 shards, about 25 calls) | real company earnings calls, many on telephone lines | CC BY-SA 4.0 (checked 23 December 2026: the badge in Rev's own release, github.com/revdotcom/speech-datasets; the Hugging Face copy says CC BY 4.0, and the stricter one is followed). Used only to measure, never redistributed or shipped | 7 of 20 in the smoke list; 105 of 168 segments of one shard |

This departs from the rule that blind people come from a corpus's own test split. That rule exists because test splits can share speakers with training files; here every speaker is checked directly against every file earlier rounds downloaded (the v6 sources on the pod, and `scripts/voice/earlier-speakers.txt` for the v7 sources and the v5 and v7 blind lists, 542 speakers) and against LibriSpeech's own speaker list. Because MLS and LibriSpeech are both LibriVox readers, a speaker whose number appears in the other corpus's earlier files is also dropped. An Earnings-22 "speaker" is one call; its reference and real clips come from the same call. The script stops if a source has fewer than 30 (MLS), 100 (LibriSpeech) or 15 (Earnings-22) eligible speakers or fewer than 200 pairs. Estimated (not measured on the final list) size of the band-limited stratum from these shares: about 150 of the 600 real clips, mostly Earnings-22, which is the real phone audio the change is for.

`scripts/voice/prep_v8.py` builds the lists. CPU smoke test on the PC (one shard each, LibriSpeech test-clean standing in for train-clean-100, 20 pairs each): ran to the end, wrote 60 pairs (mls 3 speakers, librispeech 20, earnings22 3 calls), left out 7 clips under 3 s, and dropped a speaker planted in the earlier-speakers list, as it should.

**Clone system replaced.** OpenVoice V2 cannot be the blind system: v6 training, which v8 reuses, holds 5,143 OpenVoice clips. Systems already used as blind tests (Parler-TTS, Chatterbox, Zonos, CosyVoice2) informed decisions and are out; so is CosyVoice 3, CosyVoice2's successor. Read on 23 December 2026:

| System | Code licence | Weights licence | Use |
|---|---|---|---|
| **Dia 1.6B** (nari-labs, code at 876125e, weights Dia-1.6B-0626 at ef2795f, the code's default) | Apache 2.0 | Apache 2.0 | **chosen**: zero-shot cloning from a reference clip and its transcript |
| NeuTTS Air (Neuphonic) | Apache 2.0 | Apache 2.0, codec weights **VERIFY**; outputs are watermarked | next candidate if Dia cannot run |
| F5-TTS, Spark-TTS, Llasa, XTTS-v2 | | non-commercial | out |

Dia needs the reference transcript and asks for 5 to 10 s of reference audio, so each speaker's reference is the first clip in hash order with 12 to 25 words (`prep_v8.py` `REF_WORDS`); a speaker with no such clip is not used. A pair whose reference has no transcript is left out and counted. Clones use the sampling settings of Dia's own cloning example, and read the real clip's first 20 words. Decided now, before cloning.

Scripts: `scripts/voice/blind_dia.py` (clones) and `scripts/voice/gpu_run_v8.sh` (the whole run: downloads, the v6 training data as before, Dia clones in the background, training, scoring once, results tar). The v8 run needs no Zonos, Chatterbox or CosyVoice2 install.

Smoke test of `blind_dia.py` (real, CPU on the PC, 23 December 2026, two LibriSpeech test-clean speakers, not part of any test): exit 0, 2 of 2 clones, 40 minutes on the CPU. Clone 1 read 20 words in 4.5 s with 78% of frames voiced (its speaker read 28 words in 10.4 s), clone 2 read 8 words in 2.5 s with 91% voiced. Clone 1 is fast enough that words may have been dropped; the owner listened to both clones on 23 December 2026 and reported no problem; the first GPU clones are still checked by ear before the full set is trusted. Clips shorter than 6 s are scored as they are (`load16` only cuts).

