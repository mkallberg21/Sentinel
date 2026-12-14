# Voice model v6: plan, data and blind test (committed before any v6 training)

Status: **approved** by the owner (budget up to 15 USD) on 13 December 2026. Amendments below were fixed after building and smoke-testing the scripts on the PC, before any training or result.


**Result (14 December 2026):** run and scored once; no candidate passes the adoption rule, v3 stays. See docs/VOICE.md and docs/voice-model-v6-report.json.

## Why

v5's best candidate (ft-xlsr) caught 98% of voice clones it had never seen, so catching is no longer the problem. It was not adopted because it flagged too much real speech on the blind test: 3.3% clean, 16% through an 8 kHz phone band and 9.7% after Opus, against the 2% rule (docs/VOICE.md). The real blind clips were meeting recordings (AMI) and public speech (People's Speech), and band-limiting them made them look synthetic to the model. v6 attacks the false alarms only. It keeps the v5 recipe for the synthetic side.

## Changes from v5

1. **Much more varied real speech, especially narrow-band.** Add real speech from corpora that allow commercial use and that cover many microphones, accents and rooms. Every real clip is used clean and through each phone channel below. Candidates, to be confirmed (licence text and pinned revision recorded here as an amendment before training):

| Kind | Source | Licence (to confirm when fetched) |
|---|---|---|
| Many speakers and microphones, read speech | Mozilla Common Voice, English | CC0 |
| Parliament speech, room microphones | VoxPopuli, English transcribed subset | CC0 |
| Read speech, many speakers | Multilingual LibriSpeech, English | CC BY 4.0 |

2. **Realistic phone channels, applied to both classes alike.** v5 used one 8 kHz band filter and Opus 16 kbit/s. v6 adds the channels a real call passes through: G.711 mu-law at 8 kHz (landline and most VoIP gateways), AMR narrowband at 12.2 kbit/s (mobile calls) if the encoder is available in the pod's ffmpeg, GSM full rate, 1 to 5% packet loss with concealment, and automatic gain control. Which channels are available is recorded as an amendment before training. Real recorded phone calls with a commercial licence are not known to us (the standard telephone corpora, such as Switchboard and Fisher, are licensed by the LDC for a fee): **GAP**, closable only by buying a licence or recording consented calls in the pilot.

3. **A threshold per channel, not one pooled threshold.** v5 chose one threshold on all dev conditions pooled, so the narrow-band clips, which score higher, got more false alarms. v6 measures the audio's bandwidth (the share of energy above 4 kHz, computed from the audio itself, no other data) and uses a separate threshold, chosen on dev, for wide-band and narrow-band audio, each at 2% of real dev clips flagged.

4. **Training balance.** Real narrow-band speech is at least half of the real training clips, so the model cannot learn that a phone channel means synthetic.

## Models

1. **v6-ft-xlsr**: as v5's ft-xlsr (facebook/wav2vec2-xls-r-300m, Apache 2.0), fine-tuned on the v6 data.
2. **v6-ft-base**: wav2vec2-base, the same way. It is smaller, so it can be distilled for phones later.

Phone-sized models come after a model is adopted, by distilling it. They are not part of v6.

## Choices on dev only

The same as v5: epochs, learning rate, augmentation strength and the two thresholds come from dev only. Dev holds speakers and sources that are in neither training nor the blind test.

## Blind test (new, not used for any choice)

The Chatterbox blind test informed the decision to run v6, so v6 needs a new generator and new speakers.

1. **Voice clones by a cloning system absent from training.** Candidates, in order: Zonos (Zyphra, Apache 2.0) or Dia (Nari Labs, Apache 2.0). Whichever is used is pinned by commit here before generation. Each clones a held-out speaker from one real clip and reads another of that speaker's sentences. Any watermark is removed, as in v5.
2. **600 real clips**, not 300, so a 2% rate is measured to within about plus or minus 1.1 points instead of 1.6. They are drawn from held-out speakers of the new corpora and of AMI and People's Speech, with no speaker or source in training or dev.
3. Every clip, real and synthetic, is scored clean and through each phone channel in the list above.

The report also gives the earlier test sets (Chatterbox, Parler, ASVspoof, Edge). They are marked as not blind, because they informed earlier decisions.

## Adoption rule (unchanged)

A v6 model replaces v3 in the desktop app only if, on the blind test **in every condition**, it flags at most 2% of real clips and catches more synthetic clips than v3. It is also reported against the target of at least 80% caught at no more than 2% flagged. Otherwise it is reported and not adopted.

## Patent guardrail

The voice check stays a single check on the audio. It uses no calling number, no call content or transcript, and no second model fed number data (docs/SHIELD.md, Hiya US20260222486A1). The bandwidth measure in change 3 is computed from the audio alone.

## Budget and run rules

| Item | Estimate |
|---|---|
| GPU | Runpod A40, secure cloud |
| Time | 10 to 16 hours. v5 took about 12, including four restarts |
| Cost | 6 to 10 USD, hard stop at 15 USD |
| Data download | About 40 to 60 GB, streamed on the pod. Nothing is kept in the repository except lists and reports |

The watcher downloads the results and deletes the pod itself; the run is confirmed finished when `pod list --all` is empty. Weights are not committed unless a model is adopted.

## Needs the owner

- Approve the budget, up to 15 USD.
- Accept that the blind real clips are still not real phone calls (GAP above), or fund a licensed telephone corpus or consented pilot recordings.

## Amendment, after building the scripts and before any training or result

Scripts: `scripts/voice/channels.py`, `prep_v6.py`, `train_v6.py`, `blind_zonos.py`, `eval_v6.py`, `gpu_run_v6.sh` (and `gen_v5.py --round v6`).

- **Common Voice is not used.** Its Hugging Face dataset now holds no audio (2 files), so it was dropped.
- **Sources pinned.** VoxPopuli English (facebook/voxpopuli at 42f0187, CC0): training files 0 and 15 of 30, and the test file. MLS English (parler-tts/mls_eng at faf6604, CC BY 4.0): 12 training files spread evenly (0, 118, 236 and so on to 1298 of 1416), and the test file. MLS audio is LibriVox recordings, already compressed as published.
- **Counts.** At most 30 clips per speaker and 6,000 per corpus. One speaker in five goes to dev. Clips are 3 to 6 s and have 4 to 40 words. Each new real clip gets one vocoded copy, using the v5 mix (BigVGAN 30%, SpeechT5 HiFi-GAN 30%, Vocos 40%). No new text-to-speech is added; the synthetic side keeps the v5 recipe.
- **Blind test.**
  - 600 pairs: 300 from VoxPopuli and 300 from MLS. The speakers come from each corpus's test split.
  - Any test speaker who also appears in the training files used is dropped and counted. On the PC smoke data (VoxPopuli validation standing in for training), that was 16 VoxPopuli speakers.
  - Clones come from Zonos v0.1 transformer: code at bc40d98 (Apache 2.0), weights at 9d8331f. Its speaker-embedding model (Zyphra/Zonos-v0.1-speaker-embedding) is fetched by the library without a pin; it was at 9fe3dbd when this was written.
- **Channels.**
  - AMR and GSM encoders are not in PyAV's FFmpeg, so they are not simulated. This remains a GAP with the real phone calls.
  - G.711 mu-law and packet loss (20 ms packets, previous packet repeated at half level) are written in numpy.
  - G.722 (HD voice) comes from FFmpeg and is used in training only.
  - Training draws per clip: clean 25%, Opus 15%, G.722 10%, phone band 15%, G.711 20%, G.711 with 1 to 5% loss 15%. That makes narrow-band half of the training draws.
  - Scored conditions, dev and test: clean, phone band, Opus 16 kbit/s, G.711, and G.711 with 3% loss.
- **Band rule.** A clip is narrow-band when under 0.01% of its energy is above 4.6 kHz. On 70 VoxPopuli and MLS clips on the PC, phone-band and G.711 audio held at most 0.0002% there, and clean and Opus audio at least 0.08%. A first rule (0.1% above 4 kHz) put 7% of phone-band clips in the wide band, so it was changed before any training.
- **Other sets.** The Chatterbox and Parler clips from v5 were not kept, so they are not rescored. ASVspoof 2019 eval and the Edge voices are reported, not blind. The v5 ft-xlsr model is also scored, with its single threshold, for comparison under the new channels.
- **Order.** XLS-R is trained first, because it is the likelier candidate.
- **Smoke tests on the PC (CPU, a few clips, not results).** These covered data preparation on the real parquet files, one training epoch with wav2vec2-base, the dev report, scoring and loading a v5 model.
