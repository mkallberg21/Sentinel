# Voice model v6: plan, data and blind test (DRAFT for approval; to be committed before any v6 training)

Status: **planned**. Nothing here has been run. The GPU run needs the owner's approval of the budget below.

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
