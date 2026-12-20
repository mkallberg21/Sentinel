# Voice model v7: plan, data and blind test (committed before any v7 training)

Status: **draft, waiting for the owner's approval of the budget.** Licences below were read from each model's Hugging Face record on 20 December 2026; the licence file of each is read again and pinned by commit in an amendment before generation.

## Why

v6 closed most of the false-alarm problem: its best candidate (ft-xlsr) flagged 1.3 to 2.5% of real speech on its blind test, against 2.7 to 13.8% for v5 on the same clips. It was not adopted for two reasons (docs/VOICE.md):

1. It caught only 47 to 59% of clones made by Zonos, a cloning system it had never seen.
2. It flagged 2.5% of real clips clean and after Opus (15 of 600; the limit is 12).

It already meets the milestone 5 target as written in the signed scope (docs/M1-SCOPE-CONFIRMATION.md): 97.9% of held-out ASVspoof 2019 attacks caught at 0.0% flagged, clean. Our own adoption rule is stricter, because ASVspoof results have not carried over to other recordings in every earlier round.

v7 attacks reason 1: the model has seen too few modern cloning systems. It keeps v6's real speech, channels and per-band thresholds, which fixed most of reason 2.

## Changes from v6

1. **Clones from modern cloning systems in training.** Each clones a training speaker from one real clip and reads another of that speaker's sentences, so the real and the cloned clip share speaker, room and microphone, as with v4's vocoded copies:

| System | Licence (Hugging Face record) | Why now |
|---|---|---|
| Zonos v0.1 transformer (Zyphra) | Apache 2.0 | v6's blind test; it has informed this plan, so it may now be trained on |
| Chatterbox (Resemble AI) | MIT | v5's blind test, likewise |
| OpenVoice V2 (MyShell) | MIT | A third family with a different design (tone-colour conversion) |

   Target: about 6,000 clones, split evenly, from the v6 training speakers only. Any watermark is removed, as in v5.
2. **No change to the real side, the channels or the band rule.** The v6 data, channels (clean, Opus, G.722, phone band, G.711, G.711 with loss) and band-split thresholds are kept.
3. **More dev clips per band** (at least 1,000 real clips each for wide and narrow band, up from about 600), so each 2% threshold is set on more data.

## Models

1. **v7-ft-xlsr**: facebook/wav2vec2-xls-r-300m, fine-tuned on the v7 data, as v6.
2. **v7-ft-base**: wav2vec2-base, the same way.

## Choices on dev only

Epochs, learning rate and the two thresholds come from dev only. Dev holds speakers and sources that are in neither training nor the blind test. Dev clones come from the three training systems.

## Blind test (new, not used for any choice)

1. **Voice clones by a system absent from training: CosyVoice2 0.5B** (FunAudioLLM, Apache 2.0, zero-shot cloning). Backup if it will not run on the pod: Dia 1.6B (Nari Labs, Apache 2.0). Whichever is used is pinned by commit in an amendment before generation.
2. **New held-out speakers**: 600 real clips and 600 clones, from speakers in neither v6 nor v7 training, dev, or the v6 blind test. The real clips come from the test splits of VoxPopuli (CC0) and Multilingual LibriSpeech (CC BY 4.0) not used by the v6 blind test, plus LibriSpeech test-other (CC BY 4.0).
3. Every clip, real and synthetic, is scored clean, phone band, Opus 16 kbit/s, G.711 and G.711 with 3% loss.

The report also scores the earlier sets (Zonos, ASVspoof 2019, Edge voices), marked as not blind.

## Adoption rule (unchanged)

A v7 model replaces v3 in the desktop app only if, on the blind test **in every condition**, it flags at most 2% of real clips and catches more synthetic clips than v3. It is also reported against the signed target (at least 80% caught at no more than 2% flagged, held-out ASVspoof 2019, clean).

Adopting a model is a separate step. The adopted model must run on the desktop inside the locked-memory gate, which today runs the 25,000-weight v3 written in Rust. A 300-million-weight model needs an inference runtime, a size and memory measurement, and an export (or a smaller student distilled from it). That work is planned only after a model passes.

## Patent guardrail

The voice check stays a single check on the audio. It uses no calling number, no call content or transcript, and no second model fed number data (docs/SHIELD.md).

## Budget and run rules

| Item | Estimate |
|---|---|
| GPU | Runpod A40 (48 GB), secure cloud: 0.59 USD an hour, high stock (read 20 December 2026) |
| Time | 12 to 18 hours: about 4 to 6 to make the clones, 6 to 8 to train two models, 1 to score |
| Cost | about 7 to 11 USD, hard stop at 15 USD. The Runpod balance is 11.18 USD, so a top-up of about 10 USD is needed for the hard stop to be reachable |
| Data | streamed on the pod; nothing kept in the repository except lists, scripts and reports |

The watcher downloads the results and deletes the pod itself; the run is confirmed finished when the pod list is empty. Weights are not committed unless a model is adopted.

## Needs the owner

- Approve the budget, up to 15 USD.
- Accept, as for v6, that the blind real clips are not real phone calls (GAP: a licensed telephone corpus or consented pilot recordings would close it).
