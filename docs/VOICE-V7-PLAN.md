# Voice model v7: plan, data and blind test (committed before any v7 training)

Status: **run and scored 20 to 21 December 2026 (about 6.60 USD); no candidate adopted.** Results: docs/VOICE.md, Model v7. Scripts are written and smoke-tested on a CPU (see the end). Licences were read from each model's licence file or Hugging Face record on 20 December 2026; every code and weight version is pinned below.

## Why

v6 closed most of the false-alarm problem: its best candidate (ft-xlsr) flagged 1.3 to 2.5% of real speech on its blind test, against 2.7 to 13.8% for v5 on the same clips. It was not adopted for two reasons (docs/VOICE.md):

1. It caught only 47 to 59% of clones made by Zonos, a cloning system it had never seen.
2. It flagged 2.5% of real clips clean and after Opus (15 of 600; the limit is 12).

It already meets the milestone 5 target as written in the signed scope (docs/M1-SCOPE-CONFIRMATION.md): 97.9% of held-out ASVspoof 2019 attacks caught at 0.0% flagged, clean. Our own adoption rule is stricter, because ASVspoof results have not carried over to other recordings in every earlier round.

## Changes from v6

1. **Zero-shot voice clones in training (reason 1).** Earlier rounds trained on text-to-speech voices, vocoded copies and OpenVoice voice conversion, but not on a system that clones a voice from a few seconds of audio and then speaks new words, which is how a scam call clone is made. v7 adds about 4,000 such clones, split evenly by hash between two systems that have each informed an earlier decision and so may now be trained on:

| System | Code | Weights | Licence |
|---|---|---|---|
| Zonos v0.1 transformer (Zyphra) | github.com/Zyphra/Zonos at bc40d98 | Zyphra/Zonos-v0.1-transformer at 9d8331f | Apache 2.0 |
| Chatterbox (Resemble AI) | github.com/resemble-ai/chatterbox at ab55923 | ResembleAI/chatterbox at 5bb1f6e | MIT |

   Each clone copies a v6 VoxPopuli or MLS speaker from one of their clips and reads the transcript of another of their clips (at most 20 words, 6 s), so the real and cloned clips share speaker, room and microphone, and the clone stays in its speaker's split (training or dev). At most 10 clones per speaker. Watermarks are removed, as an attacker would.
2. **A margin on the thresholds (reason 2).** The two band thresholds are set so that 1.5% of real dev clips are flagged, not 2%. v6's blind false-alarm rate ran 0.5 points above its dev rate, so the margin is set before training, from v6's result, and costs some catch rate. It is a choice informed by the v6 blind test, and is reported as such.
3. **Unchanged:** the v6 real speech, vocoded copies and other synthetic data, the channels (clean, Opus, G.722, phone band, G.711, G.711 with loss), the band split, the two models and the epoch rule.

## Models

1. **v7-ft-xlsr**: facebook/wav2vec2-xls-r-300m, fine-tuned on the v7 data, as v6.
2. **v7-ft-base**: wav2vec2-base, the same way.

## Choices on dev only

The epoch and the two thresholds come from dev only. Dev holds speakers in neither training nor the blind test; dev clones come from the two training systems.

## Blind test (new, not used for any choice)

1. **Clones by a system absent from training: CosyVoice2 0.5B** (FunAudioLLM; code github.com/FunAudioLLM/CosyVoice at 06becc8, Apache 2.0, with its Matcha-TTS submodule at dd9105b, MIT; weights FunAudioLLM/CosyVoice2-0.5B at eec1ae6, Apache 2.0). Zero-shot cloning: it is given the reference clip and that clip's transcript, and reads the real clip's sentence. If it fails on more than 1% of pairs the run stops; pairs whose clone fails below that are left out on both sides and counted in the report.
2. **New held-out speakers**, 200 real clips and 200 clones from each of: the VoxPopuli English validation split (CC0), the MLS English dev split (CC BY 4.0), and LibriSpeech test-other (CC BY 4.0). A speaker is dropped if they appear in any v5 or v6 row, any v6 source file, or the VoxPopuli or MLS test splits the v6 blind test drew from. LibriSpeech test-other speakers are in no other LibriSpeech split, and earlier rounds used only dev-clean, dev-other (training) and test-clean (earlier tests).
3. Every clip, real and synthetic, is scored clean, phone band, Opus 16 kbit/s, G.711 and G.711 with 3% loss.

The report also scores ASVspoof 2019 eval and the Edge voices (not blind), and the v6 ft-xlsr model for comparison.

## Adoption rule (unchanged)

A v7 model replaces v3 in the desktop app only if, on the blind test **in every condition**, it flags at most 2% of real clips and catches more synthetic clips than v3. The report also checks each model against the signed target (at least 80% caught at no more than 2% flagged, held-out ASVspoof 2019, clean). `eval_v7.py` applies both rules mechanically and writes the result into the report.

Adopting a model is a separate step. The adopted model must run on the desktop inside the locked-memory gate, which today runs the 25,000-weight v3 written in Rust. A 300-million-weight model needs an inference runtime, a size and memory measurement, and an export (or a smaller student distilled from it). That work is planned only after a model passes.

## Patent guardrail

The voice check stays a single check on the audio. It uses no calling number, no call content or transcript, and no second model fed number data (docs/SHIELD.md).

## Budget and run rules

| Item | Estimate |
|---|---|
| GPU | Runpod A40 (48 GB), secure cloud: 0.59 USD an hour, high stock (read 20 December 2026) |
| Time | 11 to 14 hours. Measured in v6 on the same GPU: setup 1 hour, v6 data generation 2.6 hours, XLS-R training 2.1 hours, base training 1.6 hours, blind clones and scoring 1 to 2 hours. v7 adds the training clones (Zonos measured at about 11 s a clone in v6), run as three processes per system alongside the v6 generation and capped at 4 hours |
| Cost | about 7 to 9 USD, hard stop at 15 USD. The Runpod balance is 11.18 USD, so a top-up of about 10 USD is needed for the hard stop to be reachable |
| Data | streamed on the pod; nothing kept in the repository except lists, scripts and reports |

**Time cap on training clones.** Clone generation stops 4 hours after it starts; training uses the clones made by then, provided each system has at least 1,000, otherwise the run stops. The counts are in the report.

The watcher downloads the results and deletes the pod itself; the run is confirmed finished when the pod list is empty. Weights are not committed unless a model is adopted.

## Scripts

`scripts/voice/prep_v7.py` (lists; runs after `prep_v6.py`), `clone_v7.py` (all three cloners, resumable, with the time cap), `train_v6.py --round v7 --dev-fa 0.015`, `eval_v7.py`, `gpu_run_v7.sh`.

## Smoke test on a CPU (before any GPU time)

On this PC, with the real source files (one MLS training shard, the first 3,000 rows of one VoxPopuli shard, both v6 test splits, and all v7 blind sources):

- `prep_v6.py` then `prep_v7.py` ran end to end. Its checks passed: no blind speaker in v5 or v6 data or cloned for training, every clone within one speaker and split, every v6 row unchanged in v7, 200 blind pairs from each corpus.
- Chatterbox made 2 of 2 training clones; Whisper heard the requested sentence in each.
- CosyVoice2 made blind clones after three install fixes, now in `gpu_run_v7.sh`: openai-whisper needs an older setuptools to build; `rich`, `gdown`, `wget` and `pyworld` are imported though not needed for inference; and torchaudio must be 2.8, as on the pod image (2.9 needs TorchCodec to load audio).
- Its text normaliser (wetext) fetches a model from ModelScope, which refused the download; CosyVoice then runs without text normalisation, which does not matter for these plain sentences.
- Zonos was not run here (it needs espeak-ng); its code is the v6 blind-test code at the same commit, and the pod runs every generator on two clips before anything long starts.

It also found three faults, fixed before any result:

1. **Blind references were cut to 6 s while CosyVoice was given their full transcript**, so the first clone spoke the end of the reference transcript instead of its sentence. Reference clips are now kept whole, up to 30 s; a reference longer than that is cloned without its transcript, and the count is reported.
2. **MLS clip ids are not unique per segment.** MLS's id column names the source audiobook file, so `prep_v6.py` gives several segments one id and one file (20 ids in the smoke subset). In v6 this only repeated some real training clips. v7 leaves the v6 lists unchanged (so they rebuild exactly), keeps repeated ids out of the clones, and gives blind clips ids from the file and row.
3. Taking a speaker's clips two at a time gave too few clones; consecutive pairs are used instead (each clone still has a different reference and text clip).

## Needs the owner

- ~~Approve the budget, up to 15 USD, and top up Runpod.~~ Approved 20 December 2026. The Runpod balance was not topped up (11.18 USD), so the watcher deletes the pod after 17.5 hours (10.50 USD), before the balance can run dry.
- Accept, as for v6, that the blind real clips are not real phone calls (GAP: a licensed telephone corpus or consented pilot recordings would close it).

## Amendment, before any result

Recorded while the clones and training data were still being generated; no model had been trained or scored.

1. **Fewer training clones than planned.** The lists made on the pod hold 2,499 clones from 417 speakers (Zonos 1,251: 984 training and 267 dev; Chatterbox 1,248: 991 and 257), not about 4,000. VoxPopuli speakers have few clips each, the cap is 10 clones per speaker, and MLS clips with repeated ids are left out. The cap and the rules are unchanged; the rule that each system needs at least 1,000 clones on disk still applies.
2. **Blind speakers.** 600 blind pairs as planned, 200 per corpus, from 31 VoxPopuli, 42 MLS and 28 LibriSpeech speakers. 38 VoxPopuli validation speakers were dropped because they also appear in v6 data or v6 source files.
3. **Run fixes.** Three fixes to `gpu_run_v7.sh` during setup, each committed before the restart: the LibriSpeech archive is unpacked without file owners (the pod's network volume refuses them); setup steps resume after a failure; and CosyVoice runs on the image's torch 2.8 (openai-whisper's Linux requirement of triton below 3 had made pip install torch 2.3.1 into its environment; whisper is now installed without its dependencies, since CosyVoice uses only its log-mel function).
