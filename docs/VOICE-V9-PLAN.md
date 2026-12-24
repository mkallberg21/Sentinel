# Voice model v9: plan (draft, nothing trained)

Status: **plan only.** Nothing is trained and no GPU time is booked. A pod is created only after the owner approves the hourly price read live from Runpod that day. Committed before any v9 training, so the test and the adoption rule cannot be fitted to results.

## Why

v8 (docs/VOICE.md, Model v8) adopted nothing. Its blind test was scored once and failed the rule, and a fault in our own data preparation (F-30) broke 79 of its 200 real earnings-call clips into clipped square waves. The CPU diagnosis after the run (`scripts/voice/diag_v8_calls.py`, `docs/voice-v8-calls-diagnosis-redecoded.json`) found, with the clips decoded correctly:

1. Real company calls are the hardest real speech: v8 flags 11.0% of them (v7 ft-xlsr 14.5%), against 1.5% of LibriSpeech and 3.5% of Multilingual LibriSpeech clips.
2. The flagged calls are mostly phone-band audio (91% of flagged against 67% of unflagged), spread over 12 of 33 calls; level, clipping, noise floor and dynamic range do not separate them.
3. Training already held real meeting speech (AMI), which dev flagged at 0.0%, so dev did not predict this.
4. Band limiting in training helped on real calls (v8 22 flagged against v7's 29 of the same 200), but not enough.

The reading: the models have seen too little real telephone and conference-bridge speech, so call audio looks unlike any real speech they know. Not established: which property of the calls matters.

## The one change

**Real call speech in training, with synthetic speech in the same channel.** Add real Earnings-22 call segments to the real class (calls never examined: the 33 calls of the v8 blind test are excluded by id), split into train and dev by call, so no call is in both. At most 40 segments per call, a fifth of the calls held for dev. Then, with probability 0.15, a training clip, real or synthetic alike, goes through a "conference bridge" chain instead of the usual channel: light noise (SNR 25 to 40 dB), automatic gain toward -20 dBFS, a 300 to 3400 Hz band pass, then G.711 or Opus 16 kbit/s. The same rate on both classes is the point, as in v8: if only real clips sounded like calls, the model would learn "call audio means real", and a cloned voice played into a call would pass. (Changed before any code ran from "a share of synthetic clips only": the augmentation does not see the label, and equal treatment is the stronger design.) Scripts: `scripts/voice/prep_v9.py`, `scripts/voice/train_v9.py`.

Everything else is v8's recipe (v6 data, random band limiting, XLS-R 300M fine-tuned end to end, dev thresholds at 1.5% of real dev clips flagged). Dia, the v8 blind cloner, informed v8's decision and so cannot be v9's blind test; it is not used in v9 training either, to keep one change.

The decoder fix (F-30) applies to all data: `scripts/voice/test_decode.py` must pass, `write_clips` stops on any peak above full scale, and prep prints peak, RMS and clipped share for five decoded clips of every corpus before anything else runs.

## Choices on dev only

Epoch and thresholds are chosen on the dev split. The 600 real clips of the v8 blind test and the v7 blind test have been examined and are **never** used to choose, tune or rank a model.

## Blind test (new, fixed before training)

1. **Real calls never used anywhere:** 200 segments from Earnings-21 (Rev, 44 calls, 39 hours, CC BY-SA 4.0 per its own release; Hugging Face `Revai/earnings21` at 33b26fb, 16 kHz WAV with word timings), 6 s segments cut at word boundaries, at most 6 per call. A different corpus from Earnings-22: checked 24 December 2026 against both releases' metadata, the 44 Earnings-21 file ids and the 125 Earnings-22 file ids share none; Earnings-21 lists company names and Earnings-22 tickers, so the company check is **VERIFY** by hand before cutting. Used only to measure, never redistributed or shipped. **Real calls are not cloned**: the call stratum measures false alarms only, because the people on these calls are identifiable executives (see Consent below).
2. **New audiobook speakers**, 200 each, checked by script against every earlier list and downloaded file (`scripts/voice/earlier-speakers.txt` extended with v8's lists): Multilingual LibriSpeech English training shards no round downloaded, and LibriSpeech train-clean-360.
3. **Strata reported on their own, chosen from the audio alone before scoring:** the real calls, and the band-limited real clips (under 0.25% of energy above 4.6 kHz, as in v8).
4. **Clones by a system absent from all training and all earlier blind tests**, of the 400 audiobook speakers only, each from one of its own clips that is never scored. Checked 24 December 2026:

| System | Licence | Finding | Decision |
|---|---|---|---|
| NeuTTS Air (Neuphonic) | weights Apache 2.0 (b301ad6), NeuCodec Apache 2.0 (a940021); code Apache 2.0 only up to commit 13bfaf3 (13 January 2026): from 14 January 2026 the code, including the PyPI release 1.4.1, is under the NeuTTS Open License (limited commercial use), so the run pins 13bfaf3 from git | clones from a 3 to 15 s reference and its transcript; the pinned code makes the Perth watermark optional (commit c045a5e): **off**, since a fraudster would not add one | **candidate** |
| Sesame CSM-1B | Apache 2.0 (weights at c92a71e) | clones from context; needs Meta's Llama 3.2 1B, whose licence the owner would have to accept | fallback |
| VibeVoice 1.5B (Microsoft) | MIT | model card: research use only, an audible "generated by AI" disclaimer and a watermark in every file | out (the disclaimer alone would make the test trivial) |
| Kyutai TTS 1.6B | CC BY 4.0 | cloning only from voice embeddings Kyutai pre-computes, not from a clip | out |
| Parler-TTS, Chatterbox, Zonos, CosyVoice2, Dia | | earlier blind tests | out |
5. Every clip scored clean, phone band, Opus 16 kbit/s, G.711 and G.711 with 3% loss; v3, v7 ft-xlsr and v8 ft-xlsr are scored on the same set for comparison.

## Adoption rule

A v9 model replaces v3 only if, on the blind test in every condition, it flags at most 2% of all real clips, at most 2% of the real calls, at most 2% of the band-limited stratum, and catches more synthetic clips than v3. Applied mechanically by the scoring script, which writes pass or fail into the report. The signed target (at least 80% caught at no more than 2% flagged, held-out ASVspoof 2019, clean) is checked and reported as before. Thresholds are set on dev and never moved after the test.

Adopting a model is a separate step: a 300-million-weight model needs an inference runtime inside the desktop's locked-memory gate, or a smaller student distilled from it.

## Consent

The cloning systems' own terms ask that real people's voices are not mimicked without consent. Earlier rounds cloned audiobook readers from public corpora for testing only, and v8 also cloned speakers from 33 Earnings-22 company calls; those clones exist only in the v8 results on the owner's external drive and are not in the repository. v9 clones no call participants. **Owner decision:** whether cloning public-corpus audiobook readers for internal tests is acceptable, and whether to delete the v8 call clones (they are no longer usable as a test after F-30).

## Patent guardrail

Unchanged: one check on the audio only. No calling number, call content, transcript, or second model fed number data (docs/SHIELD.md). Earnings-call transcripts are used only to cut segments and to give the blind cloner its reference text, never by the detector.

## Budget and run rules

| Item | Estimate |
|---|---|
| GPU | Runpod A40 secure cloud, 0.59 USD an hour on 23 December 2026 (**read live before asking for approval**) |
| Time | 8 to 10 hours: setup 1.7 (v8 measured), training clips 3 (v8 measured), call segments and conference chain 0.5, XLS-R training 2 (6 epochs of 20 minutes in v8), blind clones alongside, scoring 0.75 |
| Cost | about 5 to 6 USD, hard stop at 14 hours (about 8.30 USD) |
| Data | streamed on the pod; nothing kept in the repository except lists, scripts and reports |

Run rules (skill `sentinel-gpu-voice-runs`): the owner approves the price before the pod is created; the watcher downloads results and deletes only this run's pod; weights are committed only if a model is adopted.

## Before any GPU time

1. Earnings-22 call segments for training (excluding the 33 examined calls) and the conference-bridge chain, in `prep_v9.py` and `train_v9.py`, smoke-tested on the PC with peak and RMS printed per corpus.
2. Done 24 December 2026: Earnings-21 call windows (`prep_v9.py`) and the audiobook blind lists (`prep_v9_blind.py`, prep_v8's rules with v9's shards 29 + 118k, LibriSpeech train-clean-360, salt b9), smoke-tested on the PC; v8's 319 blind speakers added to `earlier-speakers.txt`.
3. NeuTTS Air at code 13bfaf3 (licences read 24 December 2026, above): environment built on the PC (espeak-ng 1.52, torch 2.8 CPU; torchao 0.13 and pyarrow below 21 pinned, found by the smoke run). The weights are gated on Hugging Face (the form asks affiliation and role; licence Apache 2.0): **the owner** accepts on both model pages and provides a read token, kept out of the repository and copied to the pod by scp. Then one clone of Neuphonic's own sample voice on the PC (`blind_neutts.py --sample`), and the owner's consent decision before any real reader is cloned.
4. Done 24 December 2026: `eval_v9.py` with the call stratum in the adoption rule, smoke-tested on the PC (16 clips; it stops on any clip far above full scale).
5. Done 24 December 2026, not yet run: `blind_neutts.py`, `gpu_run_v9.sh`, `pack_v9.sh` (syntax checked). LibriSpeech train-clean-360 (23 GB) downloads in the background during generation, since it is needed only for the blind lists.
6. The owner's approval of the live hourly price.
