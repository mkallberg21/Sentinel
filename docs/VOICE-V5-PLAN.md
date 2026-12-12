# Voice model v5: plan, data and blind test (committed before any v5 training)

Why: on its blind test, v4-ssl caught 80 to 90% of synthetic speech but flagged 4 to 11% of real audiobook recordings (docs/VOICE.md, docs/voice-model-v4-report.json). Its real speech came from two corpora (VCTK inside ASVspoof, and 73 LibriSpeech speakers), so recordings unlike those look suspicious to it. v5 widens the real side first, simulates rooms and noise on both sides, and fine-tunes the speech model instead of freezing it.

## Training data (all allow commercial use)

Everything in v4 (docs/VOICE-V4-PLAN.md), plus:

| Kind | Source | Licence |
|---|---|---|
| Real speech, many settings | People's Speech, CC BY subset ("clean"), training files 0, 200, 400, 600 of 804 (MLCommons/peoples_speech at f10597c); public proceedings, oral histories, speeches | CC BY 2.0 to 4.0 |
| Real speech, meeting rooms | AMI meeting corpus, headset (ihm) and single distant microphone (sdm) training files (edinburghcstr/ami at 46f28f2) | CC BY 4.0 |
| Rooms and noise | Room impulse responses and point-source noises (OpenSLR 28) | Apache 2.0 |
| Synthetic, vocoded | One vocoded copy of every new real clip, as in v4; BigVGAN's share rises to 30% (it was the weakest-caught generator on v4 dev, and the GPU makes it cheap) | MIT |
| Synthetic, voice conversion | OpenVoice V2 tone-colour converter (myshell-ai/OpenVoiceV2; code github.com/myshell-ai/OpenVoice at 74a1d14): real clips converted to another real speaker's voice | MIT |
| Synthetic, text to speech | MeloTTS English (myshell-ai/MeloTTS-English), plus v4's Kokoro, Piper and SpeechT5, reading transcripts of the new real training speech | MIT / Apache 2.0 |

Splits are by recording source (People's Speech source id, AMI meeting), so no source appears in both training and dev. Every clip is used clean, through an 8 kHz phone band, and through Opus at 16 kbit/s; during training each clip also gets, at random, a room impulse response and/or background noise at 5 to 25 dB. All of this is applied to both classes alike, so rooms, noise and codecs cannot tell them apart.

Exact clip counts are recorded as an amendment once the manifest exists, before training.

## Models

1. **v5-ft-base**: wav2vec2-base (facebook/wav2vec2-base at 0b5b8e8, Apache 2.0) fine-tuned end to end with a small classification head.
2. **v5-ft-xlsr**: wav2vec2 XLS-R 300M (facebook/wav2vec2-xls-r-300m at 1a640f3, Apache 2.0), fine-tuned the same way; larger and multilingual.
3. **v4-ssl retrained** on the v5 data (frozen features), to separate the effect of the data from the effect of fine-tuning.

Phone-sized models come after this round, by distilling the adopted model; they are not part of v5.

## Choices made on the dev split only

Epochs, learning rate, augmentation strength and the threshold (2% of real dev clips flagged, all conditions pooled; dev real speech now includes People's Speech and AMI sources held out from training) come from dev only.

## Blind test (not used for any choice)

1. **Voice clones of held-out people.** Chatterbox (ResembleAI/chatterbox, MIT; code github.com/resemble-ai/chatterbox at ab55923), absent from training, clones each speaker from one of their real clips and reads a different sentence of theirs. Speakers: 150 People's Speech sources from its test split (clean/test file 0 of 9) and 150 AMI speakers from its test meetings (ihm and sdm test file 0 of 4), none in training or dev. Against: those speakers' real recordings (different clips from the reference). This is the threat Sentinel exists for: a familiar voice saying something new. Chatterbox always adds an inaudible watermark; here its watermark step is replaced by a pass-through, because an attacker would remove it and a detector must not rely on it. The clips are kept private and not committed.
2. Reported but not blind, because they informed earlier decisions: Parler-TTS against LibriSpeech test-clean (the v4 blind test), ASVspoof 2019 attacks A07 to A19, Microsoft Edge voices.

## Adoption rule

A v5 model replaces v3 in the desktop app only if, on the blind test in every condition (clean, phone band, Opus), it flags at most 2% of real clips and catches more synthetic clips than v3. It is also reported against the target (at least 80% caught at at most 2% flagged). Otherwise it is reported and not adopted.

## Amendment, after inspecting the downloaded files and before any training or result

The source counts above were wrong. People's Speech files are ordered by source, so one file holds few sources: training files 0, 200, 400 and 600 hold 17, 51, 81 and 127 sources, and test file 0 holds 9. AMI's held-out test meetings have about 20 speakers in all, not 150 (test file 0 has 4). Changes:

- Training adds People's Speech files 300, 500, 700 and 800 (more sources); each source contributes at most 60 clips, each AMI speaker at most 150, so no single recording dominates.
- The blind test uses every People's Speech test file (0 to 8) and every AMI test file (ihm and sdm, 0 to 3). It has 300 clone and real pairs: 150 from People's Speech, spread evenly over its test sources, and 150 from AMI, spread evenly over its test speakers, half headset and half distant microphone. Speakers are fewer than first planned; the report states the exact counts.
- People's Speech clips shorter than 4 s and AMI clips shorter than 3 s are not used.

## Amendment 2, after building the lists and before any training

A check of the lists found 5 of the 18 AMI training speakers also in dev, because AMI was split by meeting and the same people attend several meetings. AMI is now split by speaker. The same check found no blind-test speaker or source in training or dev (16 AMI speakers, 82 People's Speech sources) and no reference clip scored as real. Before this fix the lists held: train 19,191 real and 35,426 synthetic, dev 5,460 real and 10,468 synthetic; new real sources 522 People's Speech and 18 AMI speakers; blind pairs 150 People's Speech, 75 AMI headset, 75 AMI distant microphone. MeloTTS has 800 clips (640 train, 160 dev) and OpenVoice conversions 5,143. Final counts after the fix are in the v5 report.
