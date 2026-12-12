# Voice model v4: plan, data and blind test (committed before any v4 training)

Why: v3 and a pretrained-model probe were trained on one corpus of real speech (VCTK, inside ASVspoof 2019) and 2019-era synthesis. Out of domain, v3 caught 0.3% of modern Edge voices and the probe flagged 63% of real audiobook speech (docs/VOICE.md). Both learned the corpus, not synthesis. v4 changes the data first.

## Training data (all allow commercial use)

| Kind | Source | Licence |
|---|---|---|
| Real speech | ASVspoof 2019 bona fide (VCTK speakers, training split) | ODC Attribution |
| Real speech | LibriSpeech dev-clean and dev-other (audiobooks, speakers disjoint from test-clean) | CC BY 4.0 |
| Synthetic | ASVspoof 2019 training attacks A01 to A06 | ODC Attribution |
| Synthetic, vocoded | The real training clips above, re-synthesised from their mel spectrogram by neural vocoders: SpeechT5 HiFi-GAN (microsoft/speecht5_hifigan), BigVGAN v2 (nvidia/bigvgan_v2_22khz_80band_256x), Vocos (charactr/vocos-mel-24khz) | MIT |
| Synthetic, text to speech | SpeechT5 TTS (microsoft/speecht5_tts, CMU Arctic x-vectors, MIT), Kokoro (hexgrad/Kokoro-82M, Apache 2.0), Piper voices whose model cards name a commercial-use dataset licence | MIT / Apache 2.0 / per voice |

Vocoded copies are the key change: the same speaker, room and microphone appear on both sides, so the only difference left to learn is the synthesis.

Amendment, before any training (generation measured on this CPU): each real clip gets one vocoded copy, vocoder chosen by hash, Vocos 60%, SpeechT5 HiFi-GAN 35%, BigVGAN 5% (BigVGAN takes about 23 s per clip here, Vocos 0.2 s). SpeechT5 TTS speaker vectors are limited to the seven original CMU ARCTIC speakers (CMU licence, any use). Piper voices used: libritts_r, libritts, vctk, hifi_tts_92, aru (CC BY 4.0), ljspeech, cori (public domain); excluded for their licences: l2arctic, ryan, semaine, hfc (non-commercial), lessac (restricted), jenny (unclear), arctic (some speakers unlicensed). Sizes (`scripts/voice/gen_v4.py manifest`): 31,594 clips; train 7,038 real and 16,654 synthetic; dev 2,309 real and 5,593 synthetic. Text-to-speech clips: 1,500 per generator reading LibriSpeech dev sentences.

Every clip is used clean, through an 8 kHz phone band, and through Opus at 16 kbit/s, applied to both classes alike.

## Choices made on the dev split only

Dev split: held-back speakers of the same training sources (ASVspoof dev, a speaker-disjoint part of LibriSpeech dev). Model size, layer, epochs and the threshold (2% of real dev speech flagged, all conditions pooled) come from dev only.

## Blind test (not used for any choice)

1. **Parler-TTS mini v1** (parler-tts/parler-tts-mini-v1, Apache 2.0), a generator family absent from training, reading LibriSpeech test-clean sentences, against the real LibriSpeech test-clean recordings (CC BY 4.0, speakers absent from training).
2. The ASVspoof 2019 evaluation split (attacks A07 to A19), reported as before. It has informed three earlier choices, so it is reported but not called blind.
3. The Microsoft Edge voices test (`scripts/voice/ood_compare.py`). It informed the decision to change the data, so it is reported but not called blind.

## Adoption rule

v4 replaces v3 only if, on the blind test, it beats v3 in every condition, and it is reported against the proposed target (at least 80% of synthetic speech caught with at most 2% of real speech flagged). If it does not meet the target, it is reported as such.

Amendment, before any training or test result: Parler-TTS generation stops at 6.5 s of audio. The test only ever reads the first 6 s of each clip and generation runs left to right, so the clips the test sees are drawn from the same model as before; voicing whole sentences took about 10 minutes per clip on this CPU. The 22 clips already made in full are kept (only their first 6 s are read).
