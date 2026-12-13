"""Generators for the v4 voice training data (see docs/VOICE-V4-PLAN.md). All allow commercial
use: SpeechT5 TTS and HiFi-GAN (MIT), BigVGAN v2 (MIT), Vocos (MIT), Kokoro (Apache 2.0),
Piper voices whose model cards give a commercial-use dataset licence.

Every function returns float32 mono audio at 16 kHz.
"""
import glob
import json
import os
import sys

import numpy as np
import torch
from scipy.signal import resample_poly

TOOLS = os.environ.get("SENTINEL_TOOLS") or os.path.join(os.environ["LOCALAPPDATA"], "sentinel-tools")
DEV = "cuda" if torch.cuda.is_available() else "cpu"


def cpu_quota():
    """CPUs this process may really use: the cgroup quota on a rented pod, which reports
    the host's CPU count (96) while allowing about 7.6."""
    try:
        q, p = open("/sys/fs/cgroup/cpu.max").read().split()
        if q != "max":
            return max(1, int(int(q) / int(p)))
    except (OSError, ValueError):
        pass
    return os.cpu_count() or 4


def _cap_onnx_threads():
    # ONNX Runtime (Kokoro, Piper) starts one spinning thread per reported CPU; on a pod
    # that is 96 threads fighting over a quota of about 8, which made Kokoro ~10x slower.
    # Only the thread count changes; the audio is the same.
    try:
        import onnxruntime as ort
    except ImportError:
        return
    if getattr(ort.InferenceSession, "_sentinel_capped", False):
        return
    base = ort.InferenceSession

    class Capped(base):
        _sentinel_capped = True

        def __init__(self, path, *a, sess_options=None, **k):
            if a and isinstance(a[0], ort.SessionOptions):
                sess_options, a = a[0], a[1:]
            o = sess_options or ort.SessionOptions()
            o.intra_op_num_threads = cpu_quota()
            o.inter_op_num_threads = 1
            o.add_session_config_entry("session.intra_op.allow_spinning", "0")
            super().__init__(path, *a, sess_options=o, **k)

    ort.InferenceSession = Capped


_cap_onnx_threads()
REVS = {
    "microsoft/speecht5_tts": "30fcde30f1",
    "microsoft/speecht5_hifigan": "bb6f429406",
    "nvidia/bigvgan_v2_22khz_80band_256x": "633ff708ed",
    "charactr/vocos-mel-24khz": "0feb3fdd92",
}
# Piper voices allowed by the licence of the data they were trained on (model cards, 2026-12-11)
PIPER_VOICES = ["en_US-libritts_r-medium", "en_US-libritts-high", "en_US-ljspeech-high", "en_GB-vctk-medium",
                "en_US-hifi_tts_92-medium", "en_GB-cori-high", "en_GB-aru-medium"]


def to16k(x, sr):
    if sr == 16000:
        return x.astype(np.float32)
    from math import gcd
    g = gcd(int(sr), 16000)
    return resample_poly(x, 16000 // g, int(sr) // g).astype(np.float32)


def from16k(x, sr):
    from math import gcd
    g = gcd(int(sr), 16000)
    return resample_poly(x, int(sr) // g, 16000 // g).astype(np.float32)


class SpeechT5:
    def __init__(self):
        from transformers import SpeechT5ForTextToSpeech, SpeechT5HifiGan, SpeechT5Processor
        self.proc = SpeechT5Processor.from_pretrained("microsoft/speecht5_tts", revision=REVS["microsoft/speecht5_tts"])
        self.tts = SpeechT5ForTextToSpeech.from_pretrained("microsoft/speecht5_tts", revision=REVS["microsoft/speecht5_tts"]).eval().to(DEV)
        self.voc = SpeechT5HifiGan.from_pretrained("microsoft/speecht5_hifigan", revision=REVS["microsoft/speecht5_hifigan"]).eval().to(DEV)
        # speaker x-vectors of the seven original CMU ARCTIC speakers (CMU licence, any use),
        # from Matthijs/cmu-arctic-xvectors revision 5c1297a (MIT)
        self.xvec = np.load(os.path.join(TOOLS, "xvect", "xvectors-cmu7.npy"))

    def say(self, text, rng):
        inp = self.proc(text=text[:500], return_tensors="pt")
        spk = torch.tensor(self.xvec[rng.integers(len(self.xvec))], dtype=torch.float32)[None].to(DEV)
        with torch.inference_mode():
            wav = self.tts.generate_speech(inp["input_ids"][:, :450].to(DEV), spk, vocoder=self.voc)
        return wav.cpu().numpy().astype(np.float32)

    def vocode(self, x16):
        """Copy-synthesis: real 16 kHz audio -> SpeechT5 log-mel -> HiFi-GAN."""
        mel = self.proc(audio_target=x16, sampling_rate=16000, return_tensors="pt")["input_values"]
        with torch.inference_mode():
            return self.voc(mel[0].to(DEV)).cpu().numpy().astype(np.float32)


class BigVGAN:
    def __init__(self):
        sys.path.insert(0, os.path.join(TOOLS, "BigVGAN"))
        import bigvgan
        from env import AttrDict
        from huggingface_hub import hf_hub_download
        from meldataset import get_mel_spectrogram
        r = "nvidia/bigvgan_v2_22khz_80band_256x"
        self.h = AttrDict(json.load(open(hf_hub_download(r, "config.json", revision=REVS[r]))))
        self.m = bigvgan.BigVGAN(self.h, use_cuda_kernel=False)
        self.m.load_state_dict(torch.load(hf_hub_download(r, "bigvgan_generator.pt", revision=REVS[r]), map_location="cpu")["generator"])
        self.m.remove_weight_norm()
        self.m.eval().to(DEV)
        self.mel = get_mel_spectrogram

    def vocode(self, x16):
        x = torch.from_numpy(from16k(x16, self.h.sampling_rate))[None]
        with torch.inference_mode():
            y = self.m(self.mel(x, self.h).to(DEV))[0, 0].cpu().numpy()
        return to16k(y, self.h.sampling_rate)


class VocosV:
    def __init__(self):
        from vocos import Vocos
        self.v = Vocos.from_pretrained("charactr/vocos-mel-24khz", revision=REVS["charactr/vocos-mel-24khz"]).eval().to(DEV)

    def vocode(self, x16):
        x = torch.from_numpy(from16k(x16, 24000))[None]
        with torch.inference_mode():
            y = self.v(x.to(DEV))[0].cpu().numpy()
        return to16k(y, 24000)


class KokoroV:
    def __init__(self):
        from kokoro_onnx import Kokoro
        d = os.path.join(TOOLS, "kokoro")
        self.k = Kokoro(os.path.join(d, "kokoro-v1.0.onnx"), os.path.join(d, "voices-v1.0.bin"))
        # English voices only (American a*, British b*)
        self.voices = sorted(v for v in self.k.get_voices() if v[:1] in "ab" and v[1:2] in "fm" and v[2:3] == "_")

    def say(self, text, rng, voices=None):
        vs = voices or self.voices
        v = vs[rng.integers(len(vs))]
        lang = "en-us" if v.startswith("a") else "en-gb"
        x, sr = self.k.create(text[:400], voice=v, speed=float(rng.uniform(0.85, 1.15)), lang=lang)
        return to16k(np.asarray(x, np.float64), sr), v


class PiperV:
    def __init__(self):
        from piper import PiperVoice
        d = os.path.join(TOOLS, "piper")
        self.voices = {n: PiperVoice.load(os.path.join(d, n + ".onnx")) for n in PIPER_VOICES}

    def say(self, text, rng, names=None):
        from piper import SynthesisConfig
        ns = names or PIPER_VOICES
        n = ns[rng.integers(len(ns))]
        v = self.voices[n]
        spk = int(rng.integers(v.config.num_speakers)) if v.config.num_speakers > 1 else None
        cfg = SynthesisConfig(speaker_id=spk, length_scale=float(rng.uniform(0.9, 1.15)))
        x = np.concatenate([c.audio_float_array for c in v.synthesize(text[:400], syn_config=cfg)])
        return to16k(x.astype(np.float64), v.config.sample_rate), f"{n}#{spk}"
