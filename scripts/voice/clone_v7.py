"""Voice clones for v7 (docs/VOICE-V7-PLAN.md): training and dev clones, and the blind test.

Each system runs in its own environment:
  python scripts/voice/clone_v7.py <voice-data> --gen zonos      --list train [--worker I --of N] [--deadline UNIX]
  python scripts/voice/clone_v7.py <voice-data> --gen chatterbox --list train [...]
  python scripts/voice/clone_v7.py <voice-data> --gen cosyvoice2 --list blind
  --limit N: smoke test, first N rows only.

train: the v7/manifest.tsv rows whose generator is --gen. extra is "<reference clip>><text
clip>": the speaker is cloned from the reference clip and reads the text clip's transcript
(v7/texts.tsv). Output is the row's path.
blind: v7/blind/pairs.tsv. The speaker is cloned from the reference clip and reads the real
clip's sentence. Output v7/blind/clone/<uid>.wav. Nothing from the blind test is used for any
choice.

Every clone reads at most 20 words (the models read 6 s). Watermarks are removed (an attacker
would). Output is 16 kHz 16-bit WAV, written to a temporary name then renamed, so the script
can be rerun and skips what exists. --deadline stops cleanly at that time (the plan's time cap);
rows not made are written to v7/skipped-<gen>-<worker>.tsv, which training leaves out.

Pins: Zonos code bc40d98 and weights Zyphra/Zonos-v0.1-transformer 9d8331f (Apache 2.0);
Chatterbox code ab55923 and weights ResembleAI/chatterbox 5bb1f6e (MIT); CosyVoice code
06becc8 (Apache 2.0, with its Matcha-TTS submodule, MIT) and weights
FunAudioLLM/CosyVoice2-0.5B eec1ae6 (Apache 2.0).
"""
import argparse
import hashlib
import os
import sys
import time

import numpy as np
import soundfile as sf
import torch
from scipy.signal import resample_poly

PINS = {
    "zonos": ("Zyphra/Zonos-v0.1-transformer", "9d8331fc49cb5ba8aad2bb56cafd809c66598f4e"),
    "chatterbox": ("ResembleAI/chatterbox", "5bb1f6ee58e50c3b8d408bc82a6d3740c2db6e18"),
    "cosyvoice2": ("FunAudioLLM/CosyVoice2-0.5B", "eec1ae6c79877dbd9379285cf8789c9e0879293d"),
}
WORDS = 20


def h(s):
    return int(hashlib.sha256(s.encode()).hexdigest()[:8], 16)


class Zonos:
    def __init__(self, dev):
        from zonos.model import Zonos as Z
        from zonos.speaker_cloning import SpeakerEmbeddingLDA
        self.dev = dev
        self.m = Z.from_pretrained(PINS["zonos"][0], revision=PINS["zonos"][1], device=dev)
        self.m.requires_grad_(False).eval()
        # built on the CPU: under a CUDA device context Zonos's mel filterbank mixes devices (v6)
        self.spk = SpeakerEmbeddingLDA(device="cpu")
        self.sr = self.m.autoencoder.sampling_rate

    def clone(self, ref, ref_text, text):
        from zonos.conditioning import make_cond_dict
        wav, sr = sf.read(ref, dtype="float32", always_2d=True)
        _, e = self.spk(torch.from_numpy(wav.T.copy()), sr)
        e = e.unsqueeze(0).to(self.dev, torch.bfloat16)
        cond = self.m.prepare_conditioning(make_cond_dict(text=text, speaker=e, language="en-us"))
        codes = self.m.generate(cond, max_new_tokens=86 * 12, progress_bar=False)
        y = self.m.autoencoder.decode(codes).cpu()[0].float().numpy()
        return (y.mean(0) if y.ndim > 1 else y), self.sr


class Chatterbox:
    FILES = ["ve.safetensors", "t3_cfg.safetensors", "s3gen.safetensors", "tokenizer.json", "conds.pt"]

    def __init__(self, dev):
        from chatterbox.tts import ChatterboxTTS
        from huggingface_hub import snapshot_download
        d = snapshot_download(PINS["chatterbox"][0], revision=PINS["chatterbox"][1], allow_patterns=self.FILES)
        self.m = ChatterboxTTS.from_local(d, dev)
        self.m.watermarker.apply_watermark = lambda wav, sample_rate=None: wav  # pass-through
        self.sr = self.m.sr

    def clone(self, ref, ref_text, text):
        return self.m.generate(text, audio_prompt_path=ref).squeeze(0).cpu().numpy(), self.sr


class CosyVoice2:
    def __init__(self, dev):
        from huggingface_hub import snapshot_download
        d = snapshot_download(PINS["cosyvoice2"][0], revision=PINS["cosyvoice2"][1])
        code = os.environ.get("COSYVOICE_DIR")
        if code:
            sys.path[:0] = [code, os.path.join(code, "third_party", "Matcha-TTS")]
        from cosyvoice.cli.cosyvoice import CosyVoice2 as C
        self.m = C(d, load_jit=False, load_trt=False, fp16=False)
        self.sr = self.m.sample_rate

    def clone(self, ref, ref_text, text):
        # zero-shot: the model is given the whole reference clip and its transcript (no
        # watermark); a reference too long to keep whole has no transcript (prep_v7) and is
        # cloned from the audio alone
        if ref_text:
            out = self.m.inference_zero_shot(text, ref_text, ref, stream=False)
        else:
            out = self.m.inference_cross_lingual(text, ref, stream=False)
        parts = [o["tts_speech"] for o in out]
        return torch.cat(parts, dim=1)[0].cpu().numpy(), self.sr


GENS = {"zonos": Zonos, "chatterbox": Chatterbox, "cosyvoice2": CosyVoice2}


def jobs(root, gen, which):
    """(id, reference clip, reference transcript, text, output path)."""
    read = lambda p: [l.rstrip("\r\n").replace("\\", "/").split("\t") for l in open(os.path.join(root, p), encoding="utf-8")]  # noqa: E731
    if which == "blind":
        ref_texts = dict(read("v7/blind/ref-texts.tsv"))
        return [(uid, os.path.join(root, ref), ref_texts[uid], text, os.path.join(root, "v7", "blind", "clone", uid + ".wav"))
                for uid, corpus, spk, ref, real, text in read("v7/blind/pairs.tsv")]
    texts = dict(read("v7/texts.tsv"))
    paths = {r[0]: r[5] for r in read("v7/manifest.tsv") if r[2] == "0"}
    return [(r[0], os.path.join(root, paths[r[6].split(">")[0]]), texts[r[6].split(">")[0]], texts[r[6].split(">")[1]],
             os.path.join(root, r[5])) for r in read("v7/manifest.tsv") if r[2] == "1" and r[4] == gen]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("root")
    ap.add_argument("--gen", choices=sorted(GENS), required=True)
    ap.add_argument("--list", choices=["train", "blind"], required=True)
    ap.add_argument("--worker", type=int, default=0)
    ap.add_argument("--of", type=int, default=1)
    ap.add_argument("--deadline", type=float, default=0)
    ap.add_argument("--limit", type=int, default=0)
    a = ap.parse_args()
    js = [j for j in jobs(a.root, a.gen, a.list) if h(j[0]) % a.of == a.worker]
    if a.limit:
        js = js[: a.limit]
    dev = "cuda" if torch.cuda.is_available() else "cpu"
    m = GENS[a.gen](dev)
    t0, failed, made, late = time.time(), [], 0, []
    for n, (uid, ref, ref_text, text, out) in enumerate(js):
        if os.path.exists(out):
            continue
        if a.deadline and time.time() > a.deadline:
            late = [j[0] for j in js[n:] if not os.path.exists(j[4])]
            print(f"deadline reached: {len(late)} not made", flush=True)
            break
        torch.manual_seed(h(uid))
        words = " ".join(text.split()[:WORDS])
        try:
            y, sr = m.clone(ref, ref_text, words)
            y = np.asarray(y, dtype=np.float64).reshape(-1)
        except Exception as e:  # noqa: BLE001
            print(f"skip {uid}: {type(e).__name__}: {e}", flush=True)
            failed.append(uid)
            continue
        if sr != 16000:
            from math import gcd
            g = gcd(int(sr), 16000)
            y = resample_poly(y, 16000 // g, int(sr) // g)
        y = y[: 6 * 16000]
        if len(y) < 16000:
            print(f"skip {uid}: under 1 s of audio", flush=True)
            failed.append(uid)
            continue
        os.makedirs(os.path.dirname(out), exist_ok=True)
        sf.write(out + ".tmp.wav", np.clip(y, -1, 1).astype(np.float32), 16000, subtype="PCM_16")
        os.replace(out + ".tmp.wav", out)
        made += 1
        if made % 25 == 1:
            print(f"{n + 1} of {len(js)}, {time.time() - t0:.0f} s, {(time.time() - t0) / made:.1f} s per clone", flush=True)
    if a.list == "train" and (failed or late):
        with open(os.path.join(a.root, "v7", f"skipped-{a.gen}-{a.worker}.tsv"), "w", newline="\n") as f:
            for uid in failed + late:
                f.write(f"{uid}\t{a.gen}\n")
    if a.list == "blind" and failed and not a.limit:
        # a pair whose clone fails is left out on both sides and counted in the report
        with open(os.path.join(a.root, "v7", "blind", f"failed-{a.worker}.tsv"), "w", newline="\n") as f:
            for uid in failed:
                f.write(f"{uid}\n")
    print(f"done {len(js) - len(failed) - len(late)} of {len(js)}, {time.time() - t0:.0f} s, {len(failed)} failed, {len(late)} past the deadline", flush=True)
    # the blind test has no time cap, and stops the run if more than 1% of its clones fail
    if a.list == "blind":
        sys.exit(1 if late or len(failed) > 0.01 * len(js) else 0)
    sys.exit(1 if len(failed) > 0.01 * len(js) + 3 else 0)


if __name__ == "__main__":
    main()
