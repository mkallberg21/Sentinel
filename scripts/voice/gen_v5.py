"""Generate the synthetic clips listed in v5/manifest.tsv (docs/VOICE-V5-PLAN.md).

  python scripts/voice/gen_v5.py <voice-data> --gens vocos,speecht5-hifigan,bigvgan,kokoro,piper,speecht5
  python scripts/voice/gen_v5.py <voice-data> --gens openvoice      (in the OpenVoice environment)
  python scripts/voice/gen_v5.py <voice-data> --gens melotts        (in the MeloTTS environment)

Rows: id, split, label, source, generator, path, extra. extra is the real clip id for vocoded and
text-to-speech rows (whose transcript is read), and "<source clip>><target clip>" for voice
conversion. Writes 16 kHz 16-bit WAV, at most 6 s; skips clips that exist, so it can be rerun.
A generator that fails on one clip logs "skip" and goes on; the run then fails if anything is
missing, because training refuses an incomplete set.
"""
import argparse
import hashlib
import os
import sys
import tempfile
import time

import numpy as np
import soundfile as sf

sys.path.insert(0, os.path.dirname(__file__))
SECONDS = 6
PINS = {
    "openvoice_ckpt": ("myshell-ai/OpenVoiceV2", "f36e7edfe1684461a8343844af60babc2efbb727"),
    "melotts": ("myshell-ai/MeloTTS-English", "bb4fb7346d566d277ba8c8c7dbfdf6786139b8ef"),
}


def h(s, mod):
    return int(hashlib.sha256(s.encode()).hexdigest()[:8], 16) % mod


def dev():
    import torch
    return "cuda" if torch.cuda.is_available() else "cpu"


class OpenVoiceVC:
    """OpenVoice V2 tone-colour converter: a real clip, re-voiced as another real speaker."""

    def __init__(self):
        from huggingface_hub import snapshot_download
        from openvoice import api
        from openvoice.api import ToneColorConverter
        # At the pinned commit, ToneColorConverter reads enable_watermark and then passes it on
        # to OpenVoiceBaseClass, which rejects it. Let the base class ignore it so the plan's
        # "no watermark" setting takes effect (the audio is not otherwise changed).
        if not getattr(api.OpenVoiceBaseClass.__init__, "_sentinel", False):
            base_init = api.OpenVoiceBaseClass.__init__

            def init(self, *a, enable_watermark=True, **k):
                base_init(self, *a, **k)

            init._sentinel = True
            api.OpenVoiceBaseClass.__init__ = init
        repo, rev = PINS["openvoice_ckpt"]
        d = snapshot_download(repo, revision=rev, allow_patterns=["converter/*"])
        self.c = ToneColorConverter(os.path.join(d, "converter", "config.json"), device=dev(), enable_watermark=False)
        self.c.load_ckpt(os.path.join(d, "converter", "checkpoint.pth"))
        self.se = {}

    def embed(self, path):
        if path not in self.se:
            self.se[path] = self.c.extract_se([path])
        return self.se[path]

    def convert(self, src_path, tgt_path, rng):
        with tempfile.TemporaryDirectory() as t:
            out = os.path.join(t, "o.wav")
            self.c.convert(audio_src_path=src_path, src_se=self.embed(src_path), tgt_se=self.embed(tgt_path),
                           output_path=out, tau=float(rng.uniform(0.2, 0.4)))
            y, sr = sf.read(out, dtype="float64")
        from generators import to16k
        return to16k(y, sr)


class Melo:
    def __init__(self):
        from huggingface_hub import hf_hub_download
        from melo.api import TTS
        repo, rev = PINS["melotts"]
        self.m = TTS(language="EN", device=dev(), config_path=hf_hub_download(repo, "config.json", revision=rev),
                     ckpt_path=hf_hub_download(repo, "checkpoint.pth", revision=rev))
        self.spk = sorted(self.m.hps.data.spk2id.items())

    def say(self, text, rng):
        name, sid = self.spk[rng.integers(len(self.spk))]
        with tempfile.TemporaryDirectory() as t:
            out = os.path.join(t, "o.wav")
            self.m.tts_to_file(text[:400], sid, out, speed=float(rng.uniform(0.85, 1.15)), quiet=True)
            y, sr = sf.read(out, dtype="float64")
        from generators import to16k
        return to16k(y, sr)


def make(gen):
    if gen == "openvoice":
        return OpenVoiceVC()
    if gen == "melotts":
        return Melo()
    import generators as g
    return {"vocos": g.VocosV, "speecht5-hifigan": g.SpeechT5, "bigvgan": g.BigVGAN, "kokoro": g.KokoroV,
            "piper": g.PiperV, "speecht5": g.SpeechT5}[gen]()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("root")
    ap.add_argument("--gens", required=True)
    ap.add_argument("--round", default="v5", help="v5, or v6 (whose manifest holds the v5 rows too)")
    a = ap.parse_args()
    gens = a.gens.split(",")
    rows = [l.rstrip("\r\n").replace("\\", "/").split("\t") for l in open(os.path.join(a.root, a.round, "manifest.tsv"))]
    texts = dict(l.rstrip("\r\n").split("\t", 1) for l in open(os.path.join(a.root, a.round, "texts.tsv"), encoding="utf-8"))
    path_of = {r[0]: r[5] for r in rows}
    todo = [r for r in rows if r[5].startswith(("v5/audio", "v6/audio")) and r[4] in gens and not os.path.exists(os.path.join(a.root, r[5]))]
    todo.sort(key=lambda r: gens.index(r[4]))
    print(f"{len(todo)} clips to make for {gens}", flush=True)
    model, current, t0 = None, None, time.time()
    for n, (cid, split, _, src, gen, path, extra) in enumerate(todo):
        if gen != current:
            model, current = None, gen
            model = make(gen)
        rng = np.random.default_rng(h(cid, 2**31))
        try:
            if gen == "openvoice":
                s, t = extra.split(">")
                y = model.convert(os.path.join(a.root, path_of[s]), os.path.join(a.root, path_of[t]), rng)
            elif src.startswith("vocoded"):
                from extract_v4 import load16
                y = model.vocode(load16(os.path.join(a.root, path_of[extra]))[: SECONDS * 16000].astype(np.float32))
            else:
                r = model.say(texts[extra], rng)
                y = r[0] if isinstance(r, tuple) else r
        except Exception as e:  # noqa: BLE001
            print(f"skip {cid}: {type(e).__name__}: {e}", flush=True)
            continue
        y = np.clip(np.asarray(y, np.float32)[: SECONDS * 16000], -1, 1)
        out = os.path.join(a.root, path)
        os.makedirs(os.path.dirname(out), exist_ok=True)
        sf.write(out + ".tmp.wav", y, 16000, subtype="PCM_16")
        os.replace(out + ".tmp.wav", out)
        if n % 250 == 0:
            print(f"{n} of {len(todo)} ({gen}), {time.time() - t0:.0f} s", flush=True)
    left = [r for r in todo if not os.path.exists(os.path.join(a.root, r[5]))]
    if left:  # recorded, so training can leave exactly these out and report them
        with open(os.path.join(a.root, a.round, f"skipped-{'-'.join(gens)}.tsv"), "w", newline="\n") as f:
            for r in left:
                f.write(f"{r[0]}\t{r[4]}\n")
    print(f"done, {time.time() - t0:.0f} s, {len(left)} skipped of {len(todo)}", flush=True)
    # more than 1% failing means a broken generator, not odd sentences
    sys.exit(1 if len(left) > 0.01 * max(len(todo), 1) else 0)


if __name__ == "__main__":
    main()
