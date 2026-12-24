"""Build the v6 voice data lists (docs/VOICE-V6-PLAN.md).

  python scripts/voice/prep_v6.py <voice-data>

Reads <voice-data>/v5 (v5 manifest, texts and real clips) and <voice-data>/v6-src:
  voxpopuli/train-*.parquet, voxpopuli/test-*.parquet   (facebook/voxpopuli, en, CC0)
  mls/train-*.parquet, mls/test-*.parquet               (parler-tts/mls_eng, CC BY 4.0)
Writes:
  v6/real/<split>/<id>.flac     new real clips, 16 kHz mono, at most 6 s
  v6/manifest.tsv               every v5 row, the new real clips and one vocoded copy of each
  v6/texts.tsv                  v5 texts plus the new transcripts
  v6/blind/pairs.tsv            blind test: uid, group, speaker, reference clip, real clip, text
Splits are by speaker (1 in 5 to dev). Blind-test speakers come from the corpora's test splits;
any that also appear in the training files used are dropped and counted. Deterministic: every
choice is a hash of the clip or speaker id.
"""
import collections
import glob
import hashlib
import io
import os
import sys

import av
import numpy as np
import pyarrow.parquet as pq
import soundfile as sf
from scipy.signal import resample_poly

SECONDS = 6
PER_SPEAKER = 30
CAP = {"voxpopuli": 6000, "mls": 6000}  # new real clips per corpus (train and dev together)
BLIND = {"voxpopuli": 300, "mls": 300}  # clone and real pairs per corpus
COLS = {"voxpopuli": ("audio_id", "speaker_id", "raw_text"), "mls": ("original_path", "speaker_id", "transcript")}


def h(s, mod):
    return int(hashlib.sha256(s.encode()).hexdigest()[:8], 16) % mod


def short(orig):
    return hashlib.sha1(orig.encode()).hexdigest()[:16]


def decode(b):
    """Any format the corpus uses (MLS is published compressed), to 16 kHz mono."""
    try:  # some files carry non-UTF-8 tags; PyAV 19 dropped metadata_errors
        c = av.open(io.BytesIO(b), metadata_errors="ignore")
    except TypeError:
        c = av.open(io.BytesIO(b), metadata_encoding="latin-1")
    with c:
        st = c.streams.audio[0]
        sr, ch = st.rate, st.channels
        frames = [f.to_ndarray() for f in c.decode(audio=0)]
    # scale integer PCM to [-1, 1] BEFORE mixing channels: averaging first turned int16 into
    # float, so the scaling below was skipped and stereo 16-bit files came out about 32768
    # times too loud, clipped to a square wave (F-30, 79 of the 200 real Earnings-22 clips)
    frames = [f.astype(np.float64) / float(np.iinfo(f.dtype).max + 1) if f.dtype.kind == "i" else f.astype(np.float64)
              for f in frames]
    if ch > 1:
        frames = [f.mean(0) if f.shape[0] == ch else f.reshape(-1, ch).mean(1) for f in frames]
    x = np.concatenate([f.reshape(-1) for f in frames])
    if sr != 16000:
        from math import gcd
        g = gcd(sr, 16000)
        x = resample_poly(x, 16000 // g, sr // g)
    return x


def rows_of(corpus, files):
    """(parquet, row, clip id, speaker, text) for usable clips: 4 to 20 words of text."""
    cid_col, spk_col, txt_col = COLS[corpus]
    for p in files:
        t = pq.read_table(p, columns=[cid_col, spk_col, txt_col]).to_pydict()
        for i, (cid, spk, text) in enumerate(zip(t[cid_col], t[spk_col], t[txt_col])):
            text = " ".join(str(text).split())
            if 4 <= len(text.split()) <= 40 and spk not in (None, "", "None"):
                yield p, i, str(cid), f"{corpus}:{spk}", text


def clean_text(t):
    return t[:1].upper() + t[1:]


def write_clips(root, wanted):
    """wanted: {(parquet, row): output path}. Decodes each parquet once. Returns paths too short."""
    by = collections.defaultdict(dict)
    for (p, i), out in wanted.items():
        by[p][i] = out
    short_ones = set()
    for p, rows in sorted(by.items()):
        todo = {i: o for i, o in rows.items() if not os.path.exists(os.path.join(root, o))}
        if not todo:
            continue
        col = pq.read_table(p, columns=["audio"]).column("audio")
        n = 0
        for i, o in sorted(todo.items()):
            x = decode(col[i].as_py()["bytes"])[: SECONDS * 16000]
            if np.abs(x).max(initial=0.0) > 1.5:
                # far above full scale means the decoder mis-scaled it (F-30: about 32768 times); never clip
                # that silently. Up to 1.5 allows a resampler's overshoot on audio clipped at the source
                raise SystemExit(f"{os.path.basename(p)} row {i}: decoded peak {np.abs(x).max():.1f}, above full scale")
            if len(x) < 3 * 16000:
                short_ones.add(o)
                continue
            full = os.path.join(root, o)
            os.makedirs(os.path.dirname(full), exist_ok=True)
            sf.write(full, np.clip(x, -1, 1).astype(np.float32), 16000, subtype="PCM_16", format="FLAC")
            n += 1
        print(f"{os.path.basename(os.path.dirname(p))}/{os.path.basename(p)}: wrote {n} of {len(todo)}", flush=True)
    return short_ones


def cap(rows, n_per, total, salt):
    by = collections.defaultdict(list)
    for r in rows:
        by[r[3]].append(r)
    out = []
    for k in sorted(by):
        out += sorted(by[k], key=lambda r: h(salt + r[2], 1 << 30))[:n_per]
    out.sort(key=lambda r: h(salt + "all" + r[2], 1 << 30))
    return out[:total]


def spread(groups, total):
    keys = sorted(groups)
    picks, k = [], 0
    while len(picks) < total and any(groups[x] for x in keys):
        g = keys[k % len(keys)]
        if groups[g]:
            picks.append((g, groups[g].pop(0)))
        k += 1
    return picks


def main():
    root = sys.argv[1]
    src = os.path.join(root, "v6-src")
    out = os.path.join(root, "v6")
    os.makedirs(out, exist_ok=True)
    rows = [l.rstrip("\r\n").replace("\\", "/").split("\t") for l in open(os.path.join(root, "v5", "manifest.tsv"))]
    texts = dict(l.rstrip("\r\n").split("\t", 1) for l in open(os.path.join(root, "v5", "texts.tsv"), encoding="utf-8"))
    wanted, new_real, blind, dropped = {}, [], [], collections.Counter()

    for corpus in ("voxpopuli", "mls"):
        train_files = sorted(glob.glob(os.path.join(src, corpus, "train-*.parquet")))
        test_files = sorted(glob.glob(os.path.join(src, corpus, "test-*.parquet")))
        if not train_files or not test_files:
            raise SystemExit(f"{corpus}: training or test files missing in {src}")
        tr = list(rows_of(corpus, train_files))
        seen = {r[3] for r in tr}
        for p, i, cid, spk, text in cap(tr, PER_SPEAKER, CAP[corpus], corpus):
            split = "dev" if h("spk" + spk, 5) == 0 else "train"
            uid = f"{corpus[:2]}-" + short(cid)
            path = f"v6/real/{split}/{uid}.flac"
            wanted[(p, i)] = path
            new_real.append((uid, split, corpus, path, spk))
            texts[uid] = clean_text(text)
        # blind: test-split speakers with at least two clips, none in the training files used
        te = list(rows_of(corpus, test_files))
        dropped[corpus] = len({r[3] for r in te if r[3] in seen})
        groups = collections.defaultdict(list)
        for r in sorted((r for r in te if r[3] not in seen and len(r[4].split()) >= 6), key=lambda r: h("b6" + r[2], 1 << 30)):
            groups[r[3]].append(r)
        groups = {k: v for k, v in groups.items() if len(v) >= 2}
        refs = {k: v.pop(0) for k, v in groups.items()}  # reference for cloning, never scored
        # 15% extra candidates: some clips turn out under 3 s once decoded; trimmed to BLIND below
        for g, r in spread(groups, int(BLIND[corpus] * 1.15)):
            blind.append((corpus, g, refs[g], r))

    pairs = []
    for corpus, spk, ref, real in blind:
        rid, cid = f"{corpus[:2]}-" + short(ref[2]), f"{corpus[:2]}-" + short(real[2])
        rp, cp = f"v6/blind/ref/{rid}.flac", f"v6/blind/real/{cid}.flac"
        wanted[(ref[0], ref[1])] = rp
        wanted[(real[0], real[1])] = cp
        pairs.append((cid, corpus, spk, rp, cp, clean_text(real[4])))

    too_short = write_clips(root, wanted)
    new_real = [r for r in new_real if r[3] not in too_short]
    pairs = [p for p in pairs if p[3] not in too_short and p[4] not in too_short]
    pairs = [p for c in BLIND for p in [q for q in pairs if q[1] == c][: BLIND[c]]]
    for uid, split, corpus, path, spk in new_real:
        rows.append([uid, split, "0", corpus, "-", path, spk])
        k = h("voc6" + uid, 10)
        voc = "bigvgan" if k < 3 else ("speecht5-hifigan" if k < 6 else "vocos")
        rows.append([f"voc-{voc}-{uid}", split, "1", "vocoded:" + corpus, voc, f"v6/audio/{split}/voc-{voc}-{uid}.wav", uid])

    os.makedirs(os.path.join(out, "blind"), exist_ok=True)
    with open(os.path.join(out, "blind", "pairs.tsv"), "w", newline="\n", encoding="utf-8") as f:
        for p in pairs:
            f.write("\t".join(p) + "\n")
    with open(os.path.join(out, "manifest.tsv"), "w", newline="\n") as f:
        for r in rows:
            f.write("\t".join(r) + "\n")
    with open(os.path.join(out, "texts.tsv"), "w", newline="\n", encoding="utf-8") as f:
        for k in sorted(texts):
            f.write(f"{k}\t{texts[k]}\n")

    print("new real:", dict(collections.Counter((r[2], r[1]) for r in new_real)))
    print("new real speakers:", {c: len({r[4] for r in new_real if r[2] == c}) for c in CAP})
    print("too short (under 3 s, left out):", len(too_short))
    print("splits:", dict(collections.Counter((r[1], r[2]) for r in rows)))
    bc = collections.Counter(p[1] for p in pairs)
    print("blind pairs:", dict(bc), "speakers:", {c: len({p[2] for p in pairs if p[1] == c}) for c in bc},
          "test speakers dropped (also in training files):", dict(dropped))
    tr_spk = {r[4] for r in new_real}
    assert not tr_spk & {p[2] for p in pairs}, "a blind speaker is in training or dev"


if __name__ == "__main__":
    main()
