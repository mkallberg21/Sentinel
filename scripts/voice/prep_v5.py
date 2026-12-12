"""Build the v5 voice data lists from the downloaded sources (docs/VOICE-V5-PLAN.md).

  python scripts/voice/prep_v5.py <voice-data>

Reads <voice-data>/v5-src (People's Speech and AMI parquet files), writes:
  v5/real/<split>/<id>.flac        new real clips, 16 kHz mono, at most 6 s
  v5/manifest.tsv                  v4's manifest plus every new real and synthetic clip
                                   (id, split, label, source, generator, path, extra)
  v5/texts.tsv                     transcripts (id, text) for text-to-speech rows
  v5/blind/pairs.tsv               blind test: uid, group, speaker, reference clip, real clip, text
Deterministic: every choice is a hash of the clip, source or speaker id.
"""
import collections
import glob
import hashlib
import io
import os
import sys

import numpy as np
import pyarrow.parquet as pq
import soundfile as sf
from scipy.signal import resample_poly

SECONDS = 6
PEOPLES_CAP, AMI_CAP = 60, 150
TTS_PER_GENERATOR = 800
BLIND_PEOPLES, BLIND_AMI = 150, 150


def h(s, mod):
    return int(hashlib.sha256(s.encode()).hexdigest()[:8], 16) % mod


def short(orig):
    """Source ids can hold '/' and run past Windows path limits; clip ids are a hash of them.
    The original id is kept in the manifest's last column."""
    return hashlib.sha1(orig.encode()).hexdigest()[:16]


def decode(b):
    x, sr = sf.read(io.BytesIO(b), dtype="float64", always_2d=True)
    x = x.mean(1)
    if sr != 16000:
        from math import gcd
        g = gcd(sr, 16000)
        x = resample_poly(x, 16000 // g, sr // g)
    return x


def clean_text(t):
    t = " ".join(t.replace("<", " ").replace(">", " ").split())
    return t[:1].upper() + t[1:].lower() if t.isupper() else t[:1].upper() + t[1:]


def peoples_rows(files):
    for p in files:
        t = pq.read_table(p, columns=["id", "duration_ms", "text"]).to_pydict()
        for i, (cid, dur, text) in enumerate(zip(t["id"], t["duration_ms"], t["text"])):
            if dur >= 4000 and len(text.split()) >= 4:
                yield p, i, cid.rsplit(".", 1)[0], cid.rsplit("_", 1)[0], text


def ami_rows(files):
    for p in files:
        t = pq.read_table(p, columns=["audio_id", "meeting_id", "speaker_id", "begin_time", "end_time", "text"]).to_pydict()
        for i in range(len(t["audio_id"])):
            if t["end_time"][i] - t["begin_time"][i] >= 3 and len(t["text"][i].split()) >= 4:
                mic = "sdm" if os.path.basename(p).startswith("sdm") else "ihm"
                yield p, i, f"{t['audio_id'][i]}-{mic}", t["meeting_id"][i], t["speaker_id"][i], mic, t["text"][i]


def cap(rows, key, n):
    """At most n rows per key, chosen by hash order (deterministic)."""
    by = collections.defaultdict(list)
    for r in rows:
        by[key(r)].append(r)
    out = []
    for k in sorted(by):
        out += sorted(by[k], key=lambda r: h("pick" + r[2], 1 << 30))[:n]
    return out


def write_clips(root, wanted):
    """wanted: {(parquet, row index): output path}. Decodes each parquet once."""
    by = collections.defaultdict(dict)
    for (p, i), out in wanted.items():
        by[p][i] = out
    for p, rows in by.items():
        todo = {i: o for i, o in rows.items() if not os.path.exists(os.path.join(root, o))}
        if not todo:
            continue
        col = pq.read_table(p, columns=["audio"]).column("audio").to_pylist()
        for i, o in todo.items():
            x = decode(col[i]["bytes"])[: SECONDS * 16000]
            full = os.path.join(root, o)
            os.makedirs(os.path.dirname(full), exist_ok=True)
            sf.write(full, np.clip(x, -1, 1).astype(np.float32), 16000, subtype="PCM_16", format="FLAC")
        print(f"{os.path.basename(p)}: wrote {len(todo)} clips", flush=True)


def spread(groups, total):
    """Pick `total` items spread evenly over groups (dict key -> sorted candidate list)."""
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
    src = os.path.join(root, "v5-src")
    out = os.path.join(root, "v5")
    os.makedirs(out, exist_ok=True)
    rows, texts, wanted = [], {}, {}

    # v4 rows carry over unchanged (paths relative to <voice-data>)
    for line in open(os.path.join(root, "v4", "manifest.tsv")):
        r = line.rstrip("\r\n").replace("\\", "/").split("\t")
        rows.append(r + ["-"])
    for line in open(os.path.join(root, "v4", "texts.tsv"), encoding="utf-8"):
        k, v = line.rstrip("\r\n").split("\t", 1)
        texts[k] = v

    # new real training speech, split by source / meeting
    ps = cap(list(peoples_rows(sorted(glob.glob(os.path.join(src, "peoples", "train-*.parquet"))))), lambda r: r[3], PEOPLES_CAP)
    am = cap(list(ami_rows(sorted(glob.glob(os.path.join(src, "ami", "*-train-*.parquet"))))), lambda r: r[4] + r[5], AMI_CAP)
    new_real, orig = [], {}
    for p, i, cid, source, text in ps:
        split = "dev" if h("src" + source, 5) == 0 else "train"
        uid = "ps-" + short(cid)
        path = f"v5/real/{split}/{uid}.flac"
        wanted[(p, i)] = path
        new_real.append((uid, split, "peoples", path, source))
        orig[uid] = cid
        texts[uid] = clean_text(text)
    for p, i, cid, meeting, spk, mic, text in am:
        split = "dev" if h("spk" + spk, 5) == 0 else "train"  # by speaker: AMI speakers attend several meetings
        uid = "ami-" + short(cid)
        path = f"v5/real/{split}/{uid}.flac"
        wanted[(p, i)] = path
        new_real.append((uid, split, "ami-" + mic, path, spk))
        orig[uid] = cid
        texts[uid] = clean_text(text)
    for uid, split, src_name, path, _ in new_real:
        rows.append([uid, split, "0", src_name, "-", path, orig[uid]])

    # one vocoded copy of every new real clip
    for uid, split, src_name, path, _ in new_real:
        k = h("voc5" + uid, 10)
        voc = "bigvgan" if k < 3 else ("speecht5-hifigan" if k < 6 else "vocos")
        rows.append([f"voc-{voc}-{uid}", split, "1", "vocoded:" + src_name, voc, f"v5/audio/{split}/voc-{voc}-{uid}.wav", uid])

    # voice conversion: a third of the new real clips, into the voice of another source in the same split
    by_split = collections.defaultdict(list)
    for r in new_real:
        by_split[r[1]].append(r)
    for split, rs in by_split.items():
        for uid, _, src_name, path, who in rs:
            if h("vc" + uid, 3):
                continue
            others = [o for o in rs if o[4] != who]
            tgt = others[h("vct" + uid, len(others))]
            rows.append([f"vc-openvoice-{uid}", split, "1", "converted:" + src_name, "openvoice",
                         f"v5/audio/{split}/vc-openvoice-{uid}.wav", f"{uid}>{tgt[0]}"])

    # text to speech reading new transcripts, split like their speakers
    sentences = sorted((r[0], r[1]) for r in new_real)
    for gen in ("melotts", "kokoro", "piper", "speecht5"):
        idx = np.random.default_rng(h("tts5" + gen, 1000)).choice(len(sentences), TTS_PER_GENERATOR, replace=False)
        for j in idx:
            uid, split = sentences[j]
            rows.append([f"tts5-{gen}-{uid}", split, "1", "tts", gen, f"v5/audio/{split}/tts5-{gen}-{uid}.wav", uid])

    # blind test: held-out People's Speech test sources and AMI test speakers
    blind = []
    pt = [r for r in peoples_rows(sorted(glob.glob(os.path.join(src, "peoples", "test-*.parquet"))))]
    groups = collections.defaultdict(list)
    for r in sorted(pt, key=lambda r: h("b" + r[2], 1 << 30)):
        groups[r[3]].append(r)
    groups = {k: v for k, v in groups.items() if len(v) >= 2}
    refs = {k: v.pop(0) for k, v in groups.items()}  # one reference clip per source, never scored
    for g, r in spread(groups, BLIND_PEOPLES):
        blind.append(("peoples", g, refs[g], r))
    at = list(ami_rows(sorted(glob.glob(os.path.join(src, "ami", "*-test-*.parquet")))))
    for mic, n in (("ihm", BLIND_AMI // 2), ("sdm", BLIND_AMI - BLIND_AMI // 2)):
        groups = collections.defaultdict(list)
        for r in sorted([r for r in at if r[5] == mic], key=lambda r: h("b" + r[2], 1 << 30)):
            groups[r[4]].append(r)
        groups = {k: v for k, v in groups.items() if len(v) >= 2}
        refs = {k: v.pop(0) for k, v in groups.items()}
        for g, r in spread(groups, n):
            blind.append(("ami-" + mic, g, refs[g], r))
    os.makedirs(os.path.join(out, "blind"), exist_ok=True)
    with open(os.path.join(out, "blind", "pairs.tsv"), "w", newline="\n", encoding="utf-8") as f:
        for grp, spk, ref, real in blind:
            rid, cid = ("ps-" if grp == "peoples" else "ami-") + short(ref[2]), ("ps-" if grp == "peoples" else "ami-") + short(real[2])
            rp, cp = f"v5/blind/ref/{rid}.flac", f"v5/blind/real/{cid}.flac"
            wanted[(ref[0], ref[1])] = rp
            wanted[(real[0], real[1])] = cp
            text = clean_text(real[-1])
            f.write("\t".join([cid, grp, spk, rp, cp, text]) + "\n")

    write_clips(root, wanted)
    with open(os.path.join(out, "manifest.tsv"), "w", newline="\n") as f:
        for r in rows:
            f.write("\t".join(r) + "\n")
    with open(os.path.join(out, "texts.tsv"), "w", newline="\n", encoding="utf-8") as f:
        for k in sorted(texts):
            f.write(f"{k}\t{texts[k]}\n")

    c = collections.Counter((r[1], r[2], r[4] if r[4] != "-" else r[3]) for r in rows)
    for k in sorted(c):
        print(k, c[k])
    print("splits:", collections.Counter((r[1], r[2]) for r in rows))
    bc = collections.Counter(b[0] for b in blind)
    print("blind pairs:", dict(bc), "speakers:", {g: len({b[1] for b in blind if b[0] == g}) for g in bc})
    print("new real sources: peoples", len({r[4] for r in new_real if r[2] == "peoples"}),
          "ami speakers", len({r[4] for r in new_real if r[2].startswith("ami")}))


if __name__ == "__main__":
    main()
