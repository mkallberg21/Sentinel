"""Build the v7 voice data lists (docs/VOICE-V7-PLAN.md). Runs after prep_v6.py.

  python scripts/voice/prep_v7.py <voice-data>

Reads <voice-data>/v6 (manifest, texts; made by prep_v6.py), <voice-data>/v6-src (the v6 source
files, only to list the speakers they hold) and <voice-data>/v7-src:
  voxpopuli/validation-*.parquet            (facebook/voxpopuli, en, CC0)
  mls/dev-*.parquet                         (parler-tts/mls_eng, CC BY 4.0)
  librispeech/LibriSpeech/test-other/       (openslr.org/12, CC BY 4.0)
Writes:
  v7/manifest.tsv     every v6 row plus the training and dev clones:
                      id, split, 1, clone:<corpus>, zonos|chatterbox, v7/audio/<split>/<id>.wav,
                      <reference clip id>><text clip id>
  v7/texts.tsv        v6 texts (the clone reads its text clip's transcript)
  v7/blind/pairs.tsv  blind test: uid, corpus, speaker, reference clip, real clip, text
  v7/blind/ref-texts.tsv  uid, transcript of the reference clip (some cloners want it)
Clones copy a v6 VoxPopuli or MLS speaker from one of their clips and read another of their
clips' sentences, so the real and cloned clips share speaker, room and microphone, and stay in
that speaker's split. Blind speakers are in no v6 source file used, no v6 test split (the v6
blind test drew from those) and no v5 or v6 row. Deterministic: every choice is a hash.
"""
import collections
import glob
import os
import sys

import soundfile as sf

sys.path.insert(0, os.path.dirname(__file__))
import prep_v6  # noqa: E402
from prep_v6 import clean_text, h, rows_of, short, spread, write_clips  # noqa: E402

CLONES = 4000  # training and dev together, split evenly by hash between the two systems
PER_SPEAKER = 10
GENS = ("zonos", "chatterbox")
BLIND = {"voxpopuli": 200, "mls": 200, "librispeech": 200}
# Reference clips are not scored and are kept whole (up to REF_SECONDS), so a cloner given the
# reference transcript hears all of it: CosyVoice given a full transcript with audio cut to 6 s
# speaks the missing words first (found in the CPU smoke test). A reference cut at REF_SECONDS
# gets no transcript.
REF_SECONDS = 30


def libri_rows(root):
    """(None, path, clip id, speaker, text) for LibriSpeech test-other, 4 to 40 words."""
    base = os.path.join(root, "v7-src", "librispeech", "LibriSpeech", "test-other")
    for t in sorted(glob.glob(os.path.join(base, "*", "*", "*.trans.txt"))):
        d = os.path.dirname(t)
        for line in open(t, encoding="utf-8"):
            cid, text = line.rstrip("\n").split(" ", 1)
            if 4 <= len(text.split()) <= 40:
                yield None, os.path.join(d, cid + ".flac"), cid, "librispeech:" + cid.split("-")[0], text.lower()


def clone_rows(rows):
    """Training and dev clones from the v6 VoxPopuli and MLS speakers.

    MLS's clip id column names the source audiobook file, not the segment, so prep_v6 gives
    several segments one id and one file, holding one segment's audio and possibly another's
    transcript. Ids that occur more than once in the v6 manifest are not used for clones."""
    count = collections.Counter(r[0] for r in rows if r[2] == "0")
    by = collections.defaultdict(list)
    for r in rows:
        if r[2] == "0" and r[3] in ("voxpopuli", "mls") and count[r[0]] == 1:
            by[(r[6], r[1], r[3])].append(r[0])
    cands = []
    for (spk, split, corpus), ids in sorted(by.items()):
        ids = sorted(ids, key=lambda u: h("c7" + u, 1 << 30))
        # consecutive clips in hash order: each clone has a different reference and text clip
        pairs = [(ids[i], ids[i + 1]) for i in range(len(ids) - 1)][:PER_SPEAKER]
        cands += [(split, corpus, ref, txt) for ref, txt in pairs]
    cands.sort(key=lambda c: h("c7all" + c[3], 1 << 30))
    out = []
    for split, corpus, ref, txt in cands[:CLONES]:
        gen = GENS[h("g7" + txt, len(GENS))]
        cid = f"cl-{gen}-{txt}"
        out.append([cid, split, "1", "clone:" + corpus, gen, f"v7/audio/{split}/{cid}.wav", f"{ref}>{txt}"])
    return out


def main():
    root = sys.argv[1]
    v6, src6, src7 = (os.path.join(root, d) for d in ("v6", "v6-src", "v7-src"))
    out = os.path.join(root, "v7")
    rows = [l.rstrip("\r\n").replace("\\", "/").split("\t") for l in open(os.path.join(v6, "manifest.tsv"))]
    texts = dict(l.rstrip("\r\n").split("\t", 1) for l in open(os.path.join(v6, "texts.tsv"), encoding="utf-8"))
    clones = clone_rows(rows)
    missing_text = [c for c in clones if c[6].split(">")[1] not in texts]
    assert not missing_text, f"{len(missing_text)} clones have no transcript, e.g. {missing_text[0]}"

    # speakers the blind test must not contain
    seen = {r[6] for r in rows if len(r) > 6 and ":" in r[6]}
    for corpus in ("voxpopuli", "mls"):
        files = sorted(glob.glob(os.path.join(src6, corpus, "*.parquet")))
        if not files:
            raise SystemExit(f"{corpus}: v6 source files missing in {src6}")
        seen |= {r[3] for r in rows_of(corpus, files)}

    wanted, blind, dropped = {}, [], collections.Counter()
    for corpus, pattern in (("voxpopuli", "validation-*.parquet"), ("mls", "dev-*.parquet"), ("librispeech", None)):
        if pattern:
            files = sorted(glob.glob(os.path.join(src7, corpus, pattern)))
            if not files:
                raise SystemExit(f"{corpus}: {pattern} missing in {src7}")
            te = list(rows_of(corpus, files))
        else:
            te = list(libri_rows(root))
            if not te:
                raise SystemExit("LibriSpeech test-other missing in v7-src/librispeech")
        dropped[corpus] = len({r[3] for r in te if r[3] in seen})
        groups = collections.defaultdict(list)
        for r in sorted((r for r in te if r[3] not in seen and len(r[4].split()) >= 6), key=lambda r: h("b7" + r[2], 1 << 30)):
            groups[r[3]].append(r)
        groups = {k: v for k, v in groups.items() if len(v) >= 2}
        refs = {k: v.pop(0) for k, v in groups.items()}  # reference for cloning, never scored
        # 60% extra candidates: some clips are under 3 s once decoded; trimmed to BLIND below
        for g, r in spread(groups, int(BLIND[corpus] * 1.6)):
            blind.append((corpus, g, refs[g], r))

    pairs, ref_texts, copies, ref_wanted, ref_copies = [], {}, {}, {}, {}
    for corpus, spk, ref, real in blind:
        # ids from the file and row, not the corpus's clip id (not unique per segment in MLS)
        key = lambda r: r[2] if r[0] is None else f"{os.path.basename(r[0])}#{r[1]}"  # noqa: E731
        rid, cid = f"{corpus[:2]}-" + short("b7" + key(ref)), f"{corpus[:2]}-" + short("b7" + key(real))
        rp, cp = f"v7/blind/ref/{rid}.flac", f"v7/blind/real/{cid}.flac"
        for r, p, w, c in ((ref, rp, ref_wanted, ref_copies), (real, cp, wanted, copies)):
            if r[0] is None:
                c[r[1]] = p
            else:
                w[(r[0], r[1])] = p
        pairs.append((cid, corpus, spk, rp, cp, clean_text(real[4])))
        ref_texts[cid] = clean_text(ref[4])
    too_short = write_clips(root, wanted) | copy_flacs(root, copies)
    prep_v6.SECONDS = REF_SECONDS
    too_short |= write_clips(root, ref_wanted) | copy_flacs(root, ref_copies, REF_SECONDS)
    prep_v6.SECONDS = 6
    pairs = [p for p in pairs if p[3] not in too_short and p[4] not in too_short]
    pairs = [p for c in BLIND for p in [q for q in pairs if q[1] == c][: BLIND[c]]]

    os.makedirs(os.path.join(out, "blind"), exist_ok=True)
    with open(os.path.join(out, "blind", "pairs.tsv"), "w", newline="\n", encoding="utf-8") as f:
        for p in pairs:
            f.write("\t".join(p) + "\n")
    cut = set()
    with open(os.path.join(out, "blind", "ref-texts.tsv"), "w", newline="\n", encoding="utf-8") as f:
        for p in pairs:
            whole = sf.info(os.path.join(root, p[3])).frames < REF_SECONDS * 16000
            cut |= set() if whole else {p[3]}
            f.write(f"{p[0]}\t{ref_texts[p[0]] if whole else ''}\n")
    with open(os.path.join(out, "manifest.tsv"), "w", newline="\n") as f:
        for r in rows + clones:
            f.write("\t".join(r) + "\n")
    with open(os.path.join(out, "texts.tsv"), "w", newline="\n", encoding="utf-8") as f:
        for k in sorted(texts):
            f.write(f"{k}\t{texts[k]}\n")

    real = {r[0]: r for r in rows if r[2] == "0"}
    clone_spk = {real[c[6].split(">")[0]][6] for c in clones}
    print("clones:", dict(collections.Counter((c[4], c[1]) for c in clones)), "speakers:", len(clone_spk))
    bc = collections.Counter(p[1] for p in pairs)
    print("blind pairs:", dict(bc), "speakers:", {c: len({p[2] for p in pairs if p[1] == c}) for c in bc},
          "speakers dropped (also in v5/v6 data or v6 source files):", dict(dropped))
    print("too short (under 3 s, left out):", len(too_short))
    print(f"blind reference clips cut at {REF_SECONDS} s (cloned without their transcript):", len(cut))
    assert len({c[0] for c in clones}) == len(clones), "repeated clone id"
    assert len({p[0] for p in pairs}) == len(pairs), "repeated blind id"
    # one reference clip per speaker, shared by that speaker's pairs; real clips are all distinct
    assert len({p[4] for p in pairs}) == len(pairs), "a real blind clip is used twice"
    assert not {p[3] for p in pairs} & {p[4] for p in pairs}, "a reference clip is also scored"
    assert len({p[3] for p in pairs}) == len({p[2] for p in pairs}), "a speaker has two reference clips"
    print("v6 real ids that occur more than once (left out of the clones):",
          sum(1 for k, v in collections.Counter(r[0] for r in rows if r[2] == "0").items() if v > 1))
    assert not clone_spk & {p[2] for p in pairs}, "a blind speaker is cloned for training"
    assert not seen & {p[2] for p in pairs}, "a blind speaker is in v5/v6 data"
    for c in clones:
        ref, txt = (real[u] for u in c[6].split(">"))
        assert ref[6] == txt[6] and ref[1] == txt[1] == c[1], f"clone {c[0]} mixes speakers or splits"


def copy_flacs(root, copies, seconds=6):
    """LibriSpeech files to 16 kHz FLAC of at most `seconds` (they already are 16 kHz). Returns the too short."""
    import numpy as np
    import soundfile as sf
    short_ones = set()
    for src, o in sorted(copies.items()):
        full = os.path.join(root, o)
        if os.path.exists(full):
            continue
        x, sr = sf.read(src, dtype="float32")
        assert sr == 16000, src
        x = x[: seconds * 16000]
        if len(x) < 3 * 16000:
            short_ones.add(o)
            continue
        os.makedirs(os.path.dirname(full), exist_ok=True)
        sf.write(full, np.clip(x, -1, 1), 16000, subtype="PCM_16", format="FLAC")
    return short_ones


if __name__ == "__main__":
    main()
