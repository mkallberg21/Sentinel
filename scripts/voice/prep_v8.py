"""Build the v8 blind test lists (docs/VOICE-V8-PLAN.md, amendment 1). Runs after prep_v6.py.

  python scripts/voice/prep_v8.py <voice-data>

Reads <voice-data>/v6 (manifest and blind list, made by prep_v6.py), <voice-data>/v6-src (every
file the v6 data came from), scripts/voice/earlier-speakers.txt (speakers of earlier files that are
not on the pod: the v7 sources and the v5 and v7 blind lists) and <voice-data>/v8-src:
  mls/train-NNNNN-of-01416.parquet   parler-tts/mls_eng at the pinned revision, the MLS_SHARDS below
                                     (none of them downloaded by any earlier round), CC BY 4.0
  librispeech/LibriSpeech/train-clean-100/   openslr.org/12, CC BY 4.0 (with its SPEAKERS.TXT)
  earnings22/test-*.parquet          distil-whisper/earnings22 chunked, the EARNINGS_SHARDS below,
                                     CC BY-SA 4.0 (Rev's release, checked 23 Dec 2026)
Writes:
  v8/blind/pairs.tsv      uid, corpus, speaker, reference clip, real clip, text
  v8/blind/ref-texts.tsv  uid, transcript of the reference clip ('' when the reference was cut)
  v8/blind/checks.json    the counts below

Why these sources: the held-out speakers of the plan's first list are used up. MLS English has 42
test and 42 dev speakers; the v6 blind test used all 42 test speakers and v7 all 42 dev speakers.
VoxPopuli English test speakers are in the v6 blind test or in v6 training (measured: of 441
speakers in a training shard no round downloaded, 6 were in no earlier file). LibriSpeech
test-clean is scored every round (the edge and Parler sets) and test-other was v7's.

A speaker here is in no file any earlier round downloaded, in no earlier list, and, because MLS and
LibriSpeech both come from LibriVox readers, not under the same numeric id in the other corpus.
For Earnings-22 a "speaker" is one earnings call (several people on one line); its reference and
real clips come from the same call, so the clone and the real clip share the line and room.
Deterministic: every choice is a hash.
"""
import collections
import glob
import json
import os
import sys

import pyarrow.parquet as pq
import soundfile as sf

sys.path.insert(0, os.path.dirname(__file__))
import prep_v6  # noqa: E402
from prep_v6 import clean_text, h, rows_of, short, spread, write_clips  # noqa: E402
from prep_v7 import copy_flacs  # noqa: E402

BLIND = {"mls": 200, "librispeech": 200, "earnings22": 200}
MLS_SHARDS = [59 + 118 * k for k in range(12)]  # midway between the 12 shards v6 downloads
EARNINGS_SHARDS = list(range(0, 38, 5))  # 8 of 38 shards, about 25 calls
REF_SECONDS = 30
# Dia hears the reference and its transcript inside one prompt; a long reference leaves little room
# for the new sentence. Dia's README asks for 5 to 10 s of reference: 12 to 25 words of read speech.
REF_WORDS = (12, 25)
MIN_SPEAKERS = {"mls": 30, "librispeech": 100, "earnings22": 15}
HERE = os.path.dirname(os.path.abspath(__file__))
LIBRI_SUBSET = "train-clean-100"
# prep_v9_blind.py reuses this script with its own round, source folder and hash salt
ROUND, SRC, SALT = "v8", "v8-src", "b8"
if os.environ.get("PREP_V8_SMOKE"):  # CPU smoke test on the PC: one shard each, test-clean standing in
    BLIND = {c: 20 for c in BLIND}
    MLS_SHARDS, EARNINGS_SHARDS, LIBRI_SUBSET = [59], [0], "test-clean"
    MIN_SPEAKERS = {c: 1 for c in MIN_SPEAKERS}


def libri_rows(base):
    """(None, path, clip id, speaker, text) for a LibriSpeech subset, 4 to 40 words."""
    for t in sorted(glob.glob(os.path.join(base, "*", "*", "*.trans.txt"))):
        d = os.path.dirname(t)
        for line in open(t, encoding="utf-8"):
            cid, text = line.rstrip("\n").split(" ", 1)
            if 4 <= len(text.split()) <= 40:
                yield None, os.path.join(d, cid + ".flac"), cid, "librispeech:" + cid.split("-")[0], text.lower()


def earnings_rows(files):
    """(parquet, row, segment id, earnings22:<call>, text) for segments of 3 to 30 s, 4 to 40 words."""
    for p in files:
        t = pq.read_table(p, columns=["file_id", "segment_id", "transcription", "start_ts", "end_ts"]).to_pydict()
        for i, (fid, sid, text, a, b) in enumerate(zip(t["file_id"], t["segment_id"], t["transcription"], t["start_ts"], t["end_ts"])):
            text = " ".join(str(text).split())
            if 4 <= len(text.split()) <= 40 and 3.0 <= b - a <= 30.0:
                yield p, i, f"{fid}-{sid}", f"earnings22:{fid}", text


def libri_subsets(base):
    """{speaker id: subset} from LibriSpeech's SPEAKERS.TXT (it lists every subset)."""
    out = {}
    for line in open(os.path.join(base, "SPEAKERS.TXT"), encoding="utf-8"):
        if line.startswith(";") or "|" not in line:
            continue
        f = [x.strip() for x in line.split("|")]
        out[f[0]] = f[2]
    return out


def main():
    root = sys.argv[1]
    src6, src8, out = (os.path.join(root, d) for d in ("v6-src", SRC, ROUND))
    rows = [l.rstrip("\r\n").replace("\\", "/").split("\t") for l in open(os.path.join(root, "v6", "manifest.tsv"))]

    # every speaker an earlier round could have seen
    seen = {r[6] for r in rows if len(r) > 6 and ":" in r[6]}
    for corpus in ("voxpopuli", "mls"):
        files = sorted(glob.glob(os.path.join(src6, corpus, "*.parquet")))
        if not files:
            raise SystemExit(f"{corpus}: v6 source files missing in {src6}")
        seen |= {r[3] for r in rows_of(corpus, files)}
    seen |= {l.split("\t")[2] for l in open(os.path.join(root, "v6", "blind", "pairs.tsv"), encoding="utf-8")}
    seen |= {l.strip() for l in open(os.path.join(HERE, "earlier-speakers.txt"), encoding="utf-8") if l.strip() and not l.startswith("#")}
    lbase = os.path.join(src8, "librispeech", "LibriSpeech")
    subsets = libri_subsets(lbase)
    seen |= {"librispeech:" + k for k, v in subsets.items() if v != LIBRI_SUBSET and v.startswith(("dev", "test"))}
    mls_ids = {s.split(":", 1)[1] for s in seen if s.startswith("mls:")}

    mls_files = [os.path.join(src8, "mls", f"train-{i:05d}-of-01416.parquet") for i in MLS_SHARDS]
    earn_files = sorted(glob.glob(os.path.join(src8, "earnings22", "test-*.parquet"))) if "earnings22" in BLIND else []
    missing = [f for f in mls_files if not os.path.exists(f)]
    if missing or len(earn_files) != len(EARNINGS_SHARDS):
        raise SystemExit(f"{ROUND} sources incomplete: {len(missing)} MLS shards missing, {len(earn_files)} Earnings-22 shards")
    cand = {"mls": list(rows_of("mls", mls_files)), "librispeech": list(libri_rows(os.path.join(lbase, LIBRI_SUBSET))),
            "earnings22": list(earnings_rows(earn_files))}
    cand = {c: v for c, v in cand.items() if c in BLIND}
    if not cand["librispeech"]:
        raise SystemExit("LibriSpeech train-clean-100 missing in v8-src/librispeech")
    libri_ids = {k for k, v in subsets.items() if v.startswith(("dev", "test"))}  # the subsets earlier rounds used
    blind, checks = [], {"dropped": {}, "eligible_speakers": {}}
    for corpus, te in cand.items():
        num = (lambda s: s.split(":", 1)[1])
        clash = libri_ids if corpus == "mls" else (mls_ids if corpus == "librispeech" else set())
        bad = {r[3] for r in te if r[3] in seen or num(r[3]) in clash}
        checks["dropped"][corpus] = {"speakers": len(bad), "in_earlier_files_or_lists": len({r[3] for r in te if r[3] in seen}),
                                     "same_number_in_other_librivox_corpus": len({r[3] for r in te if num(r[3]) in clash and r[3] not in seen})}
        groups = collections.defaultdict(list)
        for r in sorted((r for r in te if r[3] not in bad and len(r[4].split()) >= 6), key=lambda r: h(SALT + r[2], 1 << 30)):
            groups[r[3]].append(r)
        groups = {k: v for k, v in groups.items() if len(v) >= 2 and any(REF_WORDS[0] <= len(r[4].split()) <= REF_WORDS[1] for r in v)}
        checks["eligible_speakers"][corpus] = len(groups)
        print(corpus, json.dumps({"candidate_speakers": len({r[3] for r in te}), **checks["dropped"][corpus], "eligible": len(groups)}), flush=True)
        if len(groups) < MIN_SPEAKERS[corpus]:
            raise SystemExit(f"{corpus}: only {len(groups)} eligible speakers, the plan needs {MIN_SPEAKERS[corpus]}")
        # reference for cloning, never scored: the first clip in hash order short enough for Dia's prompt
        refs = {k: v.pop(next(i for i, r in enumerate(v) if REF_WORDS[0] <= len(r[4].split()) <= REF_WORDS[1])) for k, v in groups.items()}
        for g, r in spread(groups, int(BLIND[corpus] * 1.6)):
            blind.append((corpus, g, refs[g], r))

    pairs, ref_texts, wanted, copies, ref_wanted, ref_copies = [], {}, {}, {}, {}, {}
    for corpus, spk, ref, real in blind:
        key = lambda r: r[2] if r[0] is None else f"{os.path.basename(r[0])}#{r[1]}"  # noqa: E731
        rid, cid = f"{corpus[:2]}-" + short(SALT + key(ref)), f"{corpus[:2]}-" + short(SALT + key(real))
        rp, cp = f"{ROUND}/blind/ref/{rid}.flac", f"{ROUND}/blind/real/{cid}.flac"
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
    bc = collections.Counter(p[1] for p in pairs)
    checks |= {"pairs": dict(bc), "speakers": {c: len({p[2] for p in pairs if p[1] == c}) for c in bc},
               "too_short_left_out": len(too_short), "references_cut": len(cut)}
    json.dump(checks, open(os.path.join(out, "blind", "checks.json"), "w", newline="\n"), indent=1)
    print(f"{ROUND} blind:", json.dumps(checks))
    for c in BLIND:
        if bc[c] < BLIND[c]:
            raise SystemExit(f"{c}: {bc[c]} pairs, the plan needs {BLIND[c]}")
    assert len({p[0] for p in pairs}) == len(pairs), "repeated blind id"
    assert len({p[4] for p in pairs}) == len(pairs), "a real blind clip is used twice"
    assert not {p[3] for p in pairs} & {p[4] for p in pairs}, "a reference clip is also scored"
    assert len({p[3] for p in pairs}) == len({p[2] for p in pairs}), "a speaker has two reference clips"
    assert not seen & {p[2] for p in pairs}, "a blind speaker was seen by an earlier round"


if __name__ == "__main__":
    main()
