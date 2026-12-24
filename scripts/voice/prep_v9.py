"""Voice v9 data (docs/VOICE-V9-PLAN.md): real call speech for training, real calls for the blind test.

  python scripts/voice/prep_v9.py <voice-data> <earnings22 parquet dir> <earnings21 dir> <examined calls json>

1. Training calls: Earnings-22 segments (as prep_v8.earnings_rows: 3 to 30 s, 4 to 40 words) from
   calls never examined. The calls of the v8 blind test (listed in the v8 diagnosis json) are left
   out by id and counted. At most PER_CALL segments per call; train or dev by call (DEV_SHARE of
   calls, chosen by hash), so no call is in both. Written to <voice-data>/v9/calls/ and appended
   to a copy of v6's manifest as <voice-data>/v9/manifest.tsv (source "earnings22").
2. Blind real calls: Earnings-21 (Rev, CC BY-SA 4.0) full-call 16 kHz WAVs and their RTTM speaker
   turns. Turns of one speaker with gaps under MERGE_GAP s are joined; spans of at least SPAN_MIN
   s give one 6 s window each, starting 1 s in. At most BLIND_PER_CALL per call, BLIND total, by
   hash. Written to <voice-data>/v9/blind/real/ and listed in v9/blind/calls.tsv. Not cloned: the
   call stratum measures false alarms only (plan, Consent).

Before anything is written, the first five decoded clips of each corpus print peak, RMS and
clipped share (F-30), and any peak above full scale stops the run.
"""
import collections
import glob
import hashlib
import json
import os
import shutil
import sys

import numpy as np
import soundfile as sf

sys.path.insert(0, os.path.dirname(__file__))
import prep_v6  # noqa: E402
from prep_v8 import earnings_rows  # noqa: E402

PER_CALL = 40
DEV_SHARE = 0.2
MERGE_GAP = 0.5
SPAN_MIN = 8.0
BLIND = 200
BLIND_PER_CALL = 6
SECONDS = 6
SR = 16000


def h(s):
    return hashlib.sha256(s.encode()).hexdigest()


def level(x):
    x = np.asarray(x, np.float64)
    return (f"peak {np.abs(x).max(initial=0):.3f}, RMS {20 * np.log10(np.sqrt(np.mean(x ** 2)) + 1e-12):.1f} dBFS, "
            f"clipped {float(np.mean(np.abs(x) > 0.999)):.4f}")


def check_levels(name, clips):
    for k, x in enumerate(clips[:5]):
        print(f"  {name} clip {k}: {level(x)}", flush=True)
        if np.abs(x).max(initial=0) > 1.5:
            raise SystemExit(f"{name}: decoded peak far above full scale (F-30)")


def training_calls(root, e22, examined):
    files = sorted(glob.glob(os.path.join(e22, "test-*.parquet")))
    by_call = collections.defaultdict(list)
    left_out = set()
    for p, i, seg, call, _ in earnings_rows(files):
        if call in examined:
            left_out.add(call)
            continue
        by_call[call].append((h("v9t" + seg), p, i, seg))
    rows, wanted, split_of = [], {}, {}
    for call, segs in sorted(by_call.items()):
        split = "dev" if int(h("v9split" + call)[:8], 16) / 0xFFFFFFFF < DEV_SHARE else "train"
        split_of[call] = split
        for _, p, i, seg in sorted(segs)[:PER_CALL]:
            cid = "e2-" + h("v9" + seg)[:16]
            path = f"v9/calls/{cid}.flac"
            wanted[(p, i)] = path
            rows.append([cid, split, "0", "earnings22", "", path])
    # levels first (F-30): decode five clips without writing
    import pyarrow.parquet as pq
    first = sorted(wanted)[:5]
    clips = [prep_v6.decode(pq.read_table(p, columns=["audio"]).column("audio")[i].as_py()["bytes"]) for p, i in first]
    check_levels("earnings22 training", clips)
    prep_v6.SECONDS = 30
    short = prep_v6.write_clips(root, wanted)
    rows = [r for r in rows if r[5] not in short]
    calls = collections.Counter((r[1], r[3]) for r in rows)
    n_calls = {f"{s} calls": sum(1 for v in split_of.values() if v == s) for s in ("train", "dev")}
    print(f"training calls: {len(by_call)} calls used, {len(left_out)} examined calls left out; "
          f"clips {dict(calls)}; too short {len(short)}; {n_calls}", flush=True)
    return rows, len(left_out)


def turns(rttm):
    """Speaker spans: same-speaker turns joined across gaps under MERGE_GAP."""
    t = []
    for line in open(rttm, encoding="utf-8"):
        f = line.split()
        if len(f) >= 8 and f[0] == "SPEAKER":
            t.append((float(f[3]), float(f[3]) + float(f[4]), f[7]))
    t.sort()
    spans = []
    for a, b, spk in t:
        if spans and spans[-1][2] == spk and a - spans[-1][1] < MERGE_GAP:
            spans[-1][1] = max(spans[-1][1], b)
        else:
            spans.append([a, b, spk])
    return [(a, b, spk) for a, b, spk in spans if b - a >= SPAN_MIN]


def blind_calls(root, e21):
    wavs = sorted(glob.glob(os.path.join(e21, "wav", "*.wav")))
    cands = []
    for w in wavs:
        fid = os.path.splitext(os.path.basename(w))[0]
        rt = os.path.join(e21, "rttms", fid + ".rttm")
        if not os.path.exists(rt):
            raise SystemExit(f"no RTTM for {fid}")
        sp = sorted(turns(rt), key=lambda s: h(f"v9b{fid}{s[0]:.3f}"))[:BLIND_PER_CALL]
        cands += [(h(f"v9b{fid}{a:.3f}"), fid, w, a, spk) for a, b, spk in sp]
    pick = sorted(cands)[:BLIND]
    out = []
    checked = []
    for _, fid, w, a, spk in sorted(pick, key=lambda c: (c[1], c[3])):
        info = sf.info(w)
        x, sr = sf.read(w, dtype="float64", always_2d=True, start=int((a + 1) * info.samplerate),
                        frames=SECONDS * info.samplerate)
        x = x.mean(1)
        if sr != SR:
            from math import gcd
            from scipy.signal import resample_poly
            g = gcd(sr, SR)
            x = resample_poly(x, SR // g, sr // g)
        if len(checked) < 5:
            checked.append(x)
            if len(checked) == 5:
                check_levels("earnings21 blind", checked)
        if np.abs(x).max(initial=0) > 1.5:
            raise SystemExit(f"earnings21 {fid}: peak far above full scale")
        cid = "e1-" + h(f"v9b{fid}{a:.3f}")[:16]
        path = f"v9/blind/real/{cid}.flac"
        full = os.path.join(root, path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        sf.write(full, x.astype(np.float32), SR, subtype="PCM_16", format="FLAC")
        out.append([cid, "earnings21", f"earnings21:{fid}", f"{a + 1:.3f}", path])
    if len(checked) < 5:
        check_levels("earnings21 blind", checked)
    with open(os.path.join(root, "v9", "blind", "calls.tsv"), "w", encoding="utf-8", newline="\n") as f:
        for r in out:
            f.write("\t".join(r) + "\n")
    per = collections.Counter(r[2] for r in out)
    print(f"blind calls: {len(out)} clips from {len(per)} of {len(wavs)} calls (at most {max(per.values())} per call)", flush=True)
    return out


def main():
    root, e22, e21, examined_json = sys.argv[1:5]
    examined = {c["call"] for c in json.load(open(examined_json, encoding="utf-8"))["clips"]}
    print(f"examined calls (left out of training): {len(examined)}", flush=True)
    rows, left = training_calls(root, e22, examined)
    src, dst = os.path.join(root, "v6", "manifest.tsv"), os.path.join(root, "v9", "manifest.tsv")
    if os.path.exists(src):
        shutil.copyfile(src, dst)
        with open(dst, "a", encoding="utf-8", newline="\n") as f:
            for r in rows:
                f.write("\t".join(r) + "\n")
        print(f"manifest: v6 plus {len(rows)} call clips -> {dst}", flush=True)
    else:
        print(f"no {src}: call rows not appended (smoke)", flush=True)
    blind_calls(root, e21)


if __name__ == "__main__":
    main()
