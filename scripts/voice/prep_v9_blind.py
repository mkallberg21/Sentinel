"""Build the v9 audiobook blind lists (docs/VOICE-V9-PLAN.md, blind test step 2). Runs after prep_v9.py.

  python scripts/voice/prep_v9_blind.py <voice-data>

prep_v8.py's rules and checks, unchanged (a speaker is in no file any earlier round downloaded,
in no earlier list, and not under the same numeric id in the other LibriVox corpus; every choice
is a hash), with v9's round, salt and sources in <voice-data>/v9-src:
  mls/train-NNNNN-of-01416.parquet   parler-tts/mls_eng at the pinned revision, MLS_SHARDS below
                                     (v6 took 0 + 118k, v8 59 + 118k; these are 29 + 118k)
  librispeech/LibriSpeech/train-clean-360/   openslr.org/12, CC BY 4.0 (with its SPEAKERS.TXT)
The v8 blind speakers must already be in scripts/voice/earlier-speakers.txt (checked against
<voice-data>/v8/blind/pairs.tsv when it is there). Earnings calls are not here: the v9 call
stratum (prep_v9.py) is real only and never cloned.

The reference clip for cloning (never scored) has REF_WORDS words, for NeuTTS Air's 3 to 15 s
reference. Writes v9/blind/pairs.tsv, ref-texts.tsv and checks.json in v8's format.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))
import prep_v8  # noqa: E402

prep_v8.ROUND, prep_v8.SRC, prep_v8.SALT = "v9", "v9-src", "b9"
prep_v8.BLIND = {"mls": 200, "librispeech": 200}
prep_v8.MLS_SHARDS = [29 + 118 * k for k in range(12)]
prep_v8.EARNINGS_SHARDS = []
prep_v8.REF_WORDS = (10, 30)
prep_v8.MIN_SPEAKERS = {"mls": 30, "librispeech": 100}
prep_v8.LIBRI_SUBSET = "train-clean-360"
if os.environ.get("PREP_V9_SMOKE"):
    prep_v8.BLIND = {c: 20 for c in prep_v8.BLIND}
    prep_v8.MLS_SHARDS, prep_v8.LIBRI_SUBSET = [29], "test-clean"
    prep_v8.MIN_SPEAKERS = {c: 1 for c in prep_v8.MIN_SPEAKERS}


def main():
    root = sys.argv[1]
    have = {l.strip() for l in open(os.path.join(prep_v8.HERE, "earlier-speakers.txt"), encoding="utf-8")}
    v8_pairs = os.path.join(root, "v8", "blind", "pairs.tsv")
    if os.path.exists(v8_pairs):
        add = {l.split("\t")[2] for l in open(v8_pairs, encoding="utf-8")} - have
        if add:
            raise SystemExit(f"{len(add)} v8 blind speakers missing from earlier-speakers.txt; add them first")
    elif not any(l.startswith("# v8 blind speakers") for l in have):
        raise SystemExit("v8 blind speakers are neither on disk nor in earlier-speakers.txt")
    prep_v8.main()


if __name__ == "__main__":
    main()
