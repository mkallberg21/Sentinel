#!/usr/bin/env bash
# Packs the inputs gpu_run_v8.sh expects in /workspace (docs/VOICE-V8-PLAN.md). Run from the repo root on the PC:
#   bash scripts/voice/pack_v8.sh [out dir, default D:/ProjectROBZ/data/gpu-pack/v8]
# code.tar     scripts/voice and docs/*.json from this checkout
# data.tar     voice-data/{asvspoof2019, libri-dev, librispeech, edge-tts, lfb/voice-cnn.pt, v4 lists and clips}, xvect
# v5.tar       voice-data/v5 lists, real clips and blind pairs; piper and kokoro model files
# v7models.tar v7/models/ft-xlsr.pt (v7's best model, scored for comparison), from the v7 results archive
# Everything else (v6 real speech, v8 blind sources, room responses, Dia) is downloaded on the pod at pinned revisions.
# Relative paths after cd: GNU tar reads "C:" as a remote host otherwise.
set -eu
REPO=$(pwd)
OUT=${1:-/d/ProjectROBZ/data/gpu-pack/v8}
TOOLS=$(cygpath -u "$LOCALAPPDATA")/sentinel-tools
V7=${V7_RESULTS:-/d/ProjectROBZ/archive/sentinel-voice/v7-results}
[ -f "$V7/models/ft-xlsr.pt" ] || { echo "v7 model not found under $V7 (is the external SSD plugged in?)"; exit 1; }
mkdir -p "$OUT"
echo "packing into $OUT"
tar -cf "$OUT/code.tar" scripts/voice docs/*.json
cd "$TOOLS"
tar -cf "$OUT/data.tar" voice-data/asvspoof2019 voice-data/libri-dev voice-data/librispeech voice-data/edge-tts \
  voice-data/lfb/voice-cnn.pt voice-data/v4/manifest.tsv voice-data/v4/texts.tsv voice-data/v4/audio xvect
tar -cf "$OUT/v5.tar" voice-data/v5/manifest.tsv voice-data/v5/texts.tsv voice-data/v5/real voice-data/v5/blind piper kokoro
cd "$V7"
tar -cf "$OUT/v7models.tar" --transform 's,^models,v7/models,' models/ft-xlsr.pt
cd "$OUT"
for t in code data v5 v7models; do echo "$t.tar $(stat -c %s $t.tar) bytes, $(tar -tf $t.tar | wc -l) entries"; done
cd "$REPO"
