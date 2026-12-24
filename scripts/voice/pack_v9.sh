#!/usr/bin/env bash
# Packs the inputs gpu_run_v9.sh expects in /workspace (docs/VOICE-V9-PLAN.md). Run from the repo root on the PC:
#   bash scripts/voice/pack_v9.sh [out dir, default D:/ProjectROBZ/data/gpu-pack/v9]
# code.tar    scripts/voice and docs/*.json from this checkout (includes the v8 calls diagnosis, whose
#             call ids prep_v9.py leaves out of training)
# data.tar    as v8: voice-data/{asvspoof2019, libri-dev, librispeech, edge-tts, lfb/voice-cnn.pt, v4 lists and clips}, xvect
# v5.tar      as v8: voice-data/v5 lists, real clips and blind pairs; piper and kokoro model files
# models.tar  v7/models/ft-xlsr.pt and v8/models/ft-xlsr.pt (scored for comparison), from the results archives
# Everything else is downloaded on the pod at pinned revisions.
set -eu
REPO=$(pwd)
OUT=${1:-/d/ProjectROBZ/data/gpu-pack/v9}
TOOLS=$(cygpath -u "$LOCALAPPDATA")/sentinel-tools
A=${VOICE_ARCHIVE:-/d/ProjectROBZ/archive/sentinel-voice}
for v in v7 v8; do
  [ -f "$A/$v-results/models/ft-xlsr.pt" ] || { echo "$v model not found under $A (is the external SSD plugged in?)"; exit 1; }
done
[ -f docs/voice-v8-calls-diagnosis.json ] || { echo "docs/voice-v8-calls-diagnosis.json missing"; exit 1; }
mkdir -p "$OUT"
echo "packing into $OUT"
tar -cf "$OUT/code.tar" scripts/voice docs/*.json
cd "$TOOLS"
tar -cf "$OUT/data.tar" voice-data/asvspoof2019 voice-data/libri-dev voice-data/librispeech voice-data/edge-tts \
  voice-data/lfb/voice-cnn.pt voice-data/v4/manifest.tsv voice-data/v4/texts.tsv voice-data/v4/audio xvect
tar -cf "$OUT/v5.tar" voice-data/v5/manifest.tsv voice-data/v5/texts.tsv voice-data/v5/real voice-data/v5/blind piper kokoro
cd "$A"
tar -cf "$OUT/models.tar" --transform 's,^v7-results/models,v7/models,;s,^v8-results/models,v8/models,' \
  v7-results/models/ft-xlsr.pt v8-results/models/ft-xlsr.pt
cd "$OUT"
for t in code data v5 models; do echo "$t.tar $(stat -c %s $t.tar) bytes, $(tar -tf $t.tar | wc -l) entries"; done
cd "$REPO"
