#!/usr/bin/env bash
# Voice v6 on a rented GPU (Runpod, runpod/pytorch CUDA 12.8 image). docs/VOICE-V6-PLAN.md.
# Expects in /workspace: code.tar (scripts/voice, docs/*.json), data.tar and v5.tar (as in v5),
# v5models.tar (v5/models/ft-xlsr.pt, for comparison). Downloads the v6 real speech itself.
# Any failure stops the run. Log: /workspace/run.log. SKIP_SETUP=1 skips unpacking, downloads
# and installs on a restart.
set -u
W=/workspace
L=$W/run.log
step() { echo "$(date -u +%H:%M:%S) $*" | tee -a $L; }
die() { step "FAIL $*; run stopped"; exit 1; }
export SENTINEL_TOOLS=$W/tools HF_HOME=$W/hf PIP_DISABLE_PIP_VERSION_CHECK=1
R=$W/tools/voice-data
S=$W/sentinel/scripts/voice
NP=$(awk '{ if ($1 == "max") print 8; else printf "%d", $1 / $2 }' /sys/fs/cgroup/cpu.max 2>/dev/null)
[ "${NP:-0}" -ge 1 ] 2>/dev/null || NP=4
# thread pools sized to the host's 96 CPUs exhausted the pod's thread limit in v5: cap them all
export OMP_NUM_THREADS=2 MKL_NUM_THREADS=2 OPENBLAS_NUM_THREADS=2 NUMBA_NUM_THREADS=2 RAYON_NUM_THREADS=2 TOKENIZERS_PARALLELISM=false
VP=42f01879c780b4a2e90ec0b4f616c2ece526e4f1   # facebook/voxpopuli
ML=faf6604dcf0bb9ec0d9c280a140ad74da9c931b0   # parler-tts/mls_eng
ZONOS=bc40d98e1e1ab54fc65c483be127a90e3c7c0645

if [ "${SKIP_SETUP:-0}" != 1 ]; then
  step "unpack"
  mkdir -p $W/sentinel $W/tools
  for t in code:sentinel data:tools v5:tools v5models:tools/voice-data; do
    tar --no-same-owner -xf $W/${t%%:*}.tar -C $W/${t##*:} || die "unpack ${t%%:*}"
  done
  (cd $R/v5-src/rir && unzip -q -o rirs_noises.zip) || die "unzip rirs"
  step "download v6 real speech (VoxPopuli en, MLS English)"
  mkdir -p $R/v6-src/voxpopuli $R/v6-src/mls
  fetch() { curl -sfL --retry 5 -o "$2.part" "$1" && mv "$2.part" "$2"; }
  pids=""
  for f in train-00000-of-00030 train-00015-of-00030 test-00000-of-00001; do
    fetch https://huggingface.co/datasets/facebook/voxpopuli/resolve/$VP/en/$f.parquet $R/v6-src/voxpopuli/$f.parquet & pids="$pids $!"
  done
  for i in 0 118 236 354 472 590 708 826 944 1062 1180 1298; do
    f=$(printf "train-%05d-of-01416" $i)
    fetch https://huggingface.co/datasets/parler-tts/mls_eng/resolve/$ML/data/$f.parquet $R/v6-src/mls/$f.parquet & pids="$pids $!"
  done
  fetch https://huggingface.co/datasets/parler-tts/mls_eng/resolve/$ML/data/test-00000-of-00001.parquet $R/v6-src/mls/test-00000-of-00001.parquet & pids="$pids $!"
  for p in $pids; do wait $p || die "download"; done
  step "install"
  apt-get update -qq >> $L 2>&1 && apt-get install -y -qq espeak-ng >> $L 2>&1 || die "espeak-ng"
  pip install -q --break-system-packages "transformers==5.27.1" soundfile "av==18.1.1" scipy scikit-learn "vocos==0.1.0" librosa \
    sentencepiece matplotlib pyarrow "kokoro-onnx==0.6.1" "piper-tts==1.9.1" >> $L 2>&1 || die "pip"
  [ -d $W/tools/BigVGAN/.git ] || git clone -q https://github.com/NVIDIA/BigVGAN.git $W/tools/BigVGAN || die "bigvgan clone"
  git -C $W/tools/BigVGAN checkout -q 7d2b454564a6c7d014227f635b7423881f14bdac || die "bigvgan checkout"
  [ -d $W/OpenVoice/.git ] || git clone -q https://github.com/myshell-ai/OpenVoice.git $W/OpenVoice || die "openvoice clone"
  git -C $W/OpenVoice checkout -q 74a1d147b17a8c3092dd5430504bd83ef6c7eb23 || die "openvoice checkout"
  python -m venv --system-site-packages $W/ov-venv
  $W/ov-venv/bin/pip install -q --no-deps -e $W/OpenVoice >> $L 2>&1 && \
    $W/ov-venv/bin/pip install -q "librosa==0.10.2" inflect unidecode eng_to_ipa pypinyin cn2an jieba langid >> $L 2>&1 || die "openvoice install"
  [ -d $W/MeloTTS/.git ] || git clone -q https://github.com/myshell-ai/MeloTTS.git $W/MeloTTS || die "melo clone"
  git -C $W/MeloTTS checkout -q 209145371cff8fc3bd60d7be902ea69cbdb7965a || die "melo checkout"
  python -m venv --system-site-packages $W/melo-venv
  $W/melo-venv/bin/pip install -q --no-deps -e $W/MeloTTS >> $L 2>&1 && \
    $W/melo-venv/bin/pip install -q txtsplit cached_path num2words unidic_lite mecab-python3 pykakasi fugashi g2p_en anyascii \
      jamo "gruut[de,es,fr]" g2pkk eng_to_ipa inflect unidecode pypinyin cn2an jieba langid loguru >> $L 2>&1 || die "melo install"
  $W/melo-venv/bin/pip install -q "huggingface_hub>=2.4,<3" >> $L 2>&1 || die "melo hub"
  $W/melo-venv/bin/python -c "import nltk; nltk.download('averaged_perceptron_tagger_eng', quiet=True); nltk.download('cmudict', quiet=True)" >> $L 2>&1
  # Zonos (blind test) in its own environment
  # pinned clone, editable (a git+https install leaves out zonos.backbone); on the image's torch 2.8
  [ -d $W/Zonos/.git ] || git clone -q https://github.com/Zyphra/Zonos.git $W/Zonos || die "zonos clone"
  git -C $W/Zonos checkout -q $ZONOS || die "zonos checkout"
  python -m venv --system-site-packages $W/zonos-venv
  $W/zonos-venv/bin/pip install -q --no-deps -e $W/Zonos >> $L 2>&1 &&     $W/zonos-venv/bin/pip install -q "inflect>=7.5.0" "kanjize>=1.5.0" "phonemizer>=3.3.0" sudachidict-full sudachipy >> $L 2>&1 || die "zonos install"
fi
nvidia-smi --query-gpu=name,memory.total,driver_version --format=csv,noheader | tee -a $L

if [ -f $R/v6/manifest.tsv ] && [ -f $R/v6/blind/pairs.tsv ]; then
  step "v6 lists already made (restart)"
else
  step "v6 lists and real clips"
  python $S/prep_v6.py $R > $W/prep-v6.log 2>&1 || die "prep (see prep-v6.log)"
  grep -E '^(new real|blind|too short|splits)' $W/prep-v6.log >> $L
fi

# every generator once, in its own environment, before anything long runs (v5 lost runs to
# generators that failed only after earlier stages)
step "generator checks"
python -c "import sys; sys.path.insert(0, '$W/tools/BigVGAN'); sys.path.insert(0, '$S'); import bigvgan, gen_v5 as g
for k in ['vocos', 'bigvgan', 'speecht5-hifigan', 'kokoro', 'piper']: g.make(k)
print('generators ok')" >> $L 2>&1 || die "generator check"
$W/ov-venv/bin/python -c "import sys; sys.path.insert(0, '$S'); import gen_v5 as g; g.make('openvoice'); print('openvoice ok')" >> $L 2>&1 || die "openvoice check"
$W/melo-venv/bin/python -c "import sys, numpy as np; sys.path.insert(0, '$S'); import gen_v5 as g; m = g.make('melotts'); m.say('This is a check.', np.random.default_rng(0)); print('melotts ok')" >> $L 2>&1 || die "melotts check"
$W/zonos-venv/bin/python $S/blind_zonos.py $R 2 >> $L 2>&1 || die "zonos check"

B=""
if tail -n 1 $W/zonos.log 2>/dev/null | grep -q '^done'; then
  step "blind clones already made (restart)"
else
  step "blind clones (Zonos) in the background"
  ( $W/zonos-venv/bin/python $S/blind_zonos.py $R > $W/zonos.log 2>&1 || echo FAIL > $W/zonos.fail ) &
  B=$!
fi

step "training clips"
python $S/gen_v4.py generate $R --worker 0 --of 1 > $W/gen-v4.log 2>&1 || die "gen v4 (see gen-v4.log)"
python $S/gen_v5.py $R --round v6 --gens vocos,speecht5-hifigan,bigvgan,kokoro,piper,speecht5 > $W/gen-v6.log 2>&1 || die "gen (see gen-v6.log)"
$W/ov-venv/bin/python $S/gen_v5.py $R --round v6 --gens openvoice > $W/gen-ov.log 2>&1 || die "gen openvoice (see gen-ov.log)"
$W/melo-venv/bin/python $S/gen_v5.py $R --round v6 --gens melotts > $W/gen-melo.log 2>&1 || die "gen melotts (see gen-melo.log)"
step "generation done: $(tail -q -n 1 $W/gen-v6.log $W/gen-ov.log $W/gen-melo.log | tr '\n' ' ')"

step "fine-tune XLS-R 300M"
python $S/train_v6.py $R --model xlsr --workers $NP > $W/train-v6-xlsr.log 2>&1 || die "xlsr (see train-v6-xlsr.log)"
step "fine-tune wav2vec2-base"
python $S/train_v6.py $R --model base --workers $NP > $W/train-v6-base.log 2>&1 || die "base (see train-v6-base.log)"
grep -h -E '"chosen_epoch"|"wide"|"narrow"' $W/train-v6-xlsr.log $W/train-v6-base.log >> $L

[ -n "$B" ] && wait $B
[ -f $W/zonos.fail ] && die "blind clones (see zonos.log)"
step "blind clones: $(tail -n 1 $W/zonos.log)"
step "scoring the test sets once"
python $S/eval_v6.py $R $W/eval-v6.json > $W/eval-v6.log 2>&1 || die "eval (see eval-v6.log)"
grep -v ': [0-9]* of ' $W/eval-v6.log >> $L
tar -cf $W/results-v6.tar -C $W eval-v6.json eval-v6.log run.log prep-v6.log train-v6-xlsr.log train-v6-base.log \
  gen-v4.log gen-v6.log gen-ov.log gen-melo.log zonos.log -C $R/v6 models || die "results tar"
step "PIPELINE DONE"
