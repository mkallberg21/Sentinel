#!/usr/bin/env bash
# Voice v9 on a rented GPU (Runpod, runpod/pytorch CUDA 12.8 image). docs/VOICE-V9-PLAN.md.
# Expects in /workspace: code.tar (scripts/voice, docs/*.json), data.tar and v5.tar (as in v6 to v8),
# and models.tar (v7/models/ft-xlsr.pt and v8/models/ft-xlsr.pt, for comparison). Downloads the v6
# real speech, the Earnings-22 training calls, the v9 blind sources and NeuTTS Air itself, rebuilds
# the v6 training data, adds the call clips, trains the v9 candidate (v8 recipe plus the conference
# bridge chain), makes the NeuTTS Air blind clones and scores the test sets once.
# Any failure stops the run. Log: /workspace/run.log. SKIP_SETUP=1 skips unpacking and installs on a restart.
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
export OMP_NUM_THREADS=2 MKL_NUM_THREADS=2 OPENBLAS_NUM_THREADS=2 NUMBA_NUM_THREADS=2 RAYON_NUM_THREADS=2 TOKENIZERS_PARALLELISM=false
VP=42f01879c780b4a2e90ec0b4f616c2ece526e4f1   # facebook/voxpopuli
ML=faf6604dcf0bb9ec0d9c280a140ad74da9c931b0   # parler-tts/mls_eng
E22=0a034f9ed86d33a3859d9025d3e621cf243773ab  # distil-whisper/earnings22
E21=33b26fbc8bb1e1ab1815d89867c65f13ffdb7422  # Revai/earnings21 (audio)
E21G=c05ab6fd8b4b627d123c922a22a39e993dd37635 # github revdotcom/speech-datasets (RTTMs)
NT=13bfaf314c80e0032511e1c93ac738f283a2b2f4   # github neuphonic/neutts, last Apache 2.0 code
NTW=b301ad68db                                 # neuphonic/neutts-air (prefix checked after download)
NCW=a940021324                                 # neuphonic/neucodec
# NeuTTS Air and NeuCodec are gated on Hugging Face (affiliation and role, Apache 2.0): the owner's read token is
# copied to /workspace/hf-token by scp, never packed or committed
[ -s $W/hf-token ] && export HF_TOKEN=$(cat $W/hf-token)
fetch() { [ -s "$2" ] && return 0; curl -sfL --retry 5 -o "$2.part" "$1" && mv "$2.part" "$2"; }

if [ "${SKIP_SETUP:-0}" != 1 ]; then
  mkdir -p $W/sentinel $W/tools
  if [ -f $W/.unpacked ]; then step "unpack already done (restart)"; else
    step "unpack"
    for t in code:sentinel data:tools v5:tools models:tools/voice-data; do
      tar --no-same-owner -xf $W/${t%%:*}.tar -C $W/${t##*:} || die "unpack ${t%%:*}"
    done
    touch $W/.unpacked
  fi
  python $S/test_decode.py >> $L 2>&1 || die "decoder test (F-30)"
  step "download v6 real speech, Earnings-22 training calls, v9 blind sources, room responses"
  mkdir -p $R/v6-src/voxpopuli $R/v6-src/mls $R/v9-src/mls $R/v9-src/librispeech $R/v9-src/earnings22 $R/v9-src/earnings21/wav $R/v9-src/earnings21/rttms
  pids=""
  for f in train-00000-of-00030 train-00015-of-00030 test-00000-of-00001; do
    fetch https://huggingface.co/datasets/facebook/voxpopuli/resolve/$VP/en/$f.parquet $R/v6-src/voxpopuli/$f.parquet & pids="$pids $!"
  done
  for i in 0 118 236 354 472 590 708 826 944 1062 1180 1298; do
    f=$(printf "train-%05d-of-01416" $i)
    fetch https://huggingface.co/datasets/parler-tts/mls_eng/resolve/$ML/data/$f.parquet $R/v6-src/mls/$f.parquet & pids="$pids $!"
  done
  fetch https://huggingface.co/datasets/parler-tts/mls_eng/resolve/$ML/data/test-00000-of-00001.parquet $R/v6-src/mls/test-00000-of-00001.parquet & pids="$pids $!"
  # v9 blind: MLS shards 29 + 118k (prep_v9_blind.py), never downloaded before
  for i in 29 147 265 383 501 619 737 855 973 1091 1209 1327; do
    f=$(printf "train-%05d-of-01416" $i)
    fetch https://huggingface.co/datasets/parler-tts/mls_eng/resolve/$ML/data/$f.parquet $R/v9-src/mls/$f.parquet & pids="$pids $!"
  done
  # Earnings-22 training calls: every chunked shard; prep_v9.py leaves the 33 examined calls out by id
  python - $E22 > $W/e22-files.txt <<'EOF' || die "earnings22 file list"
import json, sys, urllib.request
u = f"https://huggingface.co/api/datasets/distil-whisper/earnings22/tree/{sys.argv[1]}/chunked"
for x in json.load(urllib.request.urlopen(u)):
    if x["path"].split("/")[-1].startswith("test-"):
        print(x["path"])
EOF
  [ "$(wc -l < $W/e22-files.txt)" = 38 ] || die "earnings22: expected 38 shards"
  while read p; do
    b=$(basename $p .parquet)
    fetch https://huggingface.co/datasets/distil-whisper/earnings22/resolve/$E22/$p $R/v9-src/earnings22/${b%-*}.parquet & pids="$pids $!"
  done < $W/e22-files.txt
  # Earnings-21 blind calls: full-call WAVs and RTTM speaker turns
  for id in $(curl -sfL https://raw.githubusercontent.com/revdotcom/speech-datasets/$E21G/earnings21/earnings21-file-metadata.csv | tail -n +2 | cut -d, -f1); do
    fetch https://huggingface.co/datasets/Revai/earnings21/resolve/$E21/wav/$id.wav $R/v9-src/earnings21/wav/$id.wav & pids="$pids $!"
    fetch https://raw.githubusercontent.com/revdotcom/speech-datasets/$E21G/earnings21/rttms/$id.rttm $R/v9-src/earnings21/rttms/$id.rttm & pids="$pids $!"
  done
  mkdir -p $R/v5-src/rir
  ( for m in https://us.openslr.org https://www.openslr.org https://openslr.elda.org; do
      fetch $m/resources/28/rirs_noises.zip $R/v5-src/rir/rirs_noises.zip && exit 0
    done; exit 1 ) & pids="$pids $!"
  for p in $pids; do wait $p || die "download"; done
  [ "$(ls $R/v9-src/earnings21/wav | wc -l)" = 44 ] || die "earnings21: expected 44 calls"
  [ -d $R/v5-src/rir/RIRS_NOISES/simulated_rirs ] || (cd $R/v5-src/rir && unzip -q -o rirs_noises.zip) || die "unzip rirs"
  if [ -f $W/.installed ]; then step "install already done (restart)"; else
  step "install"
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
  # NeuTTS Air (blind test): its own environment at the last Apache 2.0 code; no watermark package
  apt-get install -y -q espeak-ng >> $L 2>&1 || die "espeak-ng"
  [ -d $W/neutts/.git ] || git clone -q https://github.com/neuphonic/neutts.git $W/neutts || die "neutts clone"
  git -C $W/neutts checkout -q $NT || die "neutts checkout"
  head -2 $W/neutts/LICENSE | grep -q "Apache License" || die "neutts code is not Apache 2.0 at $NT"
  [ -n "${HF_TOKEN:-}" ] || die "no /workspace/hf-token (NeuTTS Air is gated)"
  python -m venv $W/nt-venv
  # no watermark package; torchao and pyarrow pinned to what torch 2.8 and datasets 2.14 still import (found on the PC)
  { grep -v -i perth $W/neutts/requirements.txt; echo "torchao==0.13.0"; echo "pyarrow<21"; } > $W/nt-req.txt
  $W/nt-venv/bin/pip install -q -r $W/nt-req.txt >> $L 2>&1 || die "neutts install"
  $W/nt-venv/bin/python -c "
from huggingface_hub import HfApi
for repo, want in (('neuphonic/neutts-air', '$NTW'), ('neuphonic/neucodec', '$NCW')):
    sha = HfApi().model_info(repo).sha
    assert sha.startswith(want), (repo, sha)
print('neutts weights at the checked revisions')" >> $L 2>&1 || die "neutts weights changed since the plan (VERIFY licence again)"
  touch $W/.installed
  fi
  # LibriSpeech train-clean-360 (23 GB; about 3 h from OpenSLR in v8): in the background, needed only for the blind lists
  ( for m in https://us.openslr.org https://www.openslr.org https://openslr.elda.org; do
      fetch $m/resources/12/train-clean-360.tar.gz $R/v9-src/librispeech/train-clean-360.tar.gz && \
        tar --no-same-owner -xzf $R/v9-src/librispeech/train-clean-360.tar.gz -C $R/v9-src/librispeech && exit 0
    done; exit 1 ) > $W/libri360.log 2>&1 &
  echo $! > $W/libri360.pid
fi
nvidia-smi --query-gpu=name,memory.total,driver_version --format=csv,noheader | tee -a $L
export PYTHONPATH=$W/neutts

if [ -f $R/v9/manifest.tsv ]; then step "v6 and v9 training lists already made (restart)"; else
  step "v6 lists and real clips"
  python $S/prep_v6.py $R > $W/prep-v6.log 2>&1 || die "prep v6 (see prep-v6.log)"
  grep -E '^(new real|blind|too short|splits)' $W/prep-v6.log >> $L
  step "v9 call clips and blind calls"
  python $S/prep_v9.py $R $R/v9-src/earnings22 $R/v9-src/earnings21 $W/sentinel/docs/voice-v8-calls-diagnosis.json > $W/prep-v9.log 2>&1 || die "prep v9 (see prep-v9.log)"
  grep -E '^(examined|training calls|manifest|blind calls|  )' $W/prep-v9.log >> $L
fi

step "generator checks"
python -c "import sys; sys.path.insert(0, '$W/tools/BigVGAN'); sys.path.insert(0, '$S'); import bigvgan, gen_v5 as g
for k in ['vocos', 'bigvgan', 'speecht5-hifigan', 'kokoro', 'piper']: g.make(k)
print('generators ok')" >> $L 2>&1 || die "generator check"
$W/ov-venv/bin/python -c "import sys; sys.path.insert(0, '$S'); import gen_v5 as g; g.make('openvoice'); print('openvoice ok')" >> $L 2>&1 || die "openvoice check"
$W/melo-venv/bin/python -c "import sys, numpy as np; sys.path.insert(0, '$S'); import gen_v5 as g; m = g.make('melotts'); m.say('This is a check.', np.random.default_rng(0)); print('melotts ok')" >> $L 2>&1 || die "melotts check"
$W/nt-venv/bin/python $S/blind_neutts.py --sample $W/neutts $W/neutts-sample.wav >> $L 2>&1 || die "neutts check"

step "training clips (as v6)"
python $S/gen_v4.py generate $R --worker 0 --of 1 > $W/gen-v4.log 2>&1 || die "gen v4 (see gen-v4.log)"
python $S/gen_v5.py $R --round v6 --gens vocos,speecht5-hifigan,bigvgan,kokoro,piper,speecht5 > $W/gen-v6.log 2>&1 || die "gen (see gen-v6.log)"
$W/ov-venv/bin/python $S/gen_v5.py $R --round v6 --gens openvoice > $W/gen-ov.log 2>&1 || die "gen openvoice (see gen-ov.log)"
$W/melo-venv/bin/python $S/gen_v5.py $R --round v6 --gens melotts > $W/gen-melo.log 2>&1 || die "gen melotts (see gen-melo.log)"
step "generation done: $(tail -q -n 1 $W/gen-v6.log $W/gen-ov.log $W/gen-melo.log | tr '\n' ' ')"

step "fine-tune XLS-R 300M with band limiting and the conference bridge chain"
python $S/train_v9.py $R --model xlsr --workers $NP > $W/train-v9-xlsr.log 2>&1 || die "xlsr (see train-v9-xlsr.log)"
grep -h -E '"chosen_epoch"|"wide"|"narrow"' $W/train-v9-xlsr.log >> $L

step "waiting for LibriSpeech train-clean-360"
wait $(cat $W/libri360.pid) 2>/dev/null
[ -d $R/v9-src/librispeech/LibriSpeech/train-clean-360 ] || die "train-clean-360 (see libri360.log)"
step "v9 audiobook blind lists"
python $S/prep_v9_blind.py $R > $W/prep-v9-blind.log 2>&1 || die "prep v9 blind (see prep-v9-blind.log)"
grep -E '^(mls|librispeech|v9 blind)' $W/prep-v9-blind.log >> $L
step "blind clones (NeuTTS Air)"
$W/nt-venv/bin/python $S/blind_neutts.py $R > $W/neutts.log 2>&1 || die "blind clones (see neutts.log)"
step "blind clones: $(tail -n 1 $W/neutts.log)"
step "scoring the test sets once"
python $S/eval_v9.py $R $W/eval-v9.json > $W/eval-v9.log 2>&1 || die "eval (see eval-v9.log)"
grep -v ': [0-9]* of ' $W/eval-v9.log >> $L
tar -cf $W/results-v9.tar -C $W eval-v9.json eval-v9.log run.log prep-v6.log prep-v9.log prep-v9-blind.log train-v9-xlsr.log \
  gen-v4.log gen-v6.log gen-ov.log gen-melo.log neutts.log -C $R/v9 models blind/pairs.tsv blind/calls.tsv blind/checks.json blind/failed-neutts.tsv || die "results tar"
step "PIPELINE DONE"
