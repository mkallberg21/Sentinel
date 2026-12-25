#!/usr/bin/env bash
# Voice v8 on a rented GPU (Runpod, runpod/pytorch CUDA 12.8 image). docs/VOICE-V8-PLAN.md.
# Expects in /workspace: code.tar (scripts/voice, docs/*.json), data.tar and v5.tar (as in v6 and v7),
# and v7models.tar (v7/models/ft-xlsr.pt, for comparison). Downloads the v6 real speech and the v8
# blind sources itself, rebuilds the v6 training data (as v6 and v7 did), makes the Dia blind clones,
# trains the v8 candidate (v6 recipe plus random band limiting) and scores the test sets once.
# Any failure stops the run. Log: /workspace/run.log. SKIP_SETUP=1 skips unpacking, downloads and
# installs on a restart.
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
# thread pools sized to the host's CPUs exhausted the pod's thread limit in v5: cap them all
export OMP_NUM_THREADS=2 MKL_NUM_THREADS=2 OPENBLAS_NUM_THREADS=2 NUMBA_NUM_THREADS=2 RAYON_NUM_THREADS=2 TOKENIZERS_PARALLELISM=false
VP=42f01879c780b4a2e90ec0b4f616c2ece526e4f1   # facebook/voxpopuli
ML=faf6604dcf0bb9ec0d9c280a140ad74da9c931b0   # parler-tts/mls_eng
E22=0a034f9ed86d33a3859d9025d3e621cf243773ab  # distil-whisper/earnings22
DIA=876125e461a03b157ec905b0fe8b57a0f8b9e7a0  # github nari-labs/dia
DIAW=ef2795fcc29c5abe6ffc91fd33808588b49bbc66 # nari-labs/Dia-1.6B-0626
# the 8 Earnings-22 shards prep_v8.py expects (0, 5, ... 35 of 38), names as published at $E22
E22_FILES="test-00000-of-00038-6f4f182bdbb6f186 test-00005-of-00038-84fe20bfcaecc2d2 test-00010-of-00038-060854d670222f19
test-00015-of-00038-f242d37a21a1e458 test-00020-of-00038-53a2695b325ab5e3 test-00025-of-00038-8b33344a4222585b
test-00030-of-00038-01541a5b2ff39f67 test-00035-of-00038-a5bbe01f144b862c"

if [ "${SKIP_SETUP:-0}" != 1 ]; then
  # each setup step is skipped when already done, so a restart after a setup failure resumes
  mkdir -p $W/sentinel $W/tools
  if [ -f $W/.unpacked ]; then step "unpack already done (restart)"; else
    step "unpack"
    for t in code:sentinel data:tools v5:tools v7models:tools/voice-data; do
      tar --no-same-owner -xf $W/${t%%:*}.tar -C $W/${t##*:} || die "unpack ${t%%:*}"
    done
    touch $W/.unpacked
  fi
  step "download v6 real speech, v8 blind sources (MLS, LibriSpeech train-clean-100, Earnings-22) and room impulse responses"
  mkdir -p $R/v6-src/voxpopuli $R/v6-src/mls $R/v8-src/mls $R/v8-src/librispeech $R/v8-src/earnings22
  fetch() { [ -s "$2" ] && return 0; curl -sfL --retry 5 -o "$2.part" "$1" && mv "$2.part" "$2"; }
  pids=""
  for f in train-00000-of-00030 train-00015-of-00030 test-00000-of-00001; do
    fetch https://huggingface.co/datasets/facebook/voxpopuli/resolve/$VP/en/$f.parquet $R/v6-src/voxpopuli/$f.parquet & pids="$pids $!"
  done
  for i in 0 118 236 354 472 590 708 826 944 1062 1180 1298; do
    f=$(printf "train-%05d-of-01416" $i)
    fetch https://huggingface.co/datasets/parler-tts/mls_eng/resolve/$ML/data/$f.parquet $R/v6-src/mls/$f.parquet & pids="$pids $!"
  done
  fetch https://huggingface.co/datasets/parler-tts/mls_eng/resolve/$ML/data/test-00000-of-00001.parquet $R/v6-src/mls/test-00000-of-00001.parquet & pids="$pids $!"
  # v8 blind: MLS shards midway between v6's (prep_v8.py MLS_SHARDS), never downloaded before
  for i in 59 177 295 413 531 649 767 885 1003 1121 1239 1357; do
    f=$(printf "train-%05d-of-01416" $i)
    fetch https://huggingface.co/datasets/parler-tts/mls_eng/resolve/$ML/data/$f.parquet $R/v8-src/mls/$f.parquet & pids="$pids $!"
  done
  for f in $E22_FILES; do
    fetch https://huggingface.co/datasets/distil-whisper/earnings22/resolve/$E22/chunked/$f.parquet $R/v8-src/earnings22/${f%-*}.parquet & pids="$pids $!"
  done
  ( for m in https://us.openslr.org https://www.openslr.org https://openslr.elda.org; do
      fetch $m/resources/12/train-clean-100.tar.gz $R/v8-src/librispeech/train-clean-100.tar.gz && exit 0
    done; exit 1 ) & pids="$pids $!"
  # room impulse responses (openslr.org/28, Apache 2.0), fetched here rather than packed: too slow to the PC
  mkdir -p $R/v5-src/rir
  ( for m in https://us.openslr.org https://www.openslr.org https://openslr.elda.org; do
      fetch $m/resources/28/rirs_noises.zip $R/v5-src/rir/rirs_noises.zip && exit 0
    done; exit 1 ) & pids="$pids $!"
  for p in $pids; do wait $p || die "download"; done
  [ -d $R/v5-src/rir/RIRS_NOISES/simulated_rirs ] || (cd $R/v5-src/rir && unzip -q -o rirs_noises.zip) || die "unzip rirs"
  # --no-same-owner: the network volume refuses the archive's owners
  [ -d $R/v8-src/librispeech/LibriSpeech/train-clean-100 ] || \
    tar --no-same-owner -xzf $R/v8-src/librispeech/train-clean-100.tar.gz -C $R/v8-src/librispeech || die "untar train-clean-100"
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
  # Dia (blind test): its own environment, it pins torch 2.6 (as Chatterbox did in v5 and v7)
  python -m venv $W/dia-venv
  $W/dia-venv/bin/pip install -q "nari-tts @ git+https://github.com/nari-labs/dia.git@$DIA" soundfile scipy >> $L 2>&1 || die "dia install"
  $W/dia-venv/bin/python -c "import torch; assert torch.__version__.startswith('2.6') and torch.cuda.is_available(), torch.__version__" >> $L 2>&1 || die "dia needs torch 2.6 with CUDA"
  $W/dia-venv/bin/python -c "from huggingface_hub import snapshot_download as d; d('nari-labs/Dia-1.6B-0626', revision='$DIAW', allow_patterns=['config.json', 'pytorch_model.bin', 'generation_config.json'], local_dir='$W/dia-weights')" >> $L 2>&1 || die "dia weights"
  touch $W/.installed
  fi
fi
nvidia-smi --query-gpu=name,memory.total,driver_version --format=csv,noheader | tee -a $L

if [ -f $R/v6/manifest.tsv ] && [ -f $R/v8/blind/pairs.tsv ]; then
  step "v6 and v8 lists already made (restart)"
else
  step "v6 lists and real clips"
  python $S/prep_v6.py $R > $W/prep-v6.log 2>&1 || die "prep v6 (see prep-v6.log)"
  grep -E '^(new real|blind|too short|splits)' $W/prep-v6.log >> $L
  step "v8 blind lists"
  python $S/prep_v8.py $R > $W/prep-v8.log 2>&1 || die "prep v8 (see prep-v8.log)"
  grep -E '^(mls|librispeech|earnings22|v8 blind)' $W/prep-v8.log >> $L
fi

# every generator once, in its own environment, before anything long runs
step "generator checks"
python -c "import sys; sys.path.insert(0, '$W/tools/BigVGAN'); sys.path.insert(0, '$S'); import bigvgan, gen_v5 as g
for k in ['vocos', 'bigvgan', 'speecht5-hifigan', 'kokoro', 'piper']: g.make(k)
print('generators ok')" >> $L 2>&1 || die "generator check"
$W/ov-venv/bin/python -c "import sys; sys.path.insert(0, '$S'); import gen_v5 as g; g.make('openvoice'); print('openvoice ok')" >> $L 2>&1 || die "openvoice check"
$W/melo-venv/bin/python -c "import sys, numpy as np; sys.path.insert(0, '$S'); import gen_v5 as g; m = g.make('melotts'); m.say('This is a check.', np.random.default_rng(0)); print('melotts ok')" >> $L 2>&1 || die "melotts check"
$W/dia-venv/bin/python $S/blind_dia.py $R $W/dia-weights 2 >> $L 2>&1 || die "dia check"

B=""
if tail -n 1 $W/dia.log 2>/dev/null | grep -q '^done'; then
  step "blind clones already made (restart)"
else
  step "blind clones (Dia) in the background"
  ( $W/dia-venv/bin/python $S/blind_dia.py $R $W/dia-weights > $W/dia.log 2>&1 || echo FAIL > $W/dia.fail ) &
  B=$!
fi

step "training clips (as v6)"
python $S/gen_v4.py generate $R --worker 0 --of 1 > $W/gen-v4.log 2>&1 || die "gen v4 (see gen-v4.log)"
python $S/gen_v5.py $R --round v6 --gens vocos,speecht5-hifigan,bigvgan,kokoro,piper,speecht5 > $W/gen-v6.log 2>&1 || die "gen (see gen-v6.log)"
$W/ov-venv/bin/python $S/gen_v5.py $R --round v6 --gens openvoice > $W/gen-ov.log 2>&1 || die "gen openvoice (see gen-ov.log)"
$W/melo-venv/bin/python $S/gen_v5.py $R --round v6 --gens melotts > $W/gen-melo.log 2>&1 || die "gen melotts (see gen-melo.log)"
step "generation done: $(tail -q -n 1 $W/gen-v6.log $W/gen-ov.log $W/gen-melo.log | tr '\n' ' ')"

step "fine-tune XLS-R 300M with random band limiting"
python $S/train_v8.py $R --model xlsr --workers $NP > $W/train-v8-xlsr.log 2>&1 || die "xlsr (see train-v8-xlsr.log)"
grep -h -E '"chosen_epoch"|"wide"|"narrow"' $W/train-v8-xlsr.log >> $L

[ -n "$B" ] && wait $B
[ -f $W/dia.fail ] && die "blind clones (see dia.log)"
step "blind clones: $(tail -n 1 $W/dia.log)"
step "scoring the test sets once"
python $S/eval_v8.py $R $W/eval-v8.json > $W/eval-v8.log 2>&1 || die "eval (see eval-v8.log)"
grep -v ': [0-9]* of ' $W/eval-v8.log >> $L
tar -cf $W/results-v8.tar -C $W eval-v8.json eval-v8.log run.log prep-v6.log prep-v8.log train-v8-xlsr.log \
  gen-v4.log gen-v6.log gen-ov.log gen-melo.log dia.log -C $R/v8 models blind/pairs.tsv blind/checks.json blind/failed-dia.tsv || die "results tar"
step "PIPELINE DONE"
