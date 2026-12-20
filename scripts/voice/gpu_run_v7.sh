#!/usr/bin/env bash
# Voice v7 on a rented GPU (Runpod, runpod/pytorch CUDA 12.8 image). docs/VOICE-V7-PLAN.md.
# Expects in /workspace: code.tar (scripts/voice, docs/*.json), data.tar and v5.tar (as in v6),
# and v6models.tar (v6/models/ft-xlsr.pt, for comparison). Downloads the v6 and v7 real speech itself, rebuilds the v6 training data (as v6
# did: nothing from v6 was kept), adds the Zonos and Chatterbox training clones, makes the
# CosyVoice2 blind clones, trains two models and scores the test sets once.
# Any failure stops the run. Log: /workspace/run.log. SKIP_SETUP=1 skips unpacking, downloads and
# installs on a restart. CLONE_HOURS (default 4) is the plan's time cap on training clones.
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
ZONOS=bc40d98e1e1ab54fc65c483be127a90e3c7c0645
CHATTERBOX=ab55923c27757c90cfcc407baa57dc25a7d25217
COSYVOICE=06becc8476ae40d1cb9afe8143e7311e650a301c
CLONE_WORKERS=3

if [ "${SKIP_SETUP:-0}" != 1 ]; then
  # each setup step is skipped when already done, so a restart after a setup failure resumes
  mkdir -p $W/sentinel $W/tools
  if [ -f $W/.unpacked ]; then step "unpack already done (restart)"; else
    step "unpack"
    for t in code:sentinel data:tools v5:tools v6models:tools/voice-data; do
      tar --no-same-owner -xf $W/${t%%:*}.tar -C $W/${t##*:} || die "unpack ${t%%:*}"
    done
    touch $W/.unpacked
  fi
  step "download v6 and v7 real speech (VoxPopuli en, MLS English, LibriSpeech test-other) and room impulse responses"
  mkdir -p $R/v6-src/voxpopuli $R/v6-src/mls $R/v7-src/voxpopuli $R/v7-src/mls $R/v7-src/librispeech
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
  fetch https://huggingface.co/datasets/facebook/voxpopuli/resolve/$VP/en/validation-00000-of-00001.parquet $R/v7-src/voxpopuli/validation-00000-of-00001.parquet & pids="$pids $!"
  fetch https://huggingface.co/datasets/parler-tts/mls_eng/resolve/$ML/data/dev-00000-of-00001.parquet $R/v7-src/mls/dev-00000-of-00001.parquet & pids="$pids $!"
  fetch https://www.openslr.org/resources/12/test-other.tar.gz $R/v7-src/librispeech/test-other.tar.gz & pids="$pids $!"
  # room impulse responses (openslr.org/28, Apache 2.0), fetched here rather than packed: too slow to the PC
  mkdir -p $R/v5-src/rir
  ( for m in https://us.openslr.org https://www.openslr.org https://openslr.elda.org; do
      fetch $m/resources/28/rirs_noises.zip $R/v5-src/rir/rirs_noises.zip && exit 0
    done; exit 1 ) & pids="$pids $!"
  for p in $pids; do wait $p || die "download"; done
  [ -d $R/v5-src/rir/RIRS_NOISES/simulated_rirs ] || (cd $R/v5-src/rir && unzip -q -o rirs_noises.zip) || die "unzip rirs"
  # --no-same-owner: the network volume refuses the archive's owners (as for the packs above)
  tar --no-same-owner -xzf $R/v7-src/librispeech/test-other.tar.gz -C $R/v7-src/librispeech || die "untar test-other"
  if [ -f $W/.installed ]; then step "install already done (restart)"; else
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
  # Zonos (training clones) as in v6: pinned clone, editable, on the image's torch
  [ -d $W/Zonos/.git ] || git clone -q https://github.com/Zyphra/Zonos.git $W/Zonos || die "zonos clone"
  git -C $W/Zonos checkout -q $ZONOS || die "zonos checkout"
  python -m venv --system-site-packages $W/zonos-venv
  $W/zonos-venv/bin/pip install -q --no-deps -e $W/Zonos >> $L 2>&1 && \
    $W/zonos-venv/bin/pip install -q "inflect>=7.5.0" "kanjize>=1.5.0" "phonemizer>=3.3.0" sudachidict-full sudachipy >> $L 2>&1 || die "zonos install"
  # Chatterbox (training clones) as in v5: its own environment, it pins torch 2.6
  python -m venv $W/cb-venv
  $W/cb-venv/bin/pip install -q "chatterbox-tts @ git+https://github.com/resemble-ai/chatterbox.git@$CHATTERBOX" \
    soundfile scipy >> $L 2>&1 || die "chatterbox install"
  # CosyVoice2 (blind test): pinned clone with its Matcha-TTS submodule, on the image's torch;
  # its own transformers and numpy shadow the system ones inside the environment
  [ -d $W/CosyVoice/.git ] || git clone -q --recursive https://github.com/FunAudioLLM/CosyVoice.git $W/CosyVoice || die "cosyvoice clone"
  git -C $W/CosyVoice checkout -q $COSYVOICE && git -C $W/CosyVoice submodule update -q --init --recursive || die "cosyvoice checkout"
  python -m venv --system-site-packages $W/cosy-venv
  # The environment must use the image's torch 2.8: torchaudio 2.9 needs TorchCodec to load audio
  # (CPU smoke test), and openai-whisper 20231117 requires triton below 3 on Linux, which made pip
  # install torch 2.3.1 and CUDA 12.1 libraries into the environment (first pod run). Pin torch to
  # the image's versions and install whisper without its dependencies: CosyVoice uses only its
  # log-mel function, which needs no triton.
  python -c "import torch, torchaudio, torchvision; print(f'torch=={torch.__version__}
torchaudio=={torchaudio.__version__}
torchvision=={torchvision.__version__}')" > $W/cosy-constraints.txt || die "constraints"
  $W/cosy-venv/bin/pip install -q "setuptools<81" wheel >> $L 2>&1 &&     $W/cosy-venv/bin/pip install -q --no-deps --no-build-isolation "openai-whisper==20231117" >> $L 2>&1 || die "whisper install"
  $W/cosy-venv/bin/pip install -q -c $W/cosy-constraints.txt tiktoken more-itertools numba tqdm     "conformer==0.3.2" "diffusers==0.29.0" "hydra-core==1.3.2" "HyperPyYAML==1.2.3" "inflect==7.3.1"     "librosa==0.10.2" "omegaconf==2.3.0" "onnxruntime-gpu==1.18.0" "transformers==4.51.3"     "x-transformers==2.11.24" "wetext==0.0.4" "modelscope==1.20.0" "lightning==2.2.4" "numpy==1.26.4" soundfile scipy     rich "gdown==5.1.0" "wget==3.2" "pyworld==0.3.4" "pyarrow==18.1.0" >> $L 2>&1 || die "cosyvoice install"
  $W/cosy-venv/bin/python -c "import torch, torchaudio, whisper; assert torchaudio.__version__.startswith('2.8') and torch.cuda.is_available(), torchaudio.__version__" >> $L 2>&1 || die "cosyvoice needs the image's torch 2.8 with CUDA"
  touch $W/.installed
  fi
fi
nvidia-smi --query-gpu=name,memory.total,driver_version --format=csv,noheader | tee -a $L
export COSYVOICE_DIR=$W/CosyVoice

if [ -f $R/v7/manifest.tsv ] && [ -f $R/v7/blind/pairs.tsv ]; then
  step "v6 and v7 lists already made (restart)"
else
  step "v6 lists and real clips"
  python $S/prep_v6.py $R > $W/prep-v6.log 2>&1 || die "prep v6 (see prep-v6.log)"
  grep -E '^(new real|blind|too short|splits)' $W/prep-v6.log >> $L
  step "v7 lists (training clones, blind test)"
  python $S/prep_v7.py $R > $W/prep-v7.log 2>&1 || die "prep v7 (see prep-v7.log)"
  grep -E '^(clones|blind|too short)' $W/prep-v7.log >> $L
fi

# every generator once, in its own environment, before anything long runs
step "generator checks"
python -c "import sys; sys.path.insert(0, '$W/tools/BigVGAN'); sys.path.insert(0, '$S'); import bigvgan, gen_v5 as g
for k in ['vocos', 'bigvgan', 'speecht5-hifigan', 'kokoro', 'piper']: g.make(k)
print('generators ok')" >> $L 2>&1 || die "generator check"
$W/ov-venv/bin/python -c "import sys; sys.path.insert(0, '$S'); import gen_v5 as g; g.make('openvoice'); print('openvoice ok')" >> $L 2>&1 || die "openvoice check"
$W/melo-venv/bin/python -c "import sys, numpy as np; sys.path.insert(0, '$S'); import gen_v5 as g; m = g.make('melotts'); m.say('This is a check.', np.random.default_rng(0)); print('melotts ok')" >> $L 2>&1 || die "melotts check"
$W/zonos-venv/bin/python $S/clone_v7.py $R --gen zonos --list train --limit 2 >> $L 2>&1 || die "zonos check"
$W/cb-venv/bin/python $S/clone_v7.py $R --gen chatterbox --list train --limit 2 >> $L 2>&1 || die "chatterbox check"
$W/cosy-venv/bin/python $S/clone_v7.py $R --gen cosyvoice2 --list blind --limit 2 >> $L 2>&1 || die "cosyvoice2 check"

B=""
if tail -n 1 $W/cosyvoice2.log 2>/dev/null | grep -q '^done'; then
  step "blind clones already made (restart)"
else
  step "blind clones (CosyVoice2) in the background"
  ( $W/cosy-venv/bin/python $S/clone_v7.py $R --gen cosyvoice2 --list blind > $W/cosyvoice2.log 2>&1 || echo FAIL > $W/cosyvoice2.fail ) &
  B=$!
fi

# training clones: CLONE_WORKERS processes per system share the GPU, all stopping at the time cap
DEADLINE=$(( $(date +%s) + ${CLONE_HOURS:-4} * 3600 ))
step "training clones (Zonos, Chatterbox) in the background, $CLONE_WORKERS workers each, until $(date -u -d @$DEADLINE +%H:%M)"
C=""
for i in $(seq 0 $((CLONE_WORKERS - 1))); do
  ( $W/zonos-venv/bin/python $S/clone_v7.py $R --gen zonos --list train --worker $i --of $CLONE_WORKERS --deadline $DEADLINE \
      > $W/clone-zonos-$i.log 2>&1 || echo FAIL > $W/clone-zonos-$i.fail ) & C="$C $!"
  ( $W/cb-venv/bin/python $S/clone_v7.py $R --gen chatterbox --list train --worker $i --of $CLONE_WORKERS --deadline $DEADLINE \
      > $W/clone-chatterbox-$i.log 2>&1 || echo FAIL > $W/clone-chatterbox-$i.fail ) & C="$C $!"
done

step "training clips (as v6)"
python $S/gen_v4.py generate $R --worker 0 --of 1 > $W/gen-v4.log 2>&1 || die "gen v4 (see gen-v4.log)"
python $S/gen_v5.py $R --round v6 --gens vocos,speecht5-hifigan,bigvgan,kokoro,piper,speecht5 > $W/gen-v6.log 2>&1 || die "gen (see gen-v6.log)"
$W/ov-venv/bin/python $S/gen_v5.py $R --round v6 --gens openvoice > $W/gen-ov.log 2>&1 || die "gen openvoice (see gen-ov.log)"
$W/melo-venv/bin/python $S/gen_v5.py $R --round v6 --gens melotts > $W/gen-melo.log 2>&1 || die "gen melotts (see gen-melo.log)"
step "generation done: $(tail -q -n 1 $W/gen-v6.log $W/gen-ov.log $W/gen-melo.log | tr '\n' ' ')"
for p in $C; do wait $p; done
ls $W/clone-*.fail >/dev/null 2>&1 && die "training clones (see clone-*.log)"
step "training clones: $(tail -q -n 1 $W/clone-*.log | tr '\n' ' ')"
# plan: training needs at least 1,000 clones from each system
for g in zonos chatterbox; do
  n=$(ls $R/v7/audio/*/cl-$g-*.wav 2>/dev/null | wc -l)
  step "$g clones on disk: $n"
  [ "$n" -ge 1000 ] || die "fewer than 1,000 $g clones"
done

step "fine-tune XLS-R 300M"
python $S/train_v6.py $R --round v7 --dev-fa 0.015 --model xlsr --workers $NP > $W/train-v7-xlsr.log 2>&1 || die "xlsr (see train-v7-xlsr.log)"
step "fine-tune wav2vec2-base"
python $S/train_v6.py $R --round v7 --dev-fa 0.015 --model base --workers $NP > $W/train-v7-base.log 2>&1 || die "base (see train-v7-base.log)"
grep -h -E '"chosen_epoch"|"wide"|"narrow"' $W/train-v7-xlsr.log $W/train-v7-base.log >> $L

[ -n "$B" ] && wait $B
[ -f $W/cosyvoice2.fail ] && die "blind clones (see cosyvoice2.log)"
step "blind clones: $(tail -n 1 $W/cosyvoice2.log)"
step "scoring the test sets once"
python $S/eval_v7.py $R $W/eval-v7.json > $W/eval-v7.log 2>&1 || die "eval (see eval-v7.log)"
grep -v ': [0-9]* of ' $W/eval-v7.log >> $L
tar -cf $W/results-v7.tar -C $W eval-v7.json eval-v7.log run.log prep-v6.log prep-v7.log train-v7-xlsr.log train-v7-base.log \
  gen-v4.log gen-v6.log gen-ov.log gen-melo.log cosyvoice2.log $(cd $W && ls clone-*.log) -C $R/v7 models blind/pairs.tsv || die "results tar"
step "PIPELINE DONE"
