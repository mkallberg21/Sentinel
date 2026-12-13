#!/usr/bin/env bash
# Voice v5 on a rented GPU (Runpod, runpod/pytorch CUDA 12.8 image). docs/VOICE-V5-PLAN.md.
# Expects in /workspace: code.tar (scripts/voice, docs/*.json), data.tar (v4 data, as before),
# v5.tar (voice-data/v5 manifest, texts, real clips, blind pairs and references; v5-src/rir;
# v4/models; piper/ and kokoro/ model files). Any failure stops the run. Log: /workspace/run.log.
# SKIP_SETUP=1 skips unpacking and installs on a restart.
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
export OMP_NUM_THREADS=2
# The pod allows 5120 threads (pids.max) but shows 96 CPUs, and libraries that ignore
# OMP_NUM_THREADS size their pools to 96 in every process and DataLoader worker: the first
# v5 fine-tune died with "can't start new thread" after 4 epochs. Cap them all.
export MKL_NUM_THREADS=2 OPENBLAS_NUM_THREADS=2 NUMBA_NUM_THREADS=2 RAYON_NUM_THREADS=2 TOKENIZERS_PARALLELISM=false

if [ "${SKIP_SETUP:-0}" != 1 ]; then
  step "unpack"
  mkdir -p $W/sentinel $W/tools
  for t in code:sentinel data:tools v5:tools; do
    tar --no-same-owner -xf $W/${t%%:*}.tar -C $W/${t##*:} || die "unpack ${t%%:*}"
  done
  (cd $R/v5-src/rir && unzip -q -o rirs_noises.zip) || die "unzip rirs"
  step "install"
  pip install -q --break-system-packages "transformers==5.27.1" soundfile av scipy scikit-learn "vocos==0.1.0" librosa \
    sentencepiece matplotlib pyarrow "kokoro-onnx==0.6.1" "piper-tts==1.9.1" >> $L 2>&1 || die "pip"
  [ -d $W/tools/BigVGAN/.git ] || git clone -q https://github.com/NVIDIA/BigVGAN.git $W/tools/BigVGAN || die "bigvgan clone"
  git -C $W/tools/BigVGAN checkout -q 7d2b454564a6c7d014227f635b7423881f14bdac || die "bigvgan checkout"
  # OpenVoice: converter only, so no speech recognition or watermark packages
  [ -d $W/OpenVoice/.git ] || git clone -q https://github.com/myshell-ai/OpenVoice.git $W/OpenVoice || die "openvoice clone"
  git -C $W/OpenVoice checkout -q 74a1d147b17a8c3092dd5430504bd83ef6c7eb23 || die "openvoice checkout"
  python -m venv --system-site-packages $W/ov-venv
  $W/ov-venv/bin/pip install -q --no-deps -e $W/OpenVoice >> $L 2>&1 && \
    $W/ov-venv/bin/pip install -q "librosa==0.10.2" inflect unidecode eng_to_ipa pypinyin cn2an jieba langid >> $L 2>&1 || die "openvoice install"
  # MeloTTS in its own environment (many language packages)
  [ -d $W/MeloTTS/.git ] || git clone -q https://github.com/myshell-ai/MeloTTS.git $W/MeloTTS || die "melo clone"
  git -C $W/MeloTTS checkout -q 209145371cff8fc3bd60d7be902ea69cbdb7965a || die "melo checkout"
  python -m venv --system-site-packages $W/melo-venv
  $W/melo-venv/bin/pip install -q --no-deps -e $W/MeloTTS >> $L 2>&1 && \
    $W/melo-venv/bin/pip install -q txtsplit cached_path num2words unidic_lite mecab-python3 pykakasi fugashi g2p_en anyascii \
      jamo "gruut[de,es,fr]" g2pkk eng_to_ipa inflect unidecode pypinyin cn2an jieba langid loguru >> $L 2>&1 || die "melo install"
  # the system transformers (5.x) needs huggingface_hub 2.4 or later; MeloTTS uses it only for its BERT text model
  $W/melo-venv/bin/pip install -q "huggingface_hub>=2.4,<3" >> $L 2>&1 || die "melo hub"
  $W/melo-venv/bin/python -c "import nltk; nltk.download('averaged_perceptron_tagger_eng', quiet=True); nltk.download('cmudict', quiet=True)" >> $L 2>&1
  # Chatterbox (blind test) in its own environment: it pins torch 2.6
  python -m venv $W/cb-venv
  $W/cb-venv/bin/pip install -q "chatterbox-tts @ git+https://github.com/resemble-ai/chatterbox.git@ab55923c27757c90cfcc407baa57dc25a7d25217" \
    soundfile scipy >> $L 2>&1 || die "chatterbox install"
  # Parler (v4 blind test, regenerated because the first run's clips were not kept)
  python -m venv --system-site-packages $W/parler-venv
  $W/parler-venv/bin/pip install -q "git+https://github.com/huggingface/parler-tts.git@d108732cd57788ec86bc857d99a6cabd66663d68" \
    "transformers==4.46.1" soundfile scipy >> $L 2>&1 || die "parler install"
fi
nvidia-smi --query-gpu=name,memory.total,driver_version --format=csv,noheader | tee -a $L
python -c "import sys; sys.path.insert(0, '$W/tools/BigVGAN'); import bigvgan" || die "bigvgan import"

B=""
if tail -n 1 $W/chatterbox.log 2>/dev/null | grep -q '^done' && tail -n 1 $W/parler.log 2>/dev/null | grep -q '^done'; then
  step "blind-test clips already made (restart)"
else
  step "blind-test clips (Chatterbox clones, Parler) in the background"
  ( $W/cb-venv/bin/python $S/blind_chatterbox.py $R > $W/chatterbox.log 2>&1 || echo FAIL > $W/chatterbox.fail
    $W/parler-venv/bin/python $S/blind_parler.py $R --n 300 > $W/parler.log 2>&1 || echo FAIL > $W/parler.fail ) &
  B=$!
fi

step "training clips"
python $S/gen_v4.py generate $R --worker 0 --of 1 > $W/gen-v4.log 2>&1 || die "gen v4 (see gen-v4.log)"
python $S/gen_v5.py $R --gens vocos,speecht5-hifigan,bigvgan,kokoro,piper,speecht5 > $W/gen-v5.log 2>&1 || die "gen v5 (see gen-v5.log)"
$W/ov-venv/bin/python $S/gen_v5.py $R --gens openvoice > $W/gen-ov.log 2>&1 || die "gen openvoice (see gen-ov.log)"
$W/melo-venv/bin/python $S/gen_v5.py $R --gens melotts > $W/gen-melo.log 2>&1 || die "gen melotts (see gen-melo.log)"
step "generation done: $(tail -q -n 1 $W/gen-v5.log $W/gen-ov.log $W/gen-melo.log | tr '\n' ' ')"

step "fine-tune wav2vec2-base"
python $S/train_v5.py $R --model base --workers $NP > $W/train-ft-base.log 2>&1 || die "ft-base"
step "fine-tune XLS-R 300M"
python $S/train_v5.py $R --model xlsr --workers $NP > $W/train-ft-xlsr.log 2>&1 || die "ft-xlsr"
step "frozen features on v5 data"
for s in train dev; do python $S/extract_v4.py $R --kind ssl --set $s --round v5 >> $L 2>&1 || die "ssl $s"; done
python $S/train_v4.py $R --model ssl --round v5 --threads $NP > $W/train-v5-frozen.log 2>&1 || die "v5-frozen"
grep -h -E '"chosen_epoch"|"threshold"' $W/train-ft-base.log $W/train-ft-xlsr.log $W/train-v5-frozen.log >> $L

[ -n "$B" ] && wait $B
[ -f $W/chatterbox.fail ] && die "blind clones (see chatterbox.log)"
[ -f $W/parler.fail ] && die "parler (see parler.log)"
step "blind clips: $(tail -n 1 $W/chatterbox.log); $(tail -n 1 $W/parler.log)"
step "scoring the test sets once"
python $S/eval_v5.py $R $W/eval-v5.json > $W/eval-v5.log 2>&1 || die "eval"
grep -v ': [0-9]* of ' $W/eval-v5.log >> $L
tar -cf $W/results-v5.tar -C $W eval-v5.json eval-v5.log run.log train-ft-base.log train-ft-xlsr.log train-v5-frozen.log \
  gen-v4.log gen-v5.log gen-ov.log gen-melo.log chatterbox.log parler.log -C $R/v5 models
step "PIPELINE DONE"
