#!/usr/bin/env bash
# Voice v4 on a rented GPU (Runpod Pod, runpod/pytorch CUDA 12.8 image). Expects in /workspace:
#   code.tar (scripts/voice, docs/voice-model-v3-report.json from the repo)
#   data.tar (voice-data/... and xvect/ from the PC's sentinel-tools)
# Finishes the missing generated clips and the blind-test clips, extracts features, trains both
# candidates (dev-only choices), scores the test sets once. Any failure stops the run.
# Log: /workspace/run.log. SKIP_SETUP=1 skips unpacking and installs on a restart.
set -u
W=/workspace
L=$W/run.log
step() { echo "$(date -u +%H:%M:%S) $*" | tee -a $L; }
die() { step "FAIL $*; run stopped"; exit 1; }
export SENTINEL_TOOLS=$W/tools HF_HOME=$W/hf PIP_DISABLE_PIP_VERSION_CHECK=1
R=$W/tools/voice-data
S=$W/sentinel/scripts/voice
# CPUs actually granted (cgroup quota), not the host count that nproc reports
NP=$(awk '{ if ($1 == "max") print 8; else printf "%d", $1 / $2 }' /sys/fs/cgroup/cpu.max 2>/dev/null)
[ "${NP:-0}" -ge 1 ] 2>/dev/null || NP=4
export OMP_NUM_THREADS=$NP

if [ "${SKIP_SETUP:-0}" != 1 ]; then
  step "unpack"
  mkdir -p $W/sentinel $W/tools
  tar --no-same-owner -xf $W/code.tar -C $W/sentinel && tar --no-same-owner -xf $W/data.tar -C $W/tools || die "unpack"
  step "install"
  pip install -q --break-system-packages "transformers==5.27.1" soundfile av scipy scikit-learn "vocos==0.1.0" librosa sentencepiece matplotlib >> $L 2>&1 || die "pip"
  [ -d $W/tools/BigVGAN/.git ] || git clone -q https://github.com/NVIDIA/BigVGAN.git $W/tools/BigVGAN || die "bigvgan clone"
  git -C $W/tools/BigVGAN checkout -q 7d2b454564a6c7d014227f635b7423881f14bdac || die "bigvgan checkout"
  python -m venv --system-site-packages $W/parler-venv
  $W/parler-venv/bin/pip install -q "git+https://github.com/huggingface/parler-tts.git@d108732cd57788ec86bc857d99a6cabd66663d68" "transformers==4.46.1" soundfile scipy >> $L 2>&1 || die "parler install"
fi
nvidia-smi --query-gpu=name,memory.total,driver_version --format=csv,noheader | tee -a $L
python -c "import torch, transformers; print('torch', torch.__version__, 'cuda', torch.cuda.is_available(), 'transformers', transformers.__version__)" | tee -a $L
python -c "import sys; sys.path.insert(0, '$W/tools/BigVGAN'); import bigvgan" || die "bigvgan import"

step "generate (training clips) and blind-test clips, in parallel"
python $S/gen_v4.py generate $R --worker 0 --of 1 > $W/gen.log 2>&1 &
G=$!
$W/parler-venv/bin/python $S/blind_parler.py $R --n 300 > $W/parler.log 2>&1 &
P=$!
wait $G || die "generation (see gen.log)"
step "generation done ($(grep -c '^skip' $W/gen.log) skipped)"; tail -n 1 $W/gen.log >> $L

for s in train dev asv-eval edge; do
  python $S/extract_v4.py $R --kind lfb --set $s --workers $NP >> $L 2>&1 || die "lfb $s"
done
step "lfb done"
python $S/train_v4.py $R --model cnn --threads $NP > $W/train-cnn.log 2>&1 || die "train cnn"
step "cnn trained"; grep -E 'chosen_epoch|threshold' $W/train-cnn.log >> $L
for s in train dev asv-eval edge; do
  python $S/extract_v4.py $R --kind ssl --set $s >> $L 2>&1 || die "ssl $s"
done
step "ssl done"
python $S/train_v4.py $R --model ssl --threads $NP > $W/train-ssl.log 2>&1 || die "train ssl"
step "ssl trained"; grep -E 'chosen_epoch|threshold' $W/train-ssl.log >> $L

wait $P || die "blind-test clips (see parler.log)"
step "blind-test clips: $(tail -n 1 $W/parler.log)"
for k in lfb ssl; do python $S/extract_v4.py $R --kind $k --set blind-parler --workers $NP >> $L 2>&1 || die "$k blind"; done
python $S/eval_v4.py $R $W/eval-report.json > $W/eval.log 2>&1 || die "eval"
cat $W/eval.log >> $L
tar -cf $W/results.tar -C $W eval-report.json eval.log train-cnn.log train-ssl.log gen.log parler.log run.log -C $R/v4 models
step "PIPELINE DONE"
