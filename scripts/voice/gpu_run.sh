#!/usr/bin/env bash
# Voice v4 on a rented GPU (Runpod Pod, runpod/pytorch CUDA 12.8 image). Expects in /workspace:
#   code.tar (scripts/voice, docs/voice-model-v3-report.json from the repo)
#   data.tar (voice-data/... and xvect/ from the PC's sentinel-tools)
# Finishes the missing generated clips and the blind-test clips, extracts features, trains both
# candidates (dev-only choices), scores the test sets once. Log: /workspace/run.log.
set -u
W=/workspace
L=$W/run.log
step() { echo "$(date -u +%H:%M:%S) $*" | tee -a $L; }
export SENTINEL_TOOLS=$W/tools HF_HOME=$W/hf PIP_DISABLE_PIP_VERSION_CHECK=1
R=$W/tools/voice-data
S=$W/sentinel/scripts/voice

step "unpack"
mkdir -p $W/sentinel $W/tools
tar -xf $W/code.tar -C $W/sentinel && tar -xf $W/data.tar -C $W/tools || { step "FAIL unpack"; exit 1; }
nvidia-smi --query-gpu=name,memory.total,driver_version --format=csv,noheader | tee -a $L

step "install"
pip install -q "transformers==5.27.1" soundfile av scipy scikit-learn "vocos==0.1.0" librosa sentencepiece >> $L 2>&1 || step "FAIL pip"
git clone -q https://github.com/NVIDIA/BigVGAN.git $W/tools/BigVGAN && git -C $W/tools/BigVGAN checkout -q 7d2b454564a6c7d014227f635b7423881f14bdac || step "FAIL bigvgan clone"
python -m venv --system-site-packages $W/parler-venv
$W/parler-venv/bin/pip install -q "git+https://github.com/huggingface/parler-tts.git@d108732cd57788ec86bc857d99a6cabd66663d68" "transformers==4.46.1" soundfile scipy >> $L 2>&1 || step "FAIL parler install"
python -c "import torch, transformers; print('torch', torch.__version__, 'cuda', torch.cuda.is_available(), 'transformers', transformers.__version__)" | tee -a $L

step "generate (training clips) and blind-test clips, in parallel"
python $S/gen_v4.py generate $R --worker 0 --of 1 > $W/gen.log 2>&1 &
G=$!
$W/parler-venv/bin/python $S/blind_parler.py $R --n 300 > $W/parler.log 2>&1 &
P=$!
wait $G; step "generation exit $? ($(grep -c '^skip' $W/gen.log) skipped)"; tail -n 2 $W/gen.log >> $L

for s in train dev asv-eval edge; do
  python $S/extract_v4.py $R --kind lfb --set $s --workers $(nproc) >> $L 2>&1 || step "FAIL lfb $s"
done
step "lfb done"
python $S/train_v4.py $R --model cnn --threads $(nproc) > $W/train-cnn.log 2>&1 || step "FAIL train cnn"
step "cnn trained"; tail -n 40 $W/train-cnn.log | grep -E 'chosen_epoch|threshold|"caught"' >> $L
for s in train dev asv-eval edge; do
  python $S/extract_v4.py $R --kind ssl --set $s >> $L 2>&1 || step "FAIL ssl $s"
done
step "ssl done"
python $S/train_v4.py $R --model ssl --threads $(nproc) > $W/train-ssl.log 2>&1 || step "FAIL train ssl"
step "ssl trained"

wait $P; step "parler exit $?"; tail -n 1 $W/parler.log >> $L
for k in lfb ssl; do python $S/extract_v4.py $R --kind $k --set blind-parler --workers $(nproc) >> $L 2>&1 || step "FAIL $k blind"; done
python $S/eval_v4.py $R $W/eval-report.json > $W/eval.log 2>&1 || step "FAIL eval"
cat $W/eval.log >> $L
tar -cf $W/results.tar -C $W eval-report.json eval.log train-cnn.log train-ssl.log gen.log parler.log run.log -C $R/v4 models
step "PIPELINE DONE"
