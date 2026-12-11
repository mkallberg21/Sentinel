#!/usr/bin/env bash
# Fetch the SMS Spam Collection v.1 (Tiago A. Almeida and Jose Maria Gomez Hidalgo, 2011;
# UCI Machine Learning Repository, CC BY 4.0). Real texts, used to train the on-device
# model (one half) and to measure it (the other half). Not committed to this repository.
set -euo pipefail
DEST="${1:-${LOCALAPPDATA:-$HOME/.local/share}/sentinel-tools/sms-data}"
mkdir -p "$DEST"
cd "$DEST"
curl -fsSL -m 120 -o sms.zip https://archive.ics.uci.edu/static/public/228/sms+spam+collection.zip
unzip -o -q sms.zip
rm sms.zip
echo "$DEST/SMSSpamCollection: $(wc -l < SMSSpamCollection) texts"
echo "export SENTINEL_SMS=$DEST/SMSSpamCollection"
