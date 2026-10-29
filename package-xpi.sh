#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"
mkdir -p dist
rm -f dist/linux-passkey-vault.xpi dist/linux-passkey-vault.zip dist/linux-passkey-bridge

zip -r -9 dist/linux-passkey-vault.xpi \
  manifest.json \
  LICENSE \
  PRIVACY.md \
  icons/ \
  lib/*.js \
  background/ \
  content/ \
  popup/ \
  options/ \
  test/demo.html \
  test/demo.js

cp dist/linux-passkey-vault.xpi dist/linux-passkey-vault.zip
chmod +x linux-passkey-bridge
cp linux-passkey-bridge dist/linux-passkey-bridge
cp linux-passkey-bridge serve-bridge.py
chmod +x serve-bridge.py

if [ -d "$HOME/Downloads" ]; then
  cp dist/linux-passkey-vault.xpi "$HOME/Downloads/linux-passkey-vault.xpi"
  cp dist/linux-passkey-bridge "$HOME/Downloads/linux-passkey-bridge"
  chmod +x "$HOME/Downloads/linux-passkey-bridge"
  echo "Also copied linux-passkey-vault.xpi and linux-passkey-bridge to $HOME/Downloads/"
fi
echo "Built dist/linux-passkey-vault.xpi ($(du -h dist/linux-passkey-vault.xpi | cut -f1)) and dist/linux-passkey-bridge"
