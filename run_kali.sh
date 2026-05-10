#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

if ! command -v python3 >/dev/null 2>&1; then
  echo "python3 bulunamadı. Kali üzerinde Python 3 kurulu olmalı."
  exit 1
fi

if ! command -v nmap >/dev/null 2>&1; then
  echo "Uyarı: nmap bulunamadı. Ağ Analizi için şu komutu çalıştır:"
  echo "sudo apt update && sudo apt install -y nmap"
fi

if [ ! -d ".venv" ]; then
  python3 -m venv .venv
fi

source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt

python main.py