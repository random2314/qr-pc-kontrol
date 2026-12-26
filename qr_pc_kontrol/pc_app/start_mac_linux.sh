#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

if ! command -v python3 >/dev/null 2>&1; then
  echo "[HATA] python3 bulunamadi. Lutfen Python 3.10+ kurun."
  exit 1
fi

if [ ! -d ".venv" ]; then
  echo "[1/3] Sanal ortam olusturuluyor..."
  python3 -m venv .venv
fi

# shellcheck disable=SC1091
source .venv/bin/activate

echo "[2/3] Gerekli kutuphaneler kontrol ediliyor..."
python3 -m pip install --upgrade pip >/dev/null 2>&1 || true
pip install -r requirements.txt

echo "[3/3] QR PC Kontrol baslatiliyor..."
python3 pc_server.py
