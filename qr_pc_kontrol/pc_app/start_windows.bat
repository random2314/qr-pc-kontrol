@echo off
chcp 65001 >nul
title QR PC Kontrol - Baslatiliyor...
cd /d "%~dp0"

where python >nul 2>nul
if errorlevel 1 (
    echo [HATA] Python bulunamadi. Lutfen python.org adresinden Python 3.10+ kurun.
    pause
    exit /b 1
)

if not exist ".venv" (
    echo [1/3] Sanal ortam olusturuluyor...
    python -m venv .venv
)

call .venv\Scripts\activate.bat

echo [2/3] Gerekli kutuphaneler kontrol ediliyor...
python -m pip install --upgrade pip >nul 2>nul
pip install -r requirements.txt

echo [3/3] QR PC Kontrol baslatiliyor...
python pc_server.py
pause
