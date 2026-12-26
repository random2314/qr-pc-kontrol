@echo off
chcp 65001 >nul
title QR PC Kontrol - Windows EXE Olusturucu
cd /d "%~dp0"

where python >nul 2>nul
if errorlevel 1 (
    echo [HATA] Python bulunamadi. Lutfen python.org adresinden Python 3.10+ kurun.
    pause
    exit /b 1
)

if not exist ".venv" (
    echo [1/4] Sanal ortam olusturuluyor...
    python -m venv .venv
)

call .venv\Scripts\activate.bat

echo [2/4] Gerekli paketler ve PyInstaller kuruluyor...
python -m pip install --upgrade pip >nul 2>nul
pip install -r requirements.txt pyinstaller

echo [3/4] QR_PC_Kontrol.exe derleniyor...
pyinstaller --noconfirm --clean --onefile --windowed ^
  --name "QR_PC_Kontrol" ^
  --add-data "..\phone_app;phone_app" ^
  pc_server.py

echo [4/4] Tamamlandi!
echo Hazir uygulama: %cd%\dist\QR_PC_Kontrol.exe
explorer "%cd%\dist"
pause
