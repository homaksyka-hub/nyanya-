@echo off
setlocal

REM Сборка single-file GUI приложения AntiPlag 2026 Pro
REM Перед сборкой: pip install -r requirements.txt

set APP_NAME=AntiPlag2026Pro
set MAIN_FILE=main.py
set ICON_FILE=app_icon.ico

if not exist %ICON_FILE% (
  echo [INFO] Иконка не найдена, будет использована дефолтная.
)

pyinstaller ^
  --noconfirm ^
  --clean ^
  --onefile ^
  --noconsole ^
  --name %APP_NAME% ^
  --icon %ICON_FILE% ^
  --collect-all customtkinter ^
  --collect-all matplotlib ^
  --collect-all seaborn ^
  --collect-all weasyprint ^
  --collect-all fitz ^
  --collect-all transformers ^
  --collect-all torch ^
  --add-data "app_icon.ico;." ^
  --add-data "config.json;." ^
  --hidden-import tkinter ^
  --hidden-import PIL ^
  --hidden-import cryptography ^
  --strip ^
  %MAIN_FILE%

if exist dist\%APP_NAME%.exe (
  echo [OK] Сборка завершена: dist\%APP_NAME%.exe
  echo [INFO] Опционально сжать UPX:
  echo upx --best --lzma dist\%APP_NAME%.exe
) else (
  echo [ERROR] Сборка не удалась.
)

endlocal
