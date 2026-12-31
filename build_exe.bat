@echo off
rem ============================================================
rem  شبکه‌سنج — ساخت فایل Exe ویندوزی
rem  اجرا: دابل‌کلیک روی این فایل در سیستم ویندوز
rem ============================================================
chcp 65001 >nul
title شبکه‌سنج — ساخت Exe

echo ============================================================
echo     شبکه‌سنج — اسکنر شبکه جامع ایران
echo     ساخت Exe ویندوزی (PyInstaller)
echo ============================================================
echo.

where py >nul 2>nul
if %ERRORLEVEL% neq 0 (
    echo ❌ Python نصب نیست!
    echo    ابتدا Python 3.12+ را از https://www.python.org/downloads/ نصب کنید.
    echo    در زمان نصب گزینه «Add Python to PATH» را فعال کنید.
    pause
    exit /b 1
)

echo 📦 نصب PyInstaller ...
py -m pip install --upgrade pyinstaller >nul
if %ERRORLEVEL% neq 0 (
    echo ❌ نصب PyInstaller ناموفق بود. اتصال اینترنت را بررسی کنید.
    pause
    exit /b 1
)

echo.
echo 🔨 در حال ساخت فایل Exe (onefile) ...
echo    (ابزارِ PyInstaller اینفینیتا... چند دقیقه زمان می‌برد)
echo.

py -m PyInstaller --onefile --name shahrakh-net --noconfirm --console app.py

if %ERRORLEVEL% neq 0 (
    echo.
    echo ❌ ساخت Exe ناموفق بود. پیام خطای بالا را بررسی کنید.
    pause
    exit /b 1
)

echo.
echo ============================================================
echo ✅ ساخت کامل شد!
echo    مسیر Exe:
echo    %~dp0dist\shahrakh-net.exe
echo ============================================================
echo.
start "" "%~dp0dist\shahrakh-net.exe"
pause
