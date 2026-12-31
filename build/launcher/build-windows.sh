#!/bin/bash
# ساخت EXE ویندوزی واقعی از launcher — روی هر سیستم لینوکس/ویندوز قابل‌اجرا
set -e
cd "$(dirname "$0")"

if [ ! -d runtime ]; then
    mkdir -p runtime
    cp -r ../../net_scanner ./runtime/net_scanner
    cp ../../app.py ../../build_exe.bat ../../README.md ./runtime/
    if [ ! -f /tmp/py_embed.zip ]; then
        echo "دانلود Python Embeddable (3.13.13)..."
        curl -sL -o /tmp/py_embed.zip https://www.python.org/ftp/python/3.13.13/python-3.13.13-embed-amd64.zip
    fi
    python3 -c "import zipfile; zipfile.ZipFile('/tmp/py_embed.zip').extractall('runtime')"
    rm -rf runtime/net_scanner/__pycache__
fi

GOOS=windows GOARCH=amd64 go build -ldflags="-s -w" -o shahrakh-net.exe launcher.go
mkdir -p ../../dist
cp shahrakh-net.exe ../../dist/shahrakh-net.exe
echo "Exe ویندوزی ساخته شد: $(pwd)/shahrakh-net.exe"
