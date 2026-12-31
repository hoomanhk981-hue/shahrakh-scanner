"""نقطه ورودی شبکه‌سنج (برای PyInstaller و اجرای مستقیم)."""
import sys
from net_scanner.app import app_main

if __name__ == "__main__":
    sys.exit(app_main())
