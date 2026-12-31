"""ابزارهای کمکی: تاریخ، شبکه محلی، تشخیص آدرس."""

import ipaddress
import socket
import sys
import datetime

WEEKDAYS_FA = ["شنبه", "یکشنبه", "دوشنبه", "سه‌شنبه", "چهارشنبه", "پنجشنبه", "جمعه"]


def now_str():
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def file_stamp():
    return datetime.datetime.now().strftime("%Y%m%d_%H%M%S")


def weekday_fa():
    return WEEKDAYS_FA[datetime.date.today().weekday()]


def now_fa():
    dt = datetime.datetime.now()
    wd = WEEKDAYS_FA[dt.weekday()]
    return f"{dt.strftime('%Y-%m-%d')} ({wd}) — {dt.strftime('%H:%M:%S')}"


def is_private_ip(ip_str):
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False
    if addr.version == 4:
        return bool(addr.is_loopback or addr.is_private or addr.is_link_local or addr.is_reserved)
    # IPv6: private/local/link-local → نزدیک
    return bool(addr.is_loopback or addr.is_private or addr.is_link_local)


def local_ip():
    """IP محلی دستگاه (بدون ارسال ترافیک واقعی)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
    except Exception:
        try:
            return socket.gethostbyname(socket.gethostname())
        except Exception:
            return None


def subnet_prefix(ip_str, bits=24):
    """پیشوند /24 برای یک IP محلی."""
    try:
        net = ipaddress.IPv4Network(f"{ip_str}/{bits}", strict=False)
        return str(net)
    except Exception:
        return None


def host_in_subnet(ip_str, subnet_str):
    try:
        net = ipaddress.IPv4Network(subnet_str, strict=False)
        return ipaddress.ip_address(ip_str) in net
    except Exception:
        return False


def is_valid_ipv4(ip_str):
    try:
        ipaddress.IPv4Address(ip_str.strip())
        return True
    except Exception:
        return False


def is_valid_hostname(name):
    name = name.strip()
    if len(name) < 1 or len(name) > 253:
        return False
    try:
        socket.getaddrinfo(name, None)
        return True
    except Exception:
        # hostname های بدون دات مثل "localhost" هم نامعتبر نیستند
        return name.isalnum() or "." in name or "-" in name


def reconfigure_stdio():
    """خروج UTF-8 در کنسول ویندوز (برای نمایش فارسی)."""
    if sys.platform == "win32":
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
            sys.stderr.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


def list_host_from_text(text):
    """تفکیک لیست IP/دامنه از متن ورودی (هر خط یا ویرگوممیز)."""
    parts = []
    for raw in text.replace(";", ",").replace("\n", ",").split(","):
        raw = raw.strip()
        if not raw:
            continue
        parts.append(raw)
    # حذف تکراری
    seen = set()
    out = []
    for item in parts:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out
