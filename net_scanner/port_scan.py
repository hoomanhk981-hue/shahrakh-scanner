"""اسکن پورت‌های باز روی یک میزبان (TCP connect + banner)."""

import socket
import time
from concurrent.futures import ThreadPoolExecutor

from .config import SERVICES, BANNER_PORTS

MAX_BANNER = 140


def is_port_open(host, port, timeout=1.2):
    """باز/بسته بودن پورت با TCP connect. برمی‌گرداند (open?, latency_ms)."""
    t0 = time.perf_counter()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect((host, port))
            return True, int((time.perf_counter() - t0) * 1000)
    except Exception:
        return False, None


def grab_banner(host, port, timeout=1.0):
    """خواندن banner سرویس (برای پورت‌های plain-text). برمی‌گرداند (banner یا None)."""
    if port not in BANNER_PORTS:
        return None
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect((host, port))
            # ابتدا سعی در خواندن banner از سرویس
            try:
                data = sock.recv(128)
                if data:
                    return data.decode("utf-8", "ignore").strip()[:MAX_BANNER]
            except Exception:
                pass
            # برخی سرویس‌ها فقط به درخواست پاسخ می‌دهند: ابتدا HELLO
            try:
                if port in (22, 80, 443, 110, 143, 587, 993, 995):
                    if port in (22,):
                        # SSH: ابتدا نیازمند Handshake — Banner از قبل آمد
                        return None
                    sock.sendall(b"HEAD / HTTP/1.0\r\nHost: h\r\n\r\n")
                    data = sock.recv(256)
                    if data:
                        return data.decode("utf-8", "ignore").strip()[:MAX_BANNER]
            except Exception:
                pass
            return None
    except Exception:
        return None


def scan_ports(host, ports, workers=12, timeout=1.0, progress=None, grab_banners=True):
    """اسکن مجموعه‌ی پورت‌ها به صورت موازی.

    برمی‌گرداند لیست dict:
      {host, port, open, service, latency_ms, banner}
    """
    if not ports:
        return []

    def _check(port):
        open_, latency = is_port_open(host, port, timeout)
        banner = None
        if open_ and grab_banners:
            banner = grab_banner(host, port, timeout)
        return {
            "host": host,
            "port": port,
            "open": open_,
            "service": SERVICES.get(port, "Unknown"),
            "latency_ms": latency,
            "banner": banner,
        }

    results = []
    with ThreadPoolExecutor(max_workers=min(workers, max(1, len(ports)))) as ex:
        futures = [ex.submit(_check, p) for p in ports]
        for i, fut in enumerate(futures):
            try:
                results.append(fut.result())
            except Exception as e:
                port = ports[i]
                results.append({"host": host, "port": port, "open": False,
                                "service": SERVICES.get(port, "Unknown"),
                                "latency_ms": None, "banner": None,
                                "error": str(e)})
            if progress:
                progress(i + 1, len(ports), ports[i])
    results.sort(key=lambda r: r["port"])
    return results
