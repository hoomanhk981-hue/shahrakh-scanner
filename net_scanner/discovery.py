"""کشف میزبان‌ها: پینگ + پروب TCP در شبکه‌ی محلی."""

import ipaddress
import platform
import socket
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

from .config import COMMON_DISCOVERY_PORTS


def ping_host(ip, timeout=1.5):
    """پینگ یک میزبان (از طریق دستور ping سیستم).

    برمی‌گرداند (است؟, ms_latency یا None).
    """
    t0 = time.perf_counter()
    try:
        if platform.system().lower().startswith("win"):
            # Windows: ping -n 1 -w <ms>
            cmd = ["ping", "-n", "1", "-w", str(int(timeout * 1000)), ip]
        else:
            # Linux/macOS
            cmd = ["ping", "-c", "1", "-W", "1", ip]
        r = subprocess.run(cmd, capture_output=True, timeout=timeout + 1.0)
        latency = int((time.perf_counter() - t0) * 1000)
        return r.returncode == 0, latency if r.returncode == 0 else None
    except Exception:
        return False, None


def tcp_quick_probe(host, ports=None, timeout=0.8):
    """پروب TCP سریع روی بازه‌ی چند پورت.

    برمی‌گرداند dict: {host, reachable, open_ports, latency_ms}
    """
    ports = ports or COMMON_DISCOVERY_PORTS
    open_ports = []
    t0 = time.perf_counter()
    for p in ports:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(timeout)
                sock.connect((host, p))
                open_ports.append(p)
        except Exception:
            continue
    latency = int((time.perf_counter() - t0) * 1000)
    return {"host": host, "reachable": bool(open_ports), "open_ports": open_ports,
            "latency_ms": latency}


def discover(subnet_str, workers=48, timeout=1.2, max_hosts=512, progress=None):
    """کشف میزبان‌ها در یک شبکه‌ی ساب‌نت.

    الگوریتم: پینگ (تشخیص سریع) + پروب TCP پورت‌های پرکاربرد جهت تعیین باز بودن سرویس.
    هرگز کرش نمی‌کند؛ خطا را برمی‌گرداند.
    """
    results = []
    try:
        net = ipaddress.IPv4Network(subnet_str, strict=False)
        hosts = [str(h) for h in net.hosts()]
    except Exception as e:
        return {"error": f" شبکه نامعتبر: {e}", "hosts": []}

    if len(hosts) > max_hosts:
        hosts = hosts[:max_hosts]
        note = f" فقط {max_hosts} میزبان اول اسکن شد (به دلیل محدودیت اسکن)"
    else:
        note = None

    total = len(hosts)
    done = 0

    def _check(host):
        alive, ping_ms = ping_host(host, timeout)
        method = "ping" if alive else None
        latency = ping_ms
        if not alive:
            # پروب TCP به‌عنوان بازگشت
            res = tcp_quick_probe(host, timeout=0.8)
            if res["reachable"]:
                alive = True
                method = "tcp"
                latency = res["latency_ms"]
        return {
            "host": host,
            "is_up": alive,
            "latency_ms": latency,
            "method": method,
        }

    with ThreadPoolExecutor(max_workers=workers) as ex:
        futures = {ex.submit(_check, h): h for h in hosts}
        for fut in as_completed(futures):
            h = futures[fut]
            try:
                results.append(fut.result())
            except Exception as e:
                results.append({"host": h, "is_up": False, "latency_ms": None,
                                "method": None, "error": str(e)})
            done += 1
            if progress:
                progress(done, total, h)

    results.sort(key=lambda r: ipaddress.IPv4Address(r["host"]))
    return {"error": None, "hosts": results, "note": note,
            "total": total}
