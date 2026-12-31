"""هماهنگ‌سازی مراحل اسکن (کشف / پورت / DNS / CDN) و جمع‌آوری گزارش."""

import time
import datetime
import socket
import ipaddress
from urllib.parse import urlparse as _urlparse

from . import __version__, APP_NAME
from .config import QUICK_PORTS, FULL_PORTS
from .utils import (is_private_ip, local_ip, subnet_prefix, weekday_fa, now_str,
                    is_valid_ipv4)
from .discovery import discover
from .port_scan import scan_ports
from .dns_utils import resolve
from .cdn_detect import cdn_full_check
from .report import compute_score, status_of


class ScanCancelled(Exception):
    """توقف اسکن توسط کاربر."""
    pass


def _default_subnet():
    ip = local_ip()
    if not ip or not is_valid_ipv4(ip):
        return None
    try:
        addr = ipaddress.ip_address(ip)
        if not addr.is_private or addr.is_link_local:
            return None  # link-local (مانند 169.254.x) → کشف محلی پیشنهاد نمی‌شود
        return subnet_prefix(ip, 24)
    except Exception:
        return None


def _is_hostname_target(t):
    return not is_valid_ipv4(t)


def _is_external(target):
    t = target.strip()
    if not t:
        return False
    if is_valid_ipv4(t):
        return not is_private_ip(t)
    if t.lower() == "localhost" or t.lower().endswith(".local"):
        return False
    try:
        ip = socket.getaddrinfo(t, None)[0][4][0]
        return not is_private_ip(ip)
    except Exception:
        return True  # ناشناخته → نیاز به تأیید مجوز


def _normalize_target(t):
    return t.strip().rstrip("/")


def _all_urls(host, domains):
    urls = []
    for h in host:
        h = _normalize_target(h)
        if not h:
            continue
        if h.startswith(("http://", "https://")):
            urls.append(h)
        elif _is_hostname_target(h):
            urls.append("https://" + h)
        else:
            urls.append("http://" + h)
    for d in domains:
        d = _normalize_target(d)
        if not d:
            continue
        if d.startswith(("http://", "https://")):
            urls.append(d)
        else:
            urls.append("https://" + d)
    seen = set()
    out = []
    for u in urls:
        key = u.lower().rstrip("/")
        if key not in seen:
            seen.add(key)
            out.append(u)
    return out


def _check_cancel(config):
    evt = config.get("cancel_event")
    if evt is not None and getattr(evt, "is_set", lambda: False)():
        raise ScanCancelled()


def external_targets(config):
    """استخراج اهداف خارجی (ناشناخته/دارای اجازه از کاربر لازم است)."""
    targets = []
    for h in (config.get("hosts") or []):
        h = _normalize_target(h)
        if h and _is_external(h):
            targets.append(h)
    for d in (config.get("domains") or []):
        d = _normalize_target(d)
        if d and _is_external(d):
            targets.append(d)
    return targets


def _finalize_report(config, local_info, discovery_result, port_results,
                     dns_results, cdn_results, errors, warnings, start, cancelled=False):
    total_hosts = len((discovery_result or {}).get("hosts") or [])
    hosts_up = sum(1 for h in (discovery_result or {}).get("hosts", []) if h.get("is_up"))
    open_ports = sum(p.get("open_count", 0) for p in port_results)
    dns_ok = sum(1 for d in dns_results if d.get("status") == "ok")
    cdn_detected = sum(1 for c in cdn_results if c.get("cdn_detections"))

    report = {
        "meta": {
            "app_name": APP_NAME,
            "version": __version__,
            "timestamp": now_str(),
            "weekday": weekday_fa(),
            "started_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "duration_sec": round(time.perf_counter() - start, 1),
            "mode": "local+custom" + (" — متوقف شد" if cancelled else ""),
            "summary": {
                "total_hosts": total_hosts,
                "hosts_up": hosts_up,
                "open_ports": open_ports,
                "dns_ok": dns_ok,
                "dns_total": len(dns_results),
                "cdn_detected": cdn_detected,
            },
        },
        "local_network": local_info,
        "discovery": discovery_result or {"hosts": [], "note": None, "total": 0, "error": None},
        "port_results": port_results,
        "dns": dns_results,
        "cdn": cdn_results,
        "errors": errors[:80],
        "warnings": warnings[:40],
    }
    score = compute_score(report)
    status_text, _ = status_of(score)
    report["meta"]["summary"]["score"] = score
    report["meta"]["summary"]["status"] = status_text
    report["meta"]["summary"]["score_pct"] = score
    return report


def run_scan(config, progress=None):
    """اجرای اسکن کامل. برمی‌گرداند گزارش آماده‌ی نوشتن."""
    start = time.perf_counter()
    errors = []
    warnings = [""]
    warnings = []

    local_info = {"local_ip": local_ip(), "subnet": config.get("subnet"), "gateway": None}
    if not local_info["subnet"]:
        local_info["subnet"] = _default_subnet()

    hosts = [_normalize_target(h) for h in (config.get("hosts") or []) if _normalize_target(h)]
    domains = [_normalize_target(d) for d in (config.get("domains") or []) if _normalize_target(d)]
    urls = _all_urls(hosts, domains)

    discovery_result = {"hosts": [], "note": None, "total": 0, "error": None}
    port_results = []
    dns_results = []
    cdn_results = []

    try:
        # ---------- مرحله ۱: کشف محلی ----------
        subnet = config.get("subnet")
        if subnet:
            _check_cancel(config)
            if progress:
                progress("کشف شبکه محلی", 0, 1, subnet)
            try:
                result = discover(
                    subnet,
                    workers=config.get("discovery_workers", 48),
                    timeout=1.2,
                    max_hosts=config.get("max_hosts", 512),
                    progress=lambda i, total, h: progress("کشف شبکه محلی", i, total, h) if progress else None,
                )
                if result.get("error"):
                    errors.append(f"کشف شبکه محلی: {result['error']}")
                else:
                    discovery_result = result
                    if result.get("note"):
                        warnings.append(result["note"])
            except ScanCancelled:
                raise
            except Exception as e:
                errors.append(f"کشف شبکه محلی: {e}")
        elif progress:
            progress("کشف شبکه محلی", 1, 1, "—")

        # ---------- مرحله ۲: اسکن پورت ----------
        port_targets = []
        for h in hosts:
            if is_valid_ipv4(h):
                if h not in port_targets:
                    port_targets.append(h)
            else:
                try:
                    ip = socket.getaddrinfo(h, None)[0][4][0]
                    if ip not in port_targets:
                        port_targets.append(ip)
                except Exception:
                    warnings.append(f"نام {h} قابل حل نیست (پورت‌اسکن رد شد)")
        for h in (discovery_result.get("hosts") or []):
            if len(port_targets) >= config.get("max_port_hosts", 40):
                break
            if h.get("is_up") and h["host"] not in port_targets:
                port_targets.append(h["host"])

        ports_list = config.get("ports") or (QUICK_PORTS if config.get("port_mode") == "quick" else FULL_PORTS)
        timeout = config.get("timeout", 1.0)
        workers = config.get("workers", 10)

        for host in port_targets:
            _check_cancel(config)
            if progress:
                progress("اسکن پورت", 0, len(ports_list), host)
            try:
                res = scan_ports(
                    host, ports_list,
                    workers=workers, timeout=timeout,
                    progress=lambda i, total, p: progress("اسکن پورت", i, total, host) if progress else None,
                )
                open_services = [
                    {"port": r["port"], "service": r["service"], "banner": r["banner"],
                     "latency_ms": r["latency_ms"]}
                    for r in res if r["open"]
                ]
                port_results.append({
                    "host": host,
                    "ok": True,
                    "reachable": any(r["open"] for r in res),
                    "scanned": len(res),
                    "open_count": len(open_services),
                    "closed_count": len(res) - len(open_services),
                    "open_services": open_services,
                })
            except ScanCancelled:
                raise
            except Exception as e:
                port_results.append({"host": host, "ok": False, "error": str(e),
                                     "reachable": False, "scanned": 0, "open_count": 0,
                                     "closed_count": 0, "open_services": []})
                errors.append(f"اسکن پورت {host}: {e}")

        # ---------- مرحله ۳: DNS ----------
        if not config.get("skip_dns", False):
            resolver_list = [r.strip() for r in (config.get("resolvers") or []) if r and r.strip()]
            dns_names = list(domains)
            for h in hosts:
                if _is_hostname_target(h) and h not in dns_names:
                    dns_names.append(h)
            for name in dns_names:
                _check_cancel(config)
                if progress:
                    progress("DNS", 0, 1, name)
                try:
                    d = resolve(name, resolvers=resolver_list, timeout=config.get("dns_timeout", 3.0))
                    dns_results.append(d)
                except ScanCancelled:
                    raise
                except Exception as e:
                    dns_results.append({"name": name, "status": "error", "ips": [], "ttl": None,
                                        "latency_ms": None, "cname": None, "reason": str(e),
                                        "resolver_results": []})
                    errors.append(f"DNS {name}: {e}")

        # ---------- مرحله ۴: CDN و اتصال ----------
        if config.get("cdn_enabled", True) and urls:
            for idx, url in enumerate(urls):
                _check_cancel(config)
                if progress:
                    progress("CDN/اتصال", idx + 1, len(urls), url)
                try:
                    host = _urlparse(url).hostname or ""
                    dns_match = next((d for d in dns_results if d.get("name") == host), None)
                    r = cdn_full_check(url, dns_data=dns_match, timeout=config.get("http_timeout", 12.0))
                    cdn_results.append(r)
                except ScanCancelled:
                    raise
                except Exception as e:
                    cdn_results.append({"url": url, "host": None, "scheme": None, "status": None,
                                        "final_url": None, "latency_ms": None, "title": None,
                                        "error": str(e), "headers_summary": {},
                                        "cdn_detections": [], "tls": None})
                    errors.append(f"CDN بررسی {url}: {e}")

        report = _finalize_report(config, local_info, discovery_result, port_results,
                                  dns_results, cdn_results, errors, warnings, start)
        _maybe_add_ai_analysis(report, config)
        return report

    except ScanCancelled:
        warnings.append("اسکن توسط کاربر متوقف شد.")
        report = _finalize_report(config, local_info, discovery_result, port_results,
                                  dns_results, cdn_results, errors, warnings, start, cancelled=True)
        _maybe_add_ai_analysis(report, config)
        return report


def _maybe_add_ai_analysis(report, config):
    if not config.get("ai_enabled"):
        return
    try:
        from .ai_analyze import analyze
        report["ai_analysis"] = analyze(report, config)
        if report["ai_analysis"].get("status") == "unavailable":
            err = report["ai_analysis"].get("error")
            if err:
                warnings_note = f"تحلیل هوش مصنوعی در دسترس نبود: {err}"
                report.setdefault("warnings", []).append(warnings_note)
    except Exception as e:
        report["ai_analysis"] = {"enabled": True, "model": config.get("ai_model"),
                                 "status": "error", "analysis": None,
                                 "error": str(e), "latency_ms": None}
