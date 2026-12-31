"""تشخیص CDN / سرویس توزیع محتوا: headerها + گواهی TLS + CNAME."""

import ssl
import socket
import time
import re
from urllib.parse import urlparse

from .config import CDN_RULES, CDN_NAME_PATTERNS


def url_for(domain_or_ip):
    """ساخت URL برای هدف: http/https؛ درصورتی‌که آدرس کامل نیست، با http شروع می‌شود."""
    d = domain_or_ip.strip()
    if not d:
        return None
    if not d.startswith(("http://", "https://")):
        d = "http://" + d
    return d


def fetch_url(url, timeout=8.0, max_redirects=4):
    """ارسال درخواست HTTP/HTT}S به یک هدف و خواندن پاسخ.

    برمی‌گرداند dict (status, final_url, headers, latency_ms, title, error).
    """
    from urllib.request import urlopen, Request
    from urllib.error import URLError, HTTPError

    out = {"status": None, "final_url": None, "headers": {}, "latency_ms": None,
           "title": None, "error": None}
    current = url
    t0 = time.perf_counter()
    try:
        for _ in range(max_redirects + 1):
            req = Request(current, headers={"User-Agent": "ShahrakhNet-Scanner/1.0 (+https://example.invalid)"})
            try:
                with urlopen(req, timeout=timeout) as resp:
                    headers = dict(resp.headers.items())
                    status = resp.getcode()
                    final_url = resp.url
                    body = resp.read(16384)
                    title = _extract_title(body)
                    out.update(status=status, final_url=final_url, headers=headers,
                               title=title, latency_ms=int((time.perf_counter() - t0) * 1000))
                    return out
            except HTTPError as e:
                # ۴xx/۵xx: استیتس را ثبت می‌کنیم و نتیجه را به‌عنوان «رسیدگی‌شده» بدانیم
                headers = dict(e.headers.items()) if e.headers else {}
                out.update(status=e.code, final_url=current, headers=headers,
                           latency_ms=int((time.perf_counter() - t0) * 1000))
                return out
            except URLError as e:
                out["error"] = f" درخواست رد شد: {e.reason}"
                return out
            # جهت فهمیدن URL نهایی:
            if headers and "location" in {h.lower(): v for h, v in headers.items()}:
                new_url = _normalize_location(headers, current)
                if new_url and new_url != current:
                    current = new_url
                    continue
            break
        out["latency_ms"] = int((time.perf_counter() - t0) * 1000)
        return out
    except Exception as e:
        out["error"] = f" خطا در دریافت URL: {e}"
        return out


def _normalize_location(headers, current):
    lowered = {k.lower(): v for k, v in headers.items()}
    loc = lowered.get("location")
    if not loc:
        return None
    if loc.startswith("http://") or loc.startswith("https://"):
        return loc
    base = urlparse(current)
    return f"{base.scheme}://{base.netloc}/{loc.lstrip('/')}"


def _extract_title(body):
    try:
        match = re.search(rb"<title[^>]*>(.*?)</title>", body, re.IGNORECASE | re.DOTALL)
        if match:
            return match.group(1).decode("utf-8", "ignore").strip()[:200]
    except Exception:
        pass
    return None


def tls_info(host, port=443, timeout=6.0):
    """اطلاعات گواهی TLS برای host:port (پیش از اعتماد انجام می‌شود).

    برمی‌گرداند dict: {version, cipher, subject, issuer, not_before, not_after, error}
    """
    out = {"version": None, "cipher": None, "subject": None, "issuer": None,
           "not_before": None, "not_after": None, "error": None}
    try:
        # ۱) تلاش برای بررسی درست گواهی (مطمئن‌ترین روش)
        try:
            ctx = ssl.create_default_context()
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(timeout)
                sock.connect((host, port))
                with ctx.wrap_socket(sock, server_hostname=host) as tls:
                    out["version"] = tls.version()
                    try:
                        cipher = tls.cipher()
                        if cipher:
                            out["cipher"] = cipher[0]
                    except Exception:
                        pass
                    cert = tls.getpeercert()
                    if cert:
                        out["subject"] = _dn_to_str(cert.get("subject", []))
                        out["issuer"] = _dn_to_str(cert.get("issuer", []))
                        out["not_before"] = cert.get("notBefore")
                        out["not_after"] = cert.get("notAfter")
            return out
        except ssl.SSLCertVerificationError:
            # گواهی نامعتبر/خود-امضا — اطلاعات نسخه و cipher را با CERT_NONE نشان می‌دهیم
            pass

        # ۲) fallback با CERT_NONE (برای گواهی‌های نامعتبر/خود-امضا)
        ctx2 = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx2.check_hostname = False
        ctx2.verify_mode = ssl.CERT_NONE
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect((host, port))
            with ctx2.wrap_socket(sock, server_hostname=host) as tls:
                out["version"] = tls.version()
                try:
                    cipher = tls.cipher()
                    if cipher:
                        out["cipher"] = cipher[0]
                except Exception:
                    pass
        # اطلاع‌رسانی درباره‌ی نامعتبری گواهی
        out["error"] = "پروتکل گواهی نامنوط/خود-امضا/تاریخ‌نادرست — نسخه و cipher فقط نمایش داده می‌شود"
        return out
    except Exception as e:
        out["error"] = str(e)
        return out


def _dn_to_str(dn_list):
    parts = []
    for rdn in dn_list:
        for key, value in rdn:
            parts.append(f"{key}={value}")
    return ", ".join(parts)


def detect_cdn(headers, hostname, cname=None):
    """تشخیص CDN از سرصفحات پاسخ و نام‌ها.

    برمی‌گرداند list of {cdn, evidence, confidence}.
    """
    evidence = []
    lowered = {k.lower(): v for k, v in headers.items()}
    server = (lowered.get("server") or "").lower()
    via = (lowered.get("via") or "").lower()

    # قاعدة ۱: سرصفحات
    for name, kind, key, confidence in CDN_RULES:
        if kind == "header" and key.lower() in lowered:
            evidence.append({"cdn": name, "evidence": f"سرصفحه {key}={lowered[key.lower()]}", "confidence": confidence})
        elif kind == "server" and key.lower() in server:
            evidence.append({"cdn": name, "evidence": f"سرصفحه server={server}", "confidence": confidence})
        elif kind == "via" and key.lower() in via:
            evidence.append({"cdn": name, "evidence": f"سرصفحه via={via}", "confidence": confidence})

    # قاعدة ۲: نام دامنه/CNAME
    name_to_check = [hostname]
    if cname:
        name_to_check.append(cname)
    for nm in name_to_check:
        if not nm:
            continue
        lo = nm.lower()
        for pat in CDN_NAME_PATTERNS:
            if pat in lo:
                # یافتن نام CDN
                matched = None
                for name, kind, key, confidence in CDN_RULES:
                    if pat.lower() in key.lower() or pat.lower() in name.lower():
                        matched = name
                        break
                if matched and not any(e["cdn"] == matched and "نام" in e["evidence"] for e in evidence):
                    evidence.append({"cdn": matched or "cdn", "evidence": f"نام دامنه/CNAME شامل «{pat}»: {nm}",
                                     "confidence": "weak"})
                break

    # حذف تکرار
    seen = set()
    unique = []
    for e in evidence:
        key = (e["cdn"], e["evidence"])
        if key not in seen:
            seen.add(key)
            unique.append(e)
    unique.sort(key=lambda e: 0 if e["confidence"] == "strong" else 1)
    return unique


def cdn_full_check(url, dns_data=None, timeout=10.0):
    """بررسی جامع یک هدف برای CDN + پروتکل + TLS."""
    out = {
        "url": url,
        "host": None,
        "scheme": None,
        "status": None,
        "final_url": None,
        "latency_ms": None,
        "title": None,
        "error": None,
        "headers_summary": {},
        "cdn_detections": [],
        "tls": None,
        "headers": {},
    }
    try:
        parsed = urlparse(url)
        host = parsed.hostname
        out["host"] = host
        out["scheme"] = parsed.scheme
        if not host:
            out["error"] = " آدرس نامعتبر"
            return out

        # TLS برای اهداف https/443
        if parsed.scheme == "https":
            try:
                tls = tls_info(host, parsed.port or 443, min(timeout, 8))
                tls["port"] = parsed.port or 443
                out["tls"] = tls
            except Exception:
                pass

        # دریافت صفحهٔ HTTP/HTTPS
        res = fetch_url(url, timeout=timeout)
        out["status"] = res["status"]
        out["final_url"] = res["final_url"]
        out["latency_ms"] = res["latency_ms"]
        out["title"] = res["title"]
        out["error"] = res["error"]
        out["headers"] = res["headers"] or {}

        # خلاصهٔ سرصفحات مهم
        lowered = {k.lower(): v for k, v in (res["headers"] or {}).items()}
        out["headers_summary"] = {
            "server": lowered.get("server"),
            "via": lowered.get("via"),
            "content_type": lowered.get("content-type"),
            "cache_control": lowered.get("cache-control"),
            "accept_encoding": lowered.get("accept-encoding"),
            "content_encoding": lowered.get("content-encoding"),
            "x_powered_by": lowered.get("x-powered-by"),
            "date": lowered.get("date"),
        }

        # تشخیص CDN
        cname = dns_data.get("cname") if dns_data else None
        out["cdn_detections"] = detect_cdn(res["headers"] or {}, host, cname=cname)
        return out
    except Exception as e:
        out["error"] = str(e)
        return out
