"""تحلیل هوش مصنوعی نتایج اسکن — اختیاری، offline-safe و بدون کرش.

این ماژول هیچ‌گاه کل سیستم اسکن را نمی‌شکند: در صورت نبود توکن/قطع اینترنت،
نتیجه‌ی خالی/error برمی‌گردد و ادامهٔ اسکن ادامه می‌شود.
"""

import os
import json
import time

# مدل پیش‌فرض — بهترین مدل رایگان برای کارِ تحلیل شبکه (قوی‌ترین رایگان موجود)
DEFAULT_MODEL = "nvidia/nemotron-3-ultra-550b-a55b:free"
API_URL = "https://openrouter.ai/api/v1/chat/completions"

MAX_SUMMARY_CHARS = 6000


def _build_prompt(report):
    meta = report.get("meta") or {}
    summary = meta.get("summary") or {}
    hosts = (report.get("discovery") or {}).get("hosts") or []
    prs = report.get("port_results") or []
    dns_entries = report.get("dns") or []
    cdn_entries = report.get("cdn") or []

    up = sum(1 for h in hosts if h.get("is_up"))
    open_ports = summary.get("open_ports", 0)

    port_lines = []
    for p in prs:
        if p.get("ok"):
            services = ", ".join(
                f"{s['port']}/{s['service']}" for s in (p.get("open_services") or [])
            ) or "(پورت باز یافت نشد)"
            port_lines.append(f"  - {p['host']}: {services}")
        else:
            port_lines.append(f"  - {p['host']}: خطا {p.get('error') or '—'}")

    dns_lines = []
    for d in dns_entries:
        ips = ", ".join(d.get("ips") or []) or "—"
        dns_lines.append(f"  - {d.get('name')}: {d.get('status')} | IP={ips} | ttl={d.get('ttl')} | latency={d.get('latency_ms')}ms")

    cdn_lines = []
    for c in cdn_entries:
        detections = c.get("cdn_detections") or []
        cdn_names = ", ".join(sorted({d['cdn'] for d in detections})) or "—"
        st = c.get("status") or "—"
        cdn_lines.append(f"  - {c.get('url')}: HTTP {st} | CDN={cdn_names} | latency={c.get('latency_ms')}ms")

    errors = report.get("errors") or []
    errors_txt = "\n".join(f"  - {e}" for e in errors[:10])

    prompt = f"""تو یک تحلیلگر شبکه‌ی حرفه‌ای برای شرایط شبکه ملی ایران (NTP/Nat-e-Milli) هستی.
این گزارش یک اسکن کامل شبکه است (مثلاً برای خودآموی امنیت و وضعیت اتصال این مجموعه).
لطفاً بر اساس همین داده‌ها یک تحلیل فارسی دقیق و عملی ارائه بده:

۱) وضعیت کلی (پایه: امتیاز، تعداد میزبان‌های فعال، پورت‌های باز) — به فارسی و واضح
۲) یافته‌های کلیدی: چه چیزهایی خوب کار می‌کنند و چه چیزهایی مشکوک/نیازمند بررسی هستند
۳) توصیه‌های عملی: کاری که باید انجام شود (مثل تنظیم DNS سیستم، جایگزین کردن سرور DNS حل‌کننده‌های ملی، چک کردن پورت‌هاي حساس، تست CDN/DDNS و موارد مشابه)
۴) یک یادداشت کوتاه درباره‌ی شرایط شبکه ملی ایران که در تحلیل اثر می‌یگذارد (مثلاً قطع دسترسی برخی سرورهای عمومی، خطاهای DNS که عمداً با زمان‌انتظار امن مدیریت می‌شود)

داده‌ها:
- زمان گزارش: {meta.get('timestamp')}  ({meta.get('weekday')})
- شبکه‌ی محلی: {report.get('local_network', {}).get('subnet')} | IP دستگاه: {report.get('local_network', {}).get('local_ip')}
- کشف: {up} از {len(hosts)} میزبان فعال
- پورت‌های باز: {open_ports}
- DNS موفق: {summary.get('dns_ok')}/{summary.get('dns_total')}
- CDN‌های شناسایی‌شده: {summary.get('cdn_detected')}

پورت‌ها:
{chr(10).join(port_lines) or '  - (ندارد)'}

DNS:
{chr(10).join(dns_lines) or '  - (ندارد)'}

CDN:
{chr(10).join(cdn_lines) or '  - (ندارد)'}

خطاها:
{errors_txt or '  (ندارد)'}

فقط خروجی را به فارسی به شکل نقاط ۱-۴ بنویس. هیچ چیزی خارج از داده‌ها ننویس، هیچ URL یا سرور فرض‌شده نداشته باش، و اطلاعات محرمانه‌ی کلید وارد نشود."""

    if len(prompt) > MAX_SUMMARY_CHARS:
        prompt = prompt[:MAX_SUMMARY_CHARS] + "\n..."
    return prompt


def _request_completion(prompt, model, api_key, timeout=45.0, max_tokens=2500):
    """ارسال تقاضای Chat Completion به OpenRouter. برمی‌گرداند (text, status_code, error)."""
    import urllib.request
    import urllib.error

    payload = {
        "model": model,
        "messages": [
            {
                "role": "system",
                "content": "You are a competent senior network engineer and security analyst. Answer in Persian (Farsi). Be precise, actionable, and honest about uncertainty. Never invent facts.",
            },
            {"role": "user", "content": prompt},
        ],
        "max_tokens": max_tokens,
        "temperature": 0.4,
    }
    data = json.dumps(payload).encode("utf-8")

    attempts = 2
    last_err = None
    for attempt in range(attempts):
        try:
            req = urllib.request.Request(
                API_URL,
                data=data,
                method="POST",
                headers={
                    "Authorization": f"Bearer {api_key}",
                    "Content-Type": "application/json",
                    "HTTP-Referer": "https://example.invalid",
                    "X-Title": "ShahrakhNet-Scanner",
                },
            )
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                body = resp.read().decode("utf-8", "ignore")
            status = resp.status
            result = json.loads(body)
            choices = result.get("choices") or []
            if not choices:
                last_err = "پاسخ AI نامعتبر (choices خالی)"
                continue
            msg = choices[0].get("message") or {}
            text = (msg.get("content") or "").strip() if isinstance(msg, dict) else ""
            # برخی پاسخ‌ها از reasoning/content جدا دارند؛ content می‌تواند list باشد
            if isinstance(text, list):
                text = "".join(p.get("text", "") for p in text if isinstance(p, dict))
            if not text:
                last_err = "پاسخ AI بدون محتوا بود"
                continue
            return text, status, None
        except urllib.error.HTTPError as e:
            try:
                body = e.read().decode("utf-8", "ignore")
                last_err = f"HTTP {e.code}: {body[:300]}"
            except Exception:
                last_err = f"HTTP {e.code}"
        except Exception as e:
            last_err = str(e)
        time.sleep(0.6)

    return None, None, last_err or "خطای ناشناخته در ارتباط با هوش مصنوعی"


def analyze(report, config=None):
    """اجرای تحلیل هوش مصنوعی برای گزارش. برمی‌گرداند dict بدون خطای کرش.

    کلیدها:
      enabled, model, status, analysis, error, tokens_used, latency_ms
    """
    config = config or {}
    model = config.get("ai_model") or DEFAULT_MODEL
    api_key = os.environ.get("OPENROUTER_API_KEY") or config.get("ai_token") or ""

    out = {
        "enabled": False,
        "model": model,
        "status": "disabled",
        "analysis": None,
        "error": None,
        "latency_ms": None,
    }

    if not config.get("ai_enabled"):
        return out

    out["enabled"] = True

    if not api_key:
        out["status"] = "unavailable"
        out["error"] = "OPENROUTER_API_KEY در محیط تنظیم نشده است"
        return out

    prompt = _build_prompt(report)

    t0 = time.perf_counter()
    text, status, err = _request_completion(
        prompt, model, api_key,
        timeout=config.get("ai_timeout", 45.0),
        max_tokens=config.get("ai_max_tokens", 2500),
    )
    latency = int((time.perf_counter() - t0) * 1000)
    out["latency_ms"] = latency

    if text:
        out["status"] = "ok"
        out["analysis"] = text
    else:
        out["status"] = "unavailable"
        out["error"] = err or "تحلیل هوش مصنوعی در دسترس نبود"
    return out
