"""ساخت گزارش نهایی به‌صورت HTML (خود-contained) ، JSON و TXT."""

import json
import datetime
from html import escape

NOW_FA = None  # set in build_html header

SCORE_GREEN = "#22c55e"
SCORE_AMBER = "#eab308"
SCORE_RED = "#ef4444"


def _fmt_latency(ms):
    if ms is None:
        return "—"
    if ms >= 1000:
        return f"{ms/1000:.2f} ثانیه"
    return f"{ms} ms"


def compute_score(data):
    scored = []
    total_weight = 0
    # کشف محلی
    disc = data.get("discovery") or {}
    hosts = disc.get("hosts") or []
    if hosts:
        up = sum(1 for h in hosts if h.get("is_up"))
        scored.append(40 * up / max(len(hosts), 1))
        total_weight += 40
    # اسکن پورت
    prs = data.get("port_results") or []
    if prs:
        total_open = sum(p.get("open_count", 0) for p in prs)
        reachable = sum(1 for p in prs if p.get("reachable"))
        scored.append(20 * (reachable / max(len(prs), 1)))
        scored.append((min(total_open, 20) / 20) * 10)
        total_weight += 30
    # DNS
    dns = data.get("dns") or []
    if dns:
        ok = sum(1 for d in dns if d.get("status") == "ok")
        scored.append(20 * ok / max(len(dns), 1))
        total_weight += 20
    # CDN
    cdn = data.get("cdn") or []
    if cdn:
        ok = sum(1 for c in cdn if c.get("cdn_detections"))
        scored.append(10 * ok / max(len(cdn), 1))
        total_weight += 10
    total = sum(scored)
    if total_weight > 0:
        total = round(100 * total / total_weight)
    return max(0, min(100, total))


def status_of(score):
    if score >= 75:
        return "پایدار", SCORE_GREEN
    if score >= 45:
        return "نیاز به بررسی", SCORE_AMBER
    return "مشکل در شبکه", SCORE_RED


def build_json(data):
    return json.dumps(data, ensure_ascii=False, indent=2, default=str)


def build_txt(data):
    L = []
    meta = data.get("meta") or {}
    summary = meta.get("summary") or {}
    L.append("=" * 60)
    L.append("  شبکه‌سنج — گزارش شبکه")
    L.append("=" * 60)
    L.append(f"تاریخ: {meta.get('timestamp')}   |   هفته: {meta.get('weekday', '—')}")
    L.append(f"وضعیت کلی: {summary.get('status', '—')}   |   نمره: {summary.get('score', '—')}/100")
    L.append(f"تحلیل‌شده: {summary.get('total_hosts', 0)} میزبان — اجرا: {summary.get('hosts_up', 0)}")
    L.append(f"پورت‌های باز: {summary.get('open_ports', 0)}   |   DNS: {summary.get('dns_ok', 0)}/{summary.get('dns_total', 0)}")
    L.append("")
    L.append("— بخش ۱: شبکه محلی —")
    for h in (data.get("discovery") or {}).get("hosts", [])[:60]:
        mark = "🟢" if h.get("is_up") else "🔴"
        _status = "✅ فعال" if h.get("is_up") else "❌ غیرفعال"
        L.append(f"  {mark} {h['host']:<20} {_status}  "
                 f"({h.get('method') or '—'}, {_fmt_latency(h.get('latency_ms'))})")

    L.append("")
    L.append("— بخش ۲: اسکن پورت —")
    for p in data.get("port_results") or []:
        L.append(f"  میزبان: {p['host']}")
        if not p.get("ok"):
            L.append(f"    خطا: {p.get('error') or 'ندارد'}")
        for svc in p.get("open_services") or []:
            banner = f"  | {svc['banner']}" if svc.get("banner") else ""
            L.append(f"    ✅ {svc['port']:<5} {svc['service']:<14} {_fmt_latency(svc.get('latency_ms'))}{banner}")
        if not p.get("open_services"):
            L.append("    (پورت باز یافت نشد)")

    L.append("")
    L.append("— بخش ۳: DNS —")
    for d in data.get("dns") or []:
        st = "✅" if d.get("status") == "ok" else "❌"
        L.append(f"  {st} {d['name']}")
        L.append(f"    آی‌پی: {', '.join(d.get('ips') or []) or '—'}")
        if d.get("cname"):
            L.append(f"    CNAME → {d['cname']}")
        L.append(f"    تأخیر: {_fmt_latency(d.get('latency_ms'))}   TTL: {d.get('ttl') or '—'}")

    L.append("")
    L.append("— بخش ۴: CDN و اتصال —")
    for c in data.get("cdn") or []:
        st = "✅" if c.get("status") else "❌"
        L.append(f"  {st} {c.get('url')}  →  وضعیت: {c.get('status') or 'نبود'}")
        if c.get("latency_ms") is not None:
            L.append(f"    تأخیر: {_fmt_latency(c['latency_ms'])}")
        if c.get("title"):
            L.append(f"    عنوان: {c['title']}")
        if c.get("cdn_detections"):
            for cd in c["cdn_detections"]:
                L.append(f"    🌐 CDN: {cd['cdn']} ({cd['evidence']}) — {cd['confidence']}")
        if c.get("tls") and not c["tls"].get("error"):
            L.append(f"    TLS: {c['tls'].get('version')} | cipher: {c['tls'].get('cipher')}")
        if c.get("error"):
            L.append(f"    خطا: {c['error']}")

    ai = data.get("ai_analysis")
    if isinstance(ai, dict) and ai.get("enabled") and ai.get("status") == "ok" and ai.get("analysis"):
        L.append("")
        L.append("— بخش ۵: تحلیل هوش مصنوعی —")
        L.append(f"  مدل: {ai.get('model')}")
        L.append(f"  زمان پاسخ: {ai.get('latency_ms')} ms")
        L.append("")
        for line in str(ai.get("analysis", "")).splitlines():
            L.append(f"  {line}")

    if data.get("errors"):
        L.append("")
        L.append("— خطاها و هشدارها —")
        for e in data["errors"]:
            L.append(f"  ⚠️ {e}")

    L.append("")
    L.append("=" * 60)
    L.append("این گزارش صرفاً برای شبکه‌ها و اهدافی است که از قبل مجوز دارید.")
    L.append("=" * 60)
    return "\n".join(L)


# ---------- HTML ----------

def _score_ring(score, size=120, stroke=12):
    color = SCORE_GREEN if score >= 75 else (SCORE_AMBER if score >= 45 else SCORE_RED)
    r = (size - stroke) / 2
    c = 2 * 3.14159 * r
    dash = c * (score / 100)
    return f"""
    <svg width="{size}" height="{size}" viewBox="0 0 {size} {size}" xmlns="http://www.w3.org/2000/svg">
      <circle cx="{size/2}" cy="{size/2}" r="{r}" stroke="#2a2f3a" stroke-width="{stroke}" fill="none"/>
      <circle cx="{size/2}" cy="{size/2}" r="{r}" stroke="{color}" stroke-width="{stroke}"
              fill="none" stroke-linecap="round"
              stroke-dasharray="{dash:.1f} {c - dash:.1f}"
              transform="rotate(-90 {size/2} {size/2})"/>
      <text x="{size/2}" y="{size/2 + 3}" text-anchor="middle" dominant-baseline="middle"
            fill="#f4f6fa" font-size="{int(size*0.32)}" font-weight="700" font-family="Tahoma">{score}</text>
    </svg>"""


def build_html(data):
    meta = data.get("meta") or {}
    summary = meta.get("summary") or {}
    local = data.get("local_network") or {}
    score = summary.get("score", 0)
    status_text, status_color = status_of(score)
    now_str_ = meta.get("timestamp", "—")

    rows_local = "".join(
        f"<tr><td class='ip'>{escape(h.get('host',''))}</td>"
        f"<td>{'🟢 فعال' if h.get('is_up') else '🔴 غیرفعال'}</td>"
        f"<td>{escape(str(h.get('method') or '—'))}</td>"
        f"<td class='num'>{_fmt_latency(h.get('latency_ms'))}</td></tr>"
        for h in (data.get("discovery") or {}).get("hosts", [])
    ) or "<tr><td colspan='4' class='muted'>هیچ میزبان محلی کشف نشد</td></tr>"

    rows_ports = ""
    for p in data.get("port_results") or []:
        if not p.get("ok"):
            rows_ports += f"<tr><td class='ip'>{escape(p['host'])}</td><td colspan='4' class='bad'>خطا: {escape(p.get('error') or '—')}</td></tr>"
            continue
        services = p.get("open_services") or []
        if not services:
            rows_ports += f"<tr><td class='ip'>{escape(p['host'])}</td><td colspan='4' class='muted'>پورت باز یافت نشد</td></tr>"
            continue
        for i, s in enumerate(services):
            banner = escape(s['banner'][:120]) if s.get("banner") else ""
            first = i == 0
            rows_ports += (
                f"<tr><td class='ip'>{escape(p['host']) if first else ''}</td>"
                f"<td class='num'>{s['port']}</td>"
                f"<td>{escape(s['service'])}</td>"
                f"<td class='banner'>{banner}</td>"
                f"<td class='num'>{_fmt_latency(s.get('latency_ms'))}</td></tr>"
            )
    rows_ports = rows_ports or "<tr><td colspan='5' class='muted'>اسکن پورت اجرا نشد</td></tr>"

    rows_dns = "".join(
        f"<tr><td class='ip'>{escape(d['name'])}</td>"
        f"<td>{'✅' if d.get('status')=='ok' else '❌'} {escape(d.get('status') or '—')}</td>"
        f"<td class='ip'>{escape(', '.join(d.get('ips') or []) or '—')}</td>"
        f"<td class='num'>{_fmt_latency(d.get('latency_ms'))}</td>"
        f"<td class='num'>{escape(str(d.get('ttl') or '—'))}</td></tr>"
        for d in data.get("dns") or []
    ) or "<tr><td colspan='5' class='muted'>DNS اجرا نشد</td></tr>"

    rows_cdn = ""
    for c in data.get("cdn") or []:
        cdn_str = ""
        detections = c.get("cdn_detections") or []
        if detections:
            parts = [f"<span class='chip {'chip-strong' if cd['confidence']=='strong' else 'chip-weak'}'>{escape(cd['cdn'])}</span>" for cd in detections[:4]]
            cdn_str = " ".join(parts)
        else:
            cdn_str = "<span class='chip chip-none'>شناسایی نشد</span>"
        tls = c.get("tls") or {}
        tls_str = ""
        if tls and not tls.get("error"):
            tls_str = f"TLS: {escape(str(tls.get('version') or '—'))} | {escape(str(tls.get('cipher') or ''))}"
        err = f" خطا: {escape(c['error'])}" if c.get("error") else ""
        rows_cdn += (
            f"<tr><td class='ip'>{escape(c.get('url') or '')}</td>"
            f"<td>{'✅' if c.get('status') else '❌'} {c.get('status') or '—'}</td>"
            f"<td class='num'>{_fmt_latency(c.get('latency_ms'))}</td>"
            f"<td>{cdn_str}</td>"
            f"<td class='banner'>{tls_str}{err}</td></tr>"
        )
    rows_cdn = rows_cdn or "<tr><td colspan='5' class='muted'>بررسی CDN اجرا نشد</td></tr>"

    err_html = ""
    if data.get("errors"):
        items = "".join(f"<li>{escape(str(e))}</li>" for e in data["errors"])
        err_html = f"<div class='errors'><h3>خطاها و هشدارها</h3><ul>{items}</ul></div>"

    ai = data.get("ai_analysis")
    ai_html = ""
    if isinstance(ai, dict) and ai.get("enabled"):
        ai_status = ai.get("status")
        ai_model = escape(str(ai.get("model") or "—"))
        ai_latency = ai.get("latency_ms")
        if ai_status == "ok" and ai.get("analysis"):
            ai_html = (
                "<section class='card ai-card'>"
                "<h2>۵ — تحلیل هوش مصنوعی <span class='tag'>"
                + ai_model
                + "</span></h2>"
                "<div class='ai-status ai-ok'>وضعیت: پاسخ موفق"
                + (f" — {ai_latency} ms" if ai_latency is not None else "")
                + "</div>"
                "<div class='ai-body'>" + escape(str(ai.get("analysis") or "")).replace("\n", "<br>") + "</div>"
                "</section>"
            )
        else:
            ai_html = (
                "<section class='card ai-card'>"
                "<h2>۵ — تحلیل هوش مصنوعی <span class='tag'>"
                + ai_model
                + "</span></h2>"
                "<div class='ai-status ai-fail'>وضعیت: در دسترس نبود — "
                + escape(str(ai.get("error") or ""))
                + "</div>"
                "<div class='ai-body muted'>برای فعال/تنظیم پیشرفته، به README.md مراجعه کنید.</div>"
                "</section>"
            )

    total_hosts = summary.get("total_hosts", 0)
    hosts_up = summary.get("hosts_up", 0)
    dns_ok = summary.get("dns_ok", 0)
    dns_total = summary.get("dns_total", 0)

    return f"""<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>شبکه‌سنج — گزارش شبکه</title>
<style>
  :root{{
    --bg:#0b0f16; --panel:#131a24; --panel2:#18202d; --border:#243047;
    --text:#e8ecf4; --muted:#8c97ab; --accent:#4f8cff; --accent2:#6ee7b7;
  }}
  *{{box-sizing:border-box}}
  body{{margin:0;background:radial-gradient(1200px 800px at 80% -10%,#17202f 0%,var(--bg) 60%);color:var(--text);
     font-family:Tahoma,'Segoe UI',sans-serif;line-height:1.8}}
  .wrap{{max-width:1120px;margin:0 auto;padding:28px 20px 60px}}
  header.top{{display:flex;justify-content:space-between;align-items:center;gap:16px;margin-bottom:26px}}
  .brand{{display:flex;align-items:center;gap:12px}}
  .brand svg{{flex:none}}
  .brand .name{{font-size:26px;font-weight:800;letter-spacing:-.5px}}
  .brand .sub{{color:var(--muted);font-size:13px}}
  .stamp{{color:var(--muted);font-size:13px;text-align:left}}
  .hero{{display:grid;grid-template-columns:auto 1fr;gap:22px;align-items:center;
     background:linear-gradient(135deg,#17202e,#131a24);border:1px solid var(--border);
     border-radius:18px;padding:20px 24px;margin-bottom:22px}}
  .hero .left{{display:flex;gap:18px;align-items:center}}
  .hero h1{{font-size:26px;margin:0 0 4px}}
  .badge{{display:inline-block;padding:6px 14px;border-radius:999px;background:{status_color}22;
     color:{status_color};border:1px solid {status_color}55;font-weight:700;font-size:14px}}
  .meta-row{{display:flex;flex-wrap:wrap;gap:10px;margin-top:6px;color:var(--muted);font-size:13px}}
  .meta-row span b{{color:var(--text)}}
  .grid{{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:18px 0}}
  .grid .card{{background:var(--panel);border:1px solid var(--border);border-radius:14px;padding:14px 16px;text-align:center}}
  .grid .card .num{{font-size:24px;font-weight:800;color:var(--accent2)}}
  .grid .card .lbl{{color:var(--muted);font-size:12px;margin-top:4px}}
  section.card{{background:var(--panel);border:1px solid var(--border);border-radius:16px;padding:18px 20px;margin:20px 0}}
  section.card h2{{font-size:18px;margin:0 0 14px;display:flex;align-items:center;gap:10px;border-bottom:1px solid var(--border);padding-bottom:12px}}
  section.card h2 .tag{{margin-right:auto;color:var(--muted);font-size:12px}}
  table{{width:100%;border-collapse:collapse;font-size:13px}}
  th,td{{text-align:right;padding:8px 10px;border-bottom:1px solid #1d2636}}
  th{{color:var(--muted);font-size:12px;font-weight:700;letter-spacing:.3px}}
  tr:last-child td{{border-bottom:none}}
  td.ip{{font-family:Consolas,monospace;direction:ltr;font-size:12.5px;color:#cdd6e4}}
  td.num{{font-family:Consolas,monospace;color:#b7bfd0;font-size:12px;white-space:nowrap}}
  td.banner{{color:#9fb0cc;font-size:12px;direction:ltr;text-align:left;max-width:320px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}}
  td.bad{{color:#fca5a5}}
  .muted{{color:var(--muted)}}
  .chip{{display:inline-block;padding:2px 10px;border-radius:999px;font-size:11px;font-weight:700;margin:2px 2px 0 0;border:1px solid}}
  .chip-strong{{background:#1f6f4333;color:#5ee89a;border-color:#2f8a53}}
  .chip-weak{{background:#5b4a1f33;color:#f5d86a;border-color:#8a7433}}
  .chip-none{{background:#29314233;color:#8c97ab;border-color:#3a4560}}
  .errors{{background:#1f1520;border:1px solid #663;border-radius:14px;padding:12px 18px;margin-top:18px}}
  .errors h3{{margin:0 0 6px;color:#fca5a5}}
  .errors li{{margin:6px 0;color:#e4b3b3;font-size:13px}}
  footer{{text-align:center;color:#5b657a;font-size:12px;margin-top:34px;border-top:1px solid var(--border);padding-top:16px}}
  .ai-card{{border-color:#4f8cff55}}
  .ai-status{{padding:6px 12px;border-radius:8px;font-size:12px;font-weight:700;display:inline-block;margin:10px 0}}
  .ai-ok{{background:#16a34a33;color:#4ade80;border:1px solid #22c55e55}}
  .ai-fail{{background:#b4530955;color:#fbbf24;border:1px solid #d9770633}}
  .ai-body{{white-space:pre-wrap;font-size:13px;color:#d7dfef;line-height:1.9;padding:12px 14px;background:#0f1520;border-radius:10px;border:1px solid #1f2937}}
  @media(max-width:800px){{.grid{{grid-template-columns:repeat(2,1fr)}}.hero{{grid-template-columns:1fr;text-align:center}}.hero .left{{justify-content:center}}}}
</style>
</head>
<body>
<div class="wrap">
  <header class="top">
    <div class="brand">
      <svg width="44" height="44" viewBox="0 0 44 44" fill="none">
        <circle cx="22" cy="22" r="18" stroke="#4f8cff" stroke-width="2.4"/>
        <circle cx="22" cy="22" r="4.5" fill="#6ee7b7"/>
        <path d="M22 10v7.5M22 26.5V34M10 22h7.5M26.5 22H34M14 14l5.3 5.3M24.7 24.7L30 30M30 14l-5.3 5.3M19.3 24.7L14 30" stroke="#4f8cff" stroke-width="2.2" stroke-linecap="round"/>
        <circle cx="22" cy="9" r="3" fill="#4f8cff"/><circle cx="22" cy="35" r="3" fill="#4f8cff"/>
        <circle cx="9" cy="22" r="3" fill="#4f8cff"/><circle cx="35" cy="22" r="3" fill="#4f8cff"/>
      </svg>
      <div><div class="name">شبکه‌سنج</div><div class="sub">اسکنر شبکه جامع ایران — مخصوص شبکه ملی</div></div>
    </div>
    <div class="stamp">{escape(now_str_)}<br>{escape(meta.get('weekday',''))}</div>
  </header>

  <div class="hero">
    <div class="left">
      {_score_ring(score)}
      <div>
        <h1><span class="badge">{escape(status_text)}</span></h1>
        <div class="meta-row">
          <span><b>{escape(local.get('subnet') or '—')}</b> — شبکه محلی</span>
          <span><b>{escape(local.get('local_ip') or '—')}</b> — آی‌پی دستگاه</span>
        </div>
      </div>
    </div>
  </div>

  <div class="grid">
    <div class="card"><div class="num">{hosts_up}/{total_hosts}</div><div class="lbl">میزبان فعال (محلی)</div></div>
    <div class="card"><div class="num">{summary.get('open_ports', 0)}</div><div class="lbl">پورت باز</div></div>
    <div class="card"><div class="num">{dns_ok}/{dns_total}</div><div class="lbl">DNS موفق</div></div>
    <div class="card"><div class="num">{summary.get('cdn_detected', 0)}</div><div class="lbl">CDN شناسایی‌شده</div></div>
  </div>

  <section class="card">
    <h2>۱ — شبکه محلی <span class="tag">کشف و وضعیت</span></h2>
    <table>
      <thead><tr><th>آی‌پی</th><th>وضعیت</th><th>روش</th><th>تأخیر</th></tr></thead>
      <tbody>{rows_local}</tbody>
    </table>
  </section>

  <section class="card">
    <h2>۲ — اسکن پورت <span class="tag">پورت‌های باز + سرویس‌ها</span></h2>
    <table>
      <thead><tr><th>میزبان</th><th>پورت</th><th>سرویس</th><th>Banner</th><th>تأخیر</th></tr></thead>
      <tbody>{rows_ports}</tbody>
    </table>
  </section>

  <section class="card">
    <h2>۳ — DNS <span class="tag">حل نام + CNAME + سرورها</span></h2>
    <table>
      <thead><tr><th>دامنه</th><th>وضعیت</th><th>آی‌پی</th><th>تأخیر</th><th>TTL</th></tr></thead>
      <tbody>{rows_dns}</tbody>
    </table>
  </section>

  <section class="card">
    <h2>۴ — CDN و اتصال <span class="tag">CDN — پروتکل — گواهی TLS</span></h2>
    <table>
      <thead><tr><th>آدرس</th><th>وضعیت</th><th>تأخیر</th><th>CDN</th><th>TLS/خطا</th></tr></thead>
      <tbody>{rows_cdn}</tbody>
    </table>
  </section>

  {ai_html}

  {err_html}

  <footer>
    <div>شبکه‌سنج v{escape(data.get('meta').get('version') or '—')} — ساخت‌شده با Python — بدون اتکاء خارجی</div>
    <div>این اسکن صرفاً برای شبکه‌ها و اهدافی است که مجوز دارید انجام می‌شود.</div>
  </footer>
</div>
</body>
</html>"""


def write_reports(data, outdir, basename=None):
    import os
    import datetime

    os.makedirs(outdir, exist_ok=True)
    if not basename:
        basename = "netscan_" + datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    html_path = os.path.join(outdir, basename + ".html")
    json_path = os.path.join(outdir, basename + ".json")
    txt_path = os.path.join(outdir, basename + ".txt")
    with open(html_path, "w", encoding="utf-8") as f:
        f.write(build_html(data))
    with open(json_path, "w", encoding="utf-8") as f:
        f.write(build_json(data))
    with open(txt_path, "w", encoding="utf-8") as f:
        f.write(build_txt(data))
    return {"html": html_path, "json": json_path, "txt": txt_path}
