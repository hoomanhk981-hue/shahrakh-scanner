"""نقطه شروع شبکه‌سنج — CLI + GUI."""

import sys
import argparse
import os
import threading
import webbrowser
import time

from . import __version__, APP_NAME
from .config import QUICK_PORTS, FULL_PORTS
from .utils import reconfigure_stdio, local_ip, is_private_ip, list_host_from_text
from .scanner import run_scan, external_targets
from .report import write_reports


def _parse_ports(text):
    text = text.strip().lower()
    if text in ("quick", "fast", "q", ""):
        return "quick"
    if text in ("full", "all", "f", "complete"):
        return "full"
    # لیست پورت‌های عددی (غیرهم حذف شوند)
    out = []
    for part in text.replace(";", ",").split(","):
        part = part.strip()
        if not part:
            continue
        try:
            p = int(part)
            if 0 < p < 65536:
                out.append(p)
        except ValueError:
            pass
    return sorted(set(out)) or "quick"


def _progress_line(msg, done, total, detail):
    pct = int(100 * done / total) if total else 0
    sys.stdout.write(f"\r  [{msg}] {done}/{total} ({pct}%)  {detail}" + " " * 20)
    sys.stdout.flush()


def build_parser():
    p = argparse.ArgumentParser(
        prog="net_scanner",
        description="شبکه‌سنج — اسکنر شبکه جامع ایران (فقط برای اهدافی که مجوز دارید)",
        epilog="بدون گزینه، رابط گرافیکی باز می‌شود. نمونه‌ی CLI: "
               "net_scanner --subnet 192.168.1.0/24 --ports quick --out output",
    )
    p.add_argument("--version", action="version", version=f"شبکه‌سنج v{__version__}")
    p.add_argument("--no-gui", "--headless", action="store_true",
                   help="اجرای مرحله بدون رابط گرافیکی (CLI)")
    p.add_argument("--subnet", default=None,
                   help="شبکه‌ی محلی به فرمت ۱۹۲.۱۶۸.۱.۰/۲۴ (پیش‌فرض: خودکار از IP دستگاه)")
    p.add_argument("--hosts", default="",
                   help="لیست میزبان‌ها با ویرگوممیز (IP یا نام دامنه)")
    p.add_argument("--domains", default="",
                   help="لیست دامنه‌ها با ویرگوممیز (برای بخش DNS/CDN)")
    p.add_argument("--ports", default="quick",
                   help="quick (سریع) | full (کامل) | لیست عددی با ویرگوممیز (مثلاً 80,443,22)")
    p.add_argument("--out", default=None,
                   help="پوشه‌ی خروجی گزارش (پیش‌فرض: output)")
    p.add_argument("--resolvers", default="",
                   help="سرورهای DNS جداشده با ویرگوممیز (اختیاری)")
    p.add_argument("--workers", type=int, default=10, help="تعداد worker برای اسکن پورت (پیش‌فرض ۱۰)")
    p.add_argument("--timeout", type=float, default=1.0, help="زمان انتظار هر پورت (ثانیه)")
    p.add_argument("--max-hosts", type=int, default=512, help="حداکثر میزبان‌ها در کشف")
    p.add_argument("--no-cdn", action="store_true", help="غیرفعال‌کردن بخش CDN/اتصال")
    p.add_argument("--no-dns", action="store_true", help="غیرفعال‌کردن بخش DNS")
    p.add_argument("--no-discovery", action="store_true", help="غیرفعال‌کردن کشف شبکه محلی")
    p.add_argument("--i-have-permission", action="store_true",
                   help="تأیید اجازه‌ی اسکن برای اهداف خارجی")
    p.add_argument("--no-browser", action="store_true", help="عدم بازکردن گزارش در مرورگر")
    p.add_argument("--yes", action="store_true",
                   help="اجرای بی‌درنگ برای حالت تعاملی (خودکار yes به پرسش‌ها)")
    p.add_argument("--ai", action="store_true",
                   help="فعال‌کردن تحلیل هوش مصنوعی OpenRouter برای گزارش (پیش‌فرض: خاموش)")
    p.add_argument("--ai-model", default=None,
                   help="مدل OpenRouter (پیش‌فرض: nvidia/nemotron-3-ultra-550b-a55b:free)")
    p.add_argument("--ai-timeout", type=float, default=45.0,
                   help="مهلت زمان پاسخ AI در ثانیه (پیش‌فرض 45)")
    p.add_argument("--ai-token", default=None,
                   help="توکن OpenRouter (اختیاری؛ بهتر است از محیط OPENROUTER_API_KEY استفاده شود)")
    return p


def _external(args):
    hosts = list_host_from_text(args.hosts)
    domains = list_host_from_text(args.domains)
    cfg = {"hosts": hosts, "domains": domains, "subnet": None}
    return external_targets(cfg)


def app_main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    reconfigure_stdio()

    # بدون استدلال‌های CLI → GUI پیش‌فرض
    headless = args.no_gui
    cli_args_given = any([args.subnet, args.hosts, args.domains, args.resolvers,
                          args.ports not in (None, "quick")])
    if not args.no_gui and not cli_args_given:
        # بدون استدلال → فقط GUI
        try:
            from .gui import launch_gui
            launch_gui()
            return 0
        except Exception as e:
            print("⚠️ رابط گرافیکی در دسترس نیست:", e)
            print()
            print("ℹ️  برای اجرای CLI می‌توانید این حالت‌ها را امتحان کنید:")
            print("   python app.py --no-gui --subnet 192.168.1.0/24")
            print("   python app.py --no-gui --hosts 192.168.1.1 --ports 80,443")
            return 1

    # تنظیمات
    subnet = args.subnet
    if not subnet and not args.no_discovery:
        pass  # خودکار در run_scan محاسبه می‌شود

    ports_arg = _parse_ports(args.ports)
    if ports_arg == "quick":
        ports = QUICK_PORTS
        port_mode = "quick"
    elif ports_arg == "full":
        ports = FULL_PORTS
        port_mode = "full"
    else:
        ports = ports_arg
        port_mode = "custom"

    # اهداف خارجی
    ext = _external(args)
    if ext and not args.i_have_permission:
        if args.yes:
            print("🤖 حالت --yes انتخاب شد؛ اسکن اهداف خارجی غیرفعال شد.")
            ext = []  # در حالت خودکار، اهداف خارجی را حذف می‌کنیم
        else:
            print()
            print("⚠️  اهداف خارجی شناسایی شدند:")
            for t in ext:
                print(f"   • {t}")
            if not sys.stdin.isatty():
                print()
                print("⛔ اسکن اهداف خارجی نیازمند تأیید روشن است.")
                print("   برای ادامه، فلگ --i-have-permission را اضافه کنید.")
                return 2
            print()
            answer = input("آیا شما مالک/مجوزدار این اهداف هستید؟ (yes/no): ").strip().lower()
            if answer not in ("yes", "y", "بله", "1"):
                print("⛔ اسکن لغو شد.")
                return 2

    outdir = args.out or "output"
    os.makedirs(outdir, exist_ok=True)

    cfg = {
        "subnet": subnet if not args.no_discovery else None,
        "hosts": list_host_from_text(args.hosts) if args.hosts else [],
        "domains": list_host_from_text(args.domains) if args.domains else [],
        "ports": ports,
        "port_mode": port_mode,
        "outdir": outdir,
        "resolvers": [r.strip() for r in args.resolvers.split(",") if r.strip()],
        "workers": args.workers,
        "timeout": args.timeout,
        "max_hosts": args.max_hosts,
        "cdn_enabled": not args.no_cdn,
        "skip_dns": args.no_dns,
        "max_port_hosts": 40,
        "ai_enabled": bool(args.ai),
        "ai_model": args.ai_model,
        "ai_timeout": args.ai_timeout,
        "ai_token": args.ai_token,
    }

    if args.ai:
        import os as _os
        token_in_env = bool(_os.environ.get("OPENROUTER_API_KEY") or args.ai_token)
        if not token_in_env:
            print()
            print("⚠️ تحلیل هوش مصنوعی فعال است اما توکن OpenRouter یافت نشد.")
            print("   یا OPENROUTER_API_KEY را در محیط تنظیم کنید،")
            print("   یا از فلگ --ai-token استفاده کنید. گزارش بدون تحلیل AI ساخته خواهد شد.")

    print()
    print("=" * 60)
    print("  🔍  شبکه‌سنج — اسکن شبکه")
    print("=" * 60)
    print(f"  اسکن محلی: {cfg['subnet'] or 'غیرفعال'}")
    print(f"  میزبان‌ها: {cfg['hosts'] or '—'}")
    print(f"  دامنه‌ها: {cfg['domains'] or '—'}")
    print(f"  پورت‌ها: {cfg['port_mode']} ({len(cfg['ports'])} پورت)")
    print(f"  خروجی: {outdir}")
    print()

    progress = lambda msg, i, total, detail: _progress_line(msg, i, total, detail)
    try:
        report = run_scan(cfg, progress=progress)
    except KeyboardInterrupt:
        print()
        print("■ اسکن توسط کاربر متوقف شد.")
        return 3
    sys.stdout.write("\n")

    paths = write_reports(report, outdir)

    meta = report.get("meta") or {}
    s = meta.get("summary") or {}
    print()
    print("=" * 60)
    print("  ✅ اسکن کامل شد")
    print("=" * 60)
    print(f"  وضعیت: {s.get('status')}  (نمره {s.get('score')}/100)")
    print(f"  کشف‌شده: {s.get('hosts_up')}/{s.get('total_hosts')} میزبان فعال")
    print(f"  پورت باز: {s.get('open_ports')}")
    print(f"  DNS موفق: {s.get('dns_ok')}/{s.get('dns_total')}")
    print(f"  CDN شناسایی‌شده: {s.get('cdn_detected')}")
    ai = report.get("ai_analysis")
    ai_status = ai.get("status") if isinstance(ai, dict) else "—"
    print(f"  تحلیل AI: {ai_status}")
    print()
    print(f"  ✅ {paths['html']}")
    print(f"  ✅ {paths['json']}")
    print(f"  ✅ {paths['txt']}")

    if not args.no_browser:
        try:
            webbrowser.open("file://" + os.path.abspath(paths["html"]))
        except Exception:
            pass
    return 0


def run():
    return app_main()


if __name__ == "__main__":
    sys.exit(app_main())
