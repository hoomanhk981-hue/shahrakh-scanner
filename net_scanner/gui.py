"""رابط گرافیکی tkinter برای شبکه‌سنج (Windows/Linux) — RTL فارسی."""

import threading
import webbrowser
import os
import sys
from tkinter import (Tk, Frame, Label, Entry, Button, Text, Toplevel,
                     Checkbutton, Radiobutton, StringVar, BooleanVar,
                     filedialog, ttk)
from tkinter import font as tkfont

from . import __version__, APP_NAME
from .utils import local_ip, reconfigure_stdio
from .config import QUICK_PORTS, FULL_PORTS
from .scanner import run_scan
from .report import write_reports
from .ai_analyze import DEFAULT_MODEL

_BG = "#0b0f16"
_PANEL = "#131a24"
_PANEL2 = "#18202d"
_BORDER = "#243047"
_TEXT = "#e8ecf4"
_MUTED = "#8c97ab"
_ACCENT = "#4f8cff"
_GREEN = "#22c55e"
_AMBER = "#eab308"


class ScannerGUI(Tk):
    def __init__(self):
        super().__init__()
        self.title(f"{APP_NAME} — اسکنر شبکه")
        self.geometry("920x660")
        self.minsize(760, 520)
        self.configure(bg=_BG)
        try:
            self.iconbitmap(default="")  # icon optional
        except Exception:
            pass

        self._cancel = threading.Event()
        self._scanning = False
        self._report_paths = None

        self._build_header()
        self._build_form()
        self._build_log()
        self._build_footer()

    # ---- اجزای UI -------------------------------------------------
    def _build_header(self):
        hdr = Frame(self, bg=_BG)
        hdr.pack(fill="x", padx=16, pady=(14, 4))
        title = Label(hdr, text="شبکه‌سنج", bg=_BG, fg=_TEXT,
                      font=("Tahoma", 22, "bold"))
        title.pack(side="right")
        sub = Label(hdr, text="اسکنر شبکه جامع ایران — مخصوص شبکه ملی", bg=_BG, fg=_MUTED,
                    font=("Tahoma", 10))
        sub.pack(side="right", padx=12, pady=(8, 0))
        icon_lbl = Label(hdr, text="📡", bg=_BG, fg=_TEXT, font=("Segoe UI Emoji", 24))
        icon_lbl.pack(side="left")

    def _build_form(self):
        form = Frame(self, bg=_PANEL, highlightbackground=_BORDER, highlightthickness=1)
        form.pack(fill="x", padx=16, pady=(8, 0))

        # دایرکتوری
        row1 = Frame(form, bg=_PANEL)
        row1.pack(fill="x", padx=14, pady=8)

        self.subnet_var = StringVar(value=f"{local_ip() or ''}/24" if local_ip() else "")
        Label(row1, text="شبکه محلی:", bg=_PANEL, fg=_MUTED, font=("Tahoma", 10)).grid(row=0, column=0, sticky="e")
        self.subnet_entry = Entry(row1, textvariable=self.subnet_var, bg=_PANEL2, fg=_TEXT,
                                  insertbackground=_TEXT, font=("Tahoma", 10), width=28,
                                  highlightbackground=_BORDER, highlightthickness=1)
        self.subnet_entry.grid(row=0, column=1, sticky="w", padx=(10, 0))

        Label(row1, text="پوشه خروجی:", bg=_PANEL, fg=_MUTED, font=("Tahoma", 10)).grid(row=0, column=2, sticky="e", padx=(16, 0))
        self.outdir_var = StringVar(value="output")
        self.outdir_entry = Entry(row1, textvariable=self.outdir_var, bg=_PANEL2, fg=_TEXT,
                                  insertbackground=_TEXT, font=("Tahoma", 10), width=22,
                                  highlightbackground=_BORDER, highlightthickness=1)
        self.outdir_entry.grid(row=0, column=3, sticky="w", padx=(10, 0))
        Button(row1, text="مرور…", command=self._pick_output_dir, bg=_ACCENT, fg="#0b0f16",
               font=("Tahoma", 9, "bold"), relief="flat", cursor="hand2",
               activebackground="#6ea3ff").grid(row=0, column=4, padx=(10, 0))

        # تب محتوا
        self.notebook = ttk.Notebook(form)
        self.notebook.pack(fill="x", padx=10, pady=(4, 4))

        # ---— تب اهداف ---—
        tab_targets = Frame(self.notebook, bg=_PANEL)
        self.notebook.add(tab_targets, text="  میزبان‌ها و دامنه‌ها  ")

        self.hosts_text = Text(tab_targets, height=2, bg=_PANEL2, fg=_TEXT, font=("Tahoma", 9),
                              wrap="word", highlightbackground=_BORDER, highlightthickness=1,
                              insertbackground=_TEXT, relief="flat")
        self.hosts_text.pack(fill="x", padx=12, pady=(10, 4))
        self.hosts_text.insert("1.0", "مثلاً: 192.168.1.1, 192.168.1.5")

        self.domains_text = Text(tab_targets, height=2, bg=_PANEL2, fg=_TEXT, font=("Tahoma", 9),
                                 wrap="word", highlightbackground=_BORDER, highlightthickness=1,
                                 insertbackground=_TEXT, relief="flat")
        self.domains_text.pack(fill="x", padx=12, pady=(2, 10))
        self.domains_text.insert("1.0", "مثلاً: site.ir, example.com (فقط سایت‌های خودتان)")

        # ---— تب تنظیمات اسکن ---—
        tab_opts = Frame(self.notebook, bg=_PANEL)
        self.notebook.add(tab_opts, text="  تنظیمات  ")

        self.ports_mode = StringVar(value="quick")
        row = Frame(tab_opts, bg=_PANEL)
        row.pack(fill="x", padx=14, pady=(8, 2))
        for label, val in (("سریع (پرکاربرد)", "quick"), ("کامل (هر پورت)", "full"), ("لیست عددی", "custom")):
            Radiobutton(row, text=label, variable=self.ports_mode, value=val,
                        bg=_PANEL, fg=_TEXT, selectcolor=_PANEL2,
                        activebackground=_PANEL, font=("Tahoma", 9)).pack(side="left", padx=8)

        self.ports_custom_var = StringVar(value="80,443,22")
        row2 = Frame(tab_opts, bg=_PANEL)
        row2.pack(fill="x", padx=14, pady=(0, 6))
        Button(row2, text="کپی لیست پورت‌های کامل", command=self._fill_full_ports,
               bg=_PANEL2, fg=_TEXT, relief="flat", cursor="hand2").pack(side="right")
        Label(row2, text="پورت‌ها:", bg=_PANEL, fg=_MUTED, font=("Tahoma", 9)).pack(side="right", padx=(14, 0))
        self.ports_custom_entry = Entry(row2, textvariable=self.ports_custom_var, bg=_PANEL2,
                                        fg=_TEXT, insertbackground=_TEXT, font=("Tahoma", 9), width=30,
                                        highlightbackground=_BORDER, highlightthickness=1)
        self.ports_custom_entry.pack(side="left", fill="x", expand=True)

        row3 = Frame(tab_opts, bg=_PANEL)
        row3.pack(fill="x", padx=14, pady=(4, 4))
        self.resolvers_var = StringVar(value="")
        self.row3_label = Label(row3, text="DNS سرورها (اختیاری):", bg=_PANEL, fg=_MUTED, font=("Tahoma", 9))
        self.row3_label.pack(side="right")
        Label(row3, text="DNS سرورها (اختیاری):", bg=_PANEL, fg=_MUTED, font=("Tahoma", 9)).pack(side="right")
        self.resolvers_entry = Entry(row3, textvariable=self.resolvers_var, bg=_PANEL2, fg=_TEXT,
                                     insertbackground=_TEXT, font=("Tahoma", 9), width=30,
                                     highlightbackground=_BORDER, highlightthickness=1)
        self.resolvers_entry.pack(side="left", padx=(12, 0))

        ai_row = Frame(tab_opts, bg=_PANEL)
        ai_row.pack(fill="x", padx=14, pady=(2, 4))

        self.ai_var = BooleanVar(value=False)
        Checkbutton(ai_row, text="🔬 تحلیل هوش مصنوعی (OpenRouter)", variable=self.ai_var,
                    bg=_PANEL, fg=_TEXT, selectcolor=_PANEL2,
                    activebackground=_PANEL, font=("Tahoma", 9)).pack(side="right")

        self.ai_model_var = StringVar(value=DEFAULT_MODEL)
        Label(ai_row, text="مدل:", bg=_PANEL, fg=_MUTED, font=("Tahoma", 9)).pack(side="right", padx=(16, 0))
        self.ai_model_entry = Entry(ai_row, textvariable=self.ai_model_var, bg=_PANEL2, fg=_TEXT,
                                    insertbackground=_TEXT, font=("Tahoma", 9), width=42,
                                    highlightbackground=_BORDER, highlightthickness=1)
        self.ai_model_entry.pack(side="left", padx=(10, 0), fill="x", expand=True)

        self.ai_hint_var = Label(tab_opts, text=("توکن OpenRouter را در محیط با OPENROUTER_API_KEY تنظیم کنید."
                                                 " در صورت نبود توکن، بخش AI نادیده گرفته می‌شود."),
                                 bg=_PANEL, fg=_MUTED, font=("Tahoma", 8), justify="right")
        self.ai_hint_var.pack(fill="x", padx=14, pady=(0, 6))

        row4 = Frame(tab_opts, bg=_PANEL)
        row4.pack(fill="x", padx=14, pady=(2, 10))
        self.autorize_var = BooleanVar(value=False)
        Checkbutton(row4, text="تأیید دارم: اهداف خارجی را اجازه‌ی دارم اسکن کنم",
                    variable=self.autorize_var, bg=_PANEL, fg=_TEXT,
                    selectcolor=_PANEL2, activebackground=_PANEL,
                    font=("Tahoma", 9)).pack(side="right")

    def _build_log(self):
        log_frame = Frame(self, bg=_PANEL, highlightbackground=_BORDER, highlightthickness=1)
        log_frame.pack(fill="both", expand=True, padx=16, pady=8)
        self.log_text = Text(log_frame, bg="#0d1219", fg="#cfd8e8", font=("Consolas", 10),
                             wrap="word", relief="flat", highlightthickness=0, padx=10, pady=8)
        self.log_text.pack(fill="both", expand=True, padx=8, pady=8)
        self.log_text.configure(state="disabled")

    def _build_footer(self):
        footer = Frame(self, bg=_BG)
        footer.pack(fill="x", padx=16, pady=(0, 14))

        self.status_label = Label(footer, text="آماده‌ی اسکن", bg=_BG, fg=_MUTED,
                                  font=("Tahoma", 10))
        self.status_label.pack(side="left", padx=(0, 10))

        self.btn_report = Button(footer, text="گزارش را باز کن", command=self._open_report,
                                 bg=_PANEL2, fg=_TEXT, relief="flat", cursor="hand2",
                                 font=("Tahoma", 10), state="disabled",
                                 activebackground=_PANEL)
        self.btn_report.pack(side="left", padx=(0, 8))

        self.btn_cancel = Button(footer, text="توقف", command=self._cancel_scan,
                                  bg=_PANEL2, fg=_TEXT, relief="flat", cursor="hand2",
                                  font=("Tahoma", 10), state="disabled",
                                  activebackground=_PANEL)
        self.btn_cancel.pack(side="left", padx=(0, 8))

        self.btn_scan = Button(footer, text="🔨 شروع اسکن", command=self._start_scan,
                               bg=_ACCENT, fg="#0b0f16", font=("Tahoma", 12, "bold"),
                               relief="flat", cursor="hand2", padx=18, pady=8,
                               activebackground="#6ea3ff")
        self.btn_scan.pack(side="right")

    # ---- عملیات ----------------------------------------------------
    def _log(self, msg):
        def _do():
            self.log_text.configure(state="normal")
            self.log_text.insert("end", msg + "\n")
            self.log_text.see("end")
            self.log_text.configure(state="disabled")
        self.after(0, _do)

    def _set_status(self, text, color=None):
        self.status_label.configure(text=text, fg=color or _MUTED)

    def _pick_output_dir(self):
        folder = filedialog.askdirectory(title="پوشه‌ی خروجی")
        if folder:
            self.outdir_var.set(folder)

    def _fill_full_ports(self):
        self.ports_custom_var.set(",".join(str(p) for p in FULL_PORTS))

    def _cancel_scan(self):
        self._cancel.set()
        self._log("■ درخواست توقف اسکن")

    def _open_report(self):
        if self._report_paths and os.path.exists(self._report_paths["html"]):
            webbrowser.open("file://" + os.path.abspath(self._report_paths["html"]))

    def _start_scan(self):
        if self._scanning:
            return
        self._cancel.clear()
        self._scanning = True
        self._report_paths = None

        self.btn_scan.configure(state="disabled", text="در حال اسکن…")
        self.btn_cancel.configure(state="normal")
        self.btn_report.configure(state="disabled")

        subnet = self.subnet_var.get().strip() or None
        outdir = self.outdir_var.get().strip() or "output"
        ports_mode = self.ports_mode.get()
        if ports_mode == "custom":
            custom = [p for p in self.ports_custom_var.get().replace(";", ",").replace(" ", "").split(",") if p.isdigit()]
            ports = sorted(set(int(p) for p in custom))
            port_mode = "custom"
        elif ports_mode == "full":
            ports = FULL_PORTS
            port_mode = "full"
        else:
            ports = QUICK_PORTS
            port_mode = "quick"

        hosts = [h.strip() for h in self.hosts_text.get("1.0", "end-1c").replace("\n", ",").replace(";", ",").split(",") if h.strip()]
        domains = [d.strip() for d in self.domains_text.get("1.0", "end-1c").replace("\n", ",").replace(";", ",").split(",") if d.strip()]

        if any(d.startswith("مثلاً") or d.startswith("مثال") for d in hosts + domains):
            hosts = [h for h in hosts if not h.startswith(("مثلاً", "مثال"))]
            domains = [d for d in domains if not d.startswith(("مثلاً", "مثال"))]

        resolvers = [r.strip() for r in self.resolvers_var.get().replace(";", ",").split(",") if r.strip()]

        authorized = self.autorize_var.get()
        if not authorized:
            # آیا اهداف خارجی وجود دارد؟
            from .scanner import external_targets
            cfg_tmp = {"hosts": hosts, "domains": domains, "subnet": None}
            ext = external_targets(cfg_tmp)
            if ext:
                if not self._ask_authority(ext):
                    self._log("⛔ اسکن لغو شد: مجوز برای اهداف خارجی تأیید نشد")
                    self._scanning = False
                    self.btn_scan.configure(state="normal", text="🔨 شروع اسکن")
                    self.btn_cancel.configure(state="disabled")
                    return

        cfg = {
            "subnet": subnet,
            "hosts": hosts,
            "domains": domains,
            "ports": ports,
            "port_mode": port_mode,
            "outdir": outdir,
            "resolvers": resolvers,
            "workers": 10,
            "timeout": 1.0,
            "max_hosts": 512,
            "cdn_enabled": True,
            "skip_dns": False,
            "max_port_hosts": 40,
            "cancel_event": self._cancel,
            "ai_enabled": bool(self.ai_var.get()),
            "ai_model": self.ai_model_var.get().strip() or DEFAULT_MODEL,
            "ai_timeout": 45.0,
        }

        self._log("=" * 50)
        self._log("📡 شروع اسکن …")
        self._log(f"شبکه محلی: {subnet}")
        self._log(f"پورت‌ها: {port_mode} ({len(ports)} پورت)")
        if hosts: self._log(f"میزبان‌ها: {', '.join(hosts)}")
        if domains: self._log(f"دامنه‌ها: {', '.join(domains)}")

        def work():
            try:
                report = run_scan(cfg, progress=lambda msg, i, total, detail: self._log(
                    f"   [{msg}] {i}/{total} — {detail}"))
                paths = write_reports(report, outdir)
                self._report_paths = paths
                s = (report.get("meta") or {}).get("summary") or {}
                self._log("✅ اسکن کامل شد!")
                self._log(f"   وضعیت: {s.get('status')} (نمره {s.get('score')}/100)")
                self._log(f"   پورت باز: {s.get('open_ports')} | DNS موفق: {s.get('dns_ok')}/{s.get('dns_total')}")
                self._log(f"   📄 {paths['html']}")
                ai_info = report.get("ai_analysis")
                if isinstance(ai_info, dict) and ai_info.get("enabled"):
                    if ai_info.get("status") == "ok":
                        self._log("   🔬 تحلیل هوش مصنوعی کامل شد")
                    else:
                        self._log(f"   ⚠️ تحلیل AI در دسترس نبود: {ai_info.get('error') or '—'}")
                self.after(0, self._finish_scan, s)
            except Exception as e:
                self._log(f"❌ خطا در اسکن: {e}")
                self.after(0, self._finish_scan_error, str(e))

        threading.Thread(target=work, daemon=True).start()

    def _ask_authority(self, ext):
        """پرسش مجوز از کاربر برای اهداف خارجی (دیالوگ modal)."""
        dialog_text = "  ".join(ext[:6])
        if len(ext) > 6:
            dialog_text += " …"
        result = {"ok": False}

        dialog = Toplevel(self)
        dialog.title("تأیید مجوز اسکن")
        dialog.configure(bg=_BG)
        dialog.resizable(False, False)

        Label(dialog, text="⚠️ تأیید مجوز", bg=_BG, fg=_AMBER,
              font=("Tahoma", 13, "bold")).pack(padx=24, pady=(18, 10))
        Label(dialog, text=(
            "اهداف خارجی شناسایی شدند:\n" + dialog_text +
            "\n\nتأیید می‌کنید که این اهداف را مجوز دارید اسکن کنید؟"),
            bg=_BG, fg=_TEXT, font=("Tahoma", 10), justify="center",
            wraplength=420).pack(padx=24, pady=(0, 14))

        btn_frame = Frame(dialog, bg=_BG)
        btn_frame.pack(pady=(0, 18))

        def yes_cb():
            result["ok"] = True
            dialog.destroy()

        def no_cb():
            dialog.destroy()

        dialog.protocol("WM_DELETE_WINDOW", no_cb)

        Button(btn_frame, text="بله، مجوز دارم", command=yes_cb,
               bg=_GREEN, fg="#0b0f16", font=("Tahoma", 11, "bold"),
               relief="flat", cursor="hand2", padx=16, pady=8).pack(side="right", padx=8)
        Button(btn_frame, text="خیر، لغو", command=no_cb,
               bg=_PANEL2, fg=_TEXT, relief="flat", cursor="hand2",
               padx=16, pady=8).pack(side="right", padx=8)

        dialog.update_idletasks()
        x = self.winfo_rootx() + (self.winfo_width() - dialog.winfo_width()) // 2
        y = self.winfo_rooty() + (self.winfo_height() - dialog.winfo_height()) // 2
        dialog.geometry(f"+{max(0, x)}+{max(0, y)}")
        dialog.transient(self)
        dialog.grab_set()
        self.wait_window(dialog)
        return result["ok"]

    def _finish_scan(self, summary):
        self._scanning = False
        self.btn_scan.configure(state="normal", text="🔨 شروع اسکن")
        self.btn_cancel.configure(state="disabled")
        self.btn_report.configure(state="normal", text="گزارش را باز کن")
        score = summary.get("score", 0)
        status = summary.get("status", "—")
        self._set_status(f"✅ وضعیت: {status} — نمره {score}/100",
                         _GREEN if score >= 75 else (_AMBER if score >= 45 else "#ef4444"))

    def _finish_scan_error(self, msg):
        self._scanning = False
        self.btn_scan.configure(state="normal", text="🔨 شروع اسکن")
        self.btn_cancel.configure(state="disabled")
        self._set_status("❌ خطا در اسکن", "#ef4444")

    def _open_report_now(self):
        self._open_report()


def launch_gui():
    reconfigure_stdio()
    app = ScannerGUI()
    app.mainloop()


if __name__ == "__main__":
    launch_gui()
