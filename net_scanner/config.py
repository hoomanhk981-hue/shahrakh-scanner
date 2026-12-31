"""تنظیمات پیش‌فرض اسکن شبکه‌سنج."""

# ---- پورت‌ها ----------------------------------------------------------------
# پورت‌های پرکاربرد (اسکن سریع)
QUICK_PORTS = [
    20, 21, 22, 25, 53, 80, 110, 143, 443, 445,
    465, 587, 993, 995, 3306, 5432, 6379, 8080, 8443, 3389,
]

# پورت‌های کامل (اسکن کامل)
FULL_PORTS = sorted(set(QUICK_PORTS + [
    23, 67, 69, 111, 123, 135, 139, 389, 443, 515, 636, 989, 990,
    1080, 1194, 1433, 1521, 2082, 2083, 2514, 3000, 4444, 5000,
    5001, 5044, 5222, 5601, 5672, 5900, 6000, 6667, 7001, 7443,
    8025, 8888, 9000, 9001, 9042, 9090, 9300, 9301, 9400, 9443,
    10000, 10443, 18080, 2087, 25566, 27017, 27018,
]))

# نام سرویس‌ها برای پورت‌های شناخته‌شده
SERVICES = {
    20: "FTP-Data", 21: "FTP", 22: "SSH", 23: "Telnet",
    25: "SMTP", 53: "DNS", 67: "DHCP", 69: "TFTP",
    79: "Finger", 80: "HTTP", 110: "POP3", 111: "RPC",
    123: "NTP", 135: "RPC", 139: "NetBIOS", 143: "IMAP",
    389: "LDAP", 443: "HTTPS", 445: "SMB", 515: "LPD",
    636: "LDAPS", 989: "FTPS-Data", 990: "FTPS", 993: "IMAPS",
    995: "POP3S", 1080: "SOCKS", 1194: "OpenVPN", 1433: "MSSQL",
    1521: "Oracle", 3306: "MySQL", 3389: "RDP", 4444: "Metasploit",
    5000: "SSHD", 5001: "Proxmox", 5044: "Eggdrop", 5222: "XMPP",
    5672: "AMQP", 6379: "Redis", 7001: "WebLogic", 7443: "WebLogic-HTTPS",
    8080: "HTTP-Alt", 8443: "HTTPS-Alt", 9000: "Web-Alt", 9001: "Web-Alt",
    9090: "Prometheus", 9300: "Elasticsearch", 9301: "Elasticsearch",
    9443: "HTTPS-Alt", 10000: "Web-Admin", 10443: "HTTPS-Alt",
    18080: "HTTP-Alt", 27017: "MongoDB", 27018: "MongoDB",
}

COMMON_DISCOVERY_PORTS = [22, 53, 80, 443, 445, 3389, 8080]

# پورت‌هایی که banner خواندن آن‌ها مفید است (plain-text)
BANNER_PORTS = {21, 22, 23, 25, 53, 80, 110, 143, 443, 465, 587, 993, 995}

# ده سرور حل‌کننده‌ی نمونه (کاربر می‌تواند هرکدام را جایگزین کند)
# توجه: سرورهای پیش‌فرض هیچ‌گاه الزام نیستند؛ اسکن بدون اینترنت هم انجام می‌شود.
DEFAULT_RESOLVERS = ["1.1.1.1", "8.8.8.8", "208.67.222.222"]

# سرصفحات/سرورهایی که نشانه‌ی خاصی از CDN هستند (name, rule)
# هر rule: (نوع سرصفحه، مقادیر مطابقت)
CDN_RULES = [
    ("cloudflare", "header", "cf-ray", "strong"),
    ("cloudflare", "header", "cf-cache-status", "strong"),
    ("cloudflare", "server", "cloudflare", "strong"),
    ("cloudflare", "via", "cloudflare", "strong"),
    ("cloudfront", "server", "cloudfront", "strong"),
    ("cloudfront", "via", "cloudfront", "strong"),
    ("cloudfront", "header", "x-amz-cf-id", "strong"),
    ("fastly", "server", "fastly", "strong"),
    ("fastly", "via", "fastly", "strong"),
    ("fastly", "header", "x-served-by", "weak"),
    ("akamai", "server", "akamaighost", "strong"),
    ("akamai", "via", "akamaighost", "strong"),
    ("akamai", "header", "x-akamai-request-id", "strong"),
    ("akamai", "header", "x-akamai-session-info", "weak"),
    ("google", "server", "gws", "strong"),
    ("google", "via", "google", "strong"),
    ("google", "header", "x-goog-trace-id", "strong"),
    ("google", "header", "x-goog-session-id", "weak"),
    ("azure", "via", "azure", "strong"),
    ("azure", "header", "x-azure-ref", "strong"),
    ("azure", "server", "azure", "weak"),
    ("vercel", "server", "vercel", "strong"),
    ("vercel", "header", "x-vercel-id", "strong"),
    ("netlify", "server", "netlify", "strong"),
    ("netlify", "header", "x-nf-request-id", "strong"),
]

CDN_NAME_PATTERNS = [
    "cloudflare", "cloudfront", "akamai", "fastly",
    "azureedge", "azurefd", "edgesuite", "edgesuite",
    "cdn.", "cdn-", "cloud.", "edge.",
]

# نام‌های فیزیکی سرویس‌ها برای راهنمای user
PORT_DESCRIPTIONS = {
    80: "سایت HTTP معمولی", 443: "سایت HTTPS امن",
    22: "ورود امن SSH", 3389: "ورود دسکتاپ ریموت (RDP)",
    21: "FTP (دسترسی فایل)", 53: "سرویس DNS", 25: "سرویس پست ایمیل",
    3306: "پایگاه داده MySQL", 5432: "پایگاه داده PostgreSQL",
    6379: "پایگاه داده Redis", 27017: "پایگاه داده MongoDB",
    8080: "وب‌سرور پرکاربرد", 8443: "HTTPS جایگزین",
}
