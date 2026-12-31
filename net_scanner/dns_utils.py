"""حل DNS: سیستم‌حل‌کننده + کوئری خام به سرورهای انتخاب‌شده (بدون کتابخانه‌ی بیرونی)."""

import socket
import struct
import random
import time
import ipaddress

_TYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28, "SRV": 33}
_TYPES_BY_NUM = {v: k for k, v in _TYPES.items()}


def _encode_name(name):
    labels = []
    for part in name.strip().rstrip(".").split("."):
        if not part:
            continue
        part_b = part.encode("idna")
        if len(part_b) > 63:
            raise ValueError("لایه‌ی نام‌گذاری بیش از ۶۳ کاراکتر است")
        labels.append(len(part_b).to_bytes(1, "big") + part_b)
    return b"".join(labels) + b"\x00"


def _read_name_and_offset(data, offset):
    """نام را از offset بخواند و (نام, offset_اتمام_نام) را برگرداند."""
    parts = []
    visited = set()
    cur = offset
    first_offset = offset
    end_offset = None
    for _ in range(100):
        if cur >= len(data):
            break
        ln = data[cur]
        if ln == 0:
            end_offset = cur + 1
            break
        if ln & 0xC0 == 0xC0:
            if cur + 1 >= len(data):
                break
            ptr = ((ln & 0x3F) << 8) | data[cur + 1]
            if ptr in visited:
                break
            visited.add(ptr)
            cur = ptr
            continue
        if cur + 1 + ln > len(data):
            break
        parts.append(data[cur + 1:cur + 1 + ln])
        cur += 1 + ln
    if data[first_offset] & 0xC0 == 0xC0:
        end_offset = first_offset + 2
    raw = b".".join(parts)
    try:
        name = raw.decode("idna")
    except Exception:
        name = raw.decode("ascii", "replace")
    return name, end_offset if end_offset else cur


def raw_dns_query(name, rtype="A", server="1.1.1.1", timeout=3.0):
    """کوئری DNS خام روی UDP به یک سرور مشخص.

    برمی‌گرداند: {status, records: [{type, data, ttl}], latency_ms, server, error}
    """
    result = {"status": "error", "records": [], "latency_ms": None,
              "server": server, "error": None}
    try:
        rid = random.randint(0, 0xFFFF)
        packet = (
            struct.pack(">HHHHHH", rid, 0x0100, 1, 0, 0, 0)
            + _encode_name(name)
            + struct.pack(">HH", _TYPES[rtype], 1)
        )
        t0 = time.perf_counter()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(packet, (server, 53))
            data, _ = sock.recvfrom(4096)
        result["latency_ms"] = int((time.perf_counter() - t0) * 1000)

        if len(data) < 12:
            result["error"] = " پاسخ کوتاه نامعتبر"
            return result
        rid_resp, flags, qd, an, ns, ar = struct.unpack(">HHHHHH", data[:12])

        off = 12
        # سوالی
        _q_name, q_end = _read_name_and_offset(data, off)
        off = q_end + 4

        # جواب
        for _ in range(an):
            if off >= len(data):
                break
            owner, owner_end = _read_name_and_offset(data, off)
            if owner_end + 10 > len(data):
                break
            r_type, r_class, ttl, rdlen = struct.unpack(">HHIH", data[owner_end:owner_end + 10])
            rd_start = owner_end + 10
            if rd_start + rdlen > len(data):
                break
            rd = data[rd_start:rd_start + rdlen]
            rec_type_name = _TYPES_BY_NUM.get(r_type, f"TYPE{r_type}")
            parsed = None
            try:
                if r_type == 1 and rdlen >= 4:
                    parsed = str(ipaddress.IPv4Address(rd[:4]))
                elif r_type == 28 and rdlen >= 16:
                    parsed = str(ipaddress.IPv6Address(rd[:16]))
                elif r_type in (2, 5):
                    t_name, _ = _read_name_and_offset(rd, 0)
                    parsed = t_name
                elif r_type == 15 and rdlen >= 2:
                    prio = struct.unpack(">H", rd[:2])[0]
                    t_name, _ = _read_name_and_offset(rd, 2)
                    parsed = f"{prio} {t_name}"
                elif r_type == 16:
                    txt_parts = []
                    i = 0
                    while i < len(rd):
                        ln = rd[i]
                        if i + 1 + ln <= len(rd):
                            txt_parts.append(rd[i + 1:i + 1 + ln].decode("utf-8", "ignore"))
                        i += 1 + ln
                    parsed = " ".join(txt_parts)
                elif r_type == 6 and rdlen >= 20:
                    # SOA: skip
                    pass
                else:
                    parsed = "(" + "+".join(f"{b:02x}" for b in rd[:64]) + ")"
            except Exception:
                parsed = None
            if parsed:
                result["records"].append({"type": rec_type_name, "data": parsed, "ttl": ttl})
            off = rd_start + rdlen

        result["status"] = "ok" if result["records"] else "no_answer"
        if result["status"] == "no_answer":
            result["error"] = " پاسخ DNS خالی بود (نه آدرس یافت شده)"
        return result
    except socket.timeout:
        result["error"] = f" زمان پاسخ از سرور تمام شد ({timeout}s)"
        return result
    except Exception as e:
        result["error"] = f" خطا: {e}"
        return result


def resolve(name, resolvers=None, timeout=3.0):
    """حل نام دامنه با سیستم و سرورهای اختیاری.

    برمی‌گرداند:
        {name, system_ips, system_latency_ms, resolver_results, ips,
         ipv6, latency_ms, ttl, status, reason, cname}
    """
    out = {
        "name": name,
        "system_ips": [],
        "system_ipv6": [],
        "system_latency_ms": None,
        "resolver_results": [],
        "ips": [],
        "ipv6": [],
        "latency_ms": None,
        "ttl": None,
        "status": "error",
        "reason": "",
        "cname": None,
    }

    # ۱) سیستم‌حل‌کننده
    t0 = time.perf_counter()
    try:
        info = socket.getaddrinfo(name, None, proto=socket.IPPROTO_TCP)
        for fam, _, _, _, sa in info:
            ip = sa[0]
            if fam == socket.AF_INET:
                if ip not in out["system_ips"]:
                    out["system_ips"].append(ip)
            elif fam == socket.AF_INET6 and ip not in out["system_ipv6"]:
                out["system_ipv6"].append(ip)
        out["system_latency_ms"] = int((time.perf_counter() - t0) * 1000)
    except Exception as e:
        out["reason"] = str(e)

    # ۲) کوئری خام به سرورهای قابل انتخاب
    resolver_list = [r.strip() for r in (resolvers or []) if r and r.strip()]
    for server in resolver_list:
        res = raw_dns_query(name, "A", server=server, timeout=timeout)
        out["resolver_results"].append(res)
        for rec in res["records"]:
            if rec["type"] == "A" and rec["data"] not in out["ips"]:
                out["ips"].append(rec["data"])
            if rec["ttl"] and out["ttl"] is None:
                out["ttl"] = rec["ttl"]
        if res["latency_ms"] and out["latency_ms"] is None:
            out["latency_ms"] = res["latency_ms"]

    # ادغام با نتیجه ی سیستم
    for ip in out["system_ips"]:
        if ip not in out["ips"]:
            out["ips"].append(ip)
    for ip in out["system_ipv6"]:
        if ip not in out["ipv6"]:
            out["ipv6"].append(ip)
    if out["latency_ms"] is None and out["system_latency_ms"] is not None:
        out["latency_ms"] = out["system_latency_ms"]

    if out["ips"]:
        out["status"] = "ok"
        return out

    # ۳) تلاش برای استخراج CNAME (برای تشخیص CDN)
    server = resolver_list[0] if resolver_list else "1.1.1.1"
    try:
        cname = raw_dns_query(name, "CNAME", server=server, timeout=min(timeout, 3.0))
        for rec in cname["records"]:
            if rec["type"] == "CNAME":
                out["cname"] = rec["data"]
                break
        # حل هدف CNAME در صورت حل
        if out["cname"]:
            target = raw_dns_query(out["cname"], "A", server=server, timeout=timeout)
            for rec in target["records"]:
                if rec["type"] == "A" and rec["data"] not in out["ips"]:
                    out["ips"].append(rec["data"])
            if target["latency_ms"] and out["latency_ms"] is None:
                out["latency_ms"] = target["latency_ms"]
            if target["status"] == "ok" and out["latency_ms"] is None:
                out["latency_ms"] = target["latency_ms"]
    except Exception:
        pass

    if out["ips"]:
        out["status"] = "ok"
    else:
        out["status"] = "error"
        if not out["reason"]:
            out["reason"] = " نام دامنه یا هدف قابل حل نبود"
    return out
