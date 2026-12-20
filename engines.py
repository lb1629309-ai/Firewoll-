import os
import time
import socket
import struct
import smtplib
import ipaddress
import threading
import urllib.request
from datetime import datetime
from email.message import EmailMessage
import config
import database as db

def read_network_bytes():
    rx_total, tx_total = 0, 0
    try:
        with open("/proc/net/dev", "r") as f:
            for line in f.readlines()[2:]:
                parts = line.split(":")
                if len(parts) != 2 or parts[0].strip() == "lo":
                    continue
                cols = parts[1].split()
                rx_total += int(cols[0])
                tx_total += int(cols[8])
    except Exception:
        pass
    return rx_total, tx_total

def monitor_live_speed():
    last_rx, last_tx = read_network_bytes()
    start_rx, start_tx = last_rx, last_tx
    while True:
        time.sleep(2)
        cur_rx, cur_tx = read_network_bytes()
        if cur_rx >= last_rx and cur_tx >= last_tx:
            config.STATS["rx_kbps"] = round((cur_rx - last_rx) / 1024.0 / 2.0, 1)
            config.STATS["tx_kbps"] = round((cur_tx - last_tx) / 1024.0 / 2.0, 1)
            config.STATS["total_mb"] = round(((cur_rx - start_rx) + (cur_tx - start_tx)) / (1024.0 * 1024.0), 2)
        last_rx, last_tx = cur_rx, cur_tx

def send_email_report(subject_prefix="Scheduled Backup"):
    if not config.SMTP_APP_PASS:
        return False, "SMTP App Password (FW_SMTP_PASS) set nahi hai."
    try:
        with config.LOG_LOCK:
            recent_phone = list(reversed(config.LIVE_PHONE_ACTIVITY))[:50]
            recent_attacks = list(reversed(config.LIVE_ATTACKS))[:30]

        body_lines = [
            f"Enterprise Firewall v10.0 - Security & Activity Report ({datetime.now().strftime('%Y-%m-%d %H:%M:%S')})",
            f"Admin Email: {config.ADMIN_EMAIL}",
            f"Data Used: {config.STATS['total_mb']} MB | Queries: {config.STATS['total_queries']} | Blocked: {config.STATS['blocked_queries']}\n",
            "=== RECENT PHONE APP & WEB ACTIVITY ==="
        ]
        for t, app, dom, srv, why, st in recent_phone:
            body_lines.append(f"[{t}] {app} -> {dom} ({why}) | {st}")

        body_lines.append("\n=== DETECTED ATTACKS / HONEYPOT TRAPS ===")
        for t, ip, atype, how, why, st in recent_attacks:
            body_lines.append(f"[{t}] {ip} | {atype} | {how} | {st}")

        msg = EmailMessage()
        msg["Subject"] = f"🛡️ Firewall v10.0 [{subject_prefix}] - {datetime.now().strftime('%d %b %H:%M')}"
        msg["From"] = config.ADMIN_EMAIL
        msg["To"] = config.ADMIN_EMAIL
        msg.set_content("\n".join(body_lines))

        with smtplib.SMTP_SSL("gmail.com", 465, timeout=10) as smtp:
            smtp.login(config.ADMIN_EMAIL, config.SMTP_APP_PASS)
            smtp.send_message(msg)
        return True, f"Report {config.ADMIN_EMAIL} par bhej di gayi hai!"
    except Exception as e:
        return False, f"Email Error: {str(e)[:60]}"

def auto_email_worker():
    while True:
        time.sleep(3600)
        if config.SMTP_APP_PASS:
            send_email_report("Auto Hourly Save")

def handle_honeypot_client(conn, addr, port, service_name, banner):
    attacker_ip = addr[0][7:] if addr[0].startswith("::ffff:") else addr[0]
    try:
        conn.settimeout(4.0)
        conn.sendall(banner)
        payload = conn.recv(256).decode("utf-8", errors="ignore").strip()
        db.record_attack(attacker_ip, f"{service_name} Intrusion", f"TCP Port {port} | {payload[:25] or 'Probe'}", f"Unauthorized {service_name} Access")
        for _ in range(3):
            time.sleep(2)
            conn.sendall(b"\x00")
    except Exception:
        db.record_attack(attacker_ip, f"{service_name} Scan", f"TCP Connect Port {port}", "Automated Port Scan")
    finally:
        try:
            conn.close()
        except Exception:
            pass

def start_honeypot_service(port, service_name, banner):
    try:
        srv = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        srv.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("::", port))
        srv.listen(20)
        while True:
            conn, addr = srv.accept()
            threading.Thread(target=handle_honeypot_client, args=(conn, addr, port, service_name, banner), daemon=True).start()
    except Exception:
        pass

def parse_dns_query(data):
    if len(data) < 17:
        return None, None
    parts, idx = [], 12
    max_len = len(data) - 4
    while idx < max_len:
        length = data[idx]
        if length == 0:
            idx += 1
            break
        if length > 63 or (idx + 1 + length) > max_len:
            return None, None
        idx += 1
        parts.append(data[idx:idx+length].decode('ascii', errors='ignore'))
        idx += length
    else:
        return None, None
    if idx + 4 > len(data):
        return None, None
    qtype = struct.unpack("!H", data[idx:idx+2])[0]
    return ".".join(parts).lower(), qtype

def build_safesearch_response(data, qtype):
    # Forces Google SafeSearch (216.239.38.120) for A queries
    if qtype != 1:
        return None
    header = data[:2] + b"\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00"
    question = data[12:]
    answer = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x01\x2c\x00\x04" + socket.inet_aton("216.239.38.120")
    return header + question + answer

def resolve_upstream(data):
    if config.SETTINGS["use_doh"]:
        try:
            req = urllib.request.Request(
                config.DOH_URL,
                data=data,
                headers={
                    "Content-Type": "application/dns-message",
                    "Accept": "application/dns-message"
                },
                method="POST"
            )
            with urllib.request.urlopen(req, timeout=2.5) as resp:
                ans = resp.read()
                if len(ans) >= 12 and ans[:2] == data[:2]:
                    return ans, "Cloudflare-DoH"
        except Exception:
            pass
    up = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    up.settimeout(2.0)
    up.bind(("0.0.0.0", 0))
    up.sendto(data, config.UPSTREAM_DNS)
    resp, up_addr = up.recvfrom(512)
    up.close()
    if up_addr[0] == config.UPSTREAM_DNS[0] and len(resp) >= 12 and resp[:2] == data[:2]:
        return resp, config.UPSTREAM_DNS[0]
    return None, None

def start_dns_firewall():
    port = 53 if (os.name == "posix" and os.geteuid() == 0) else 5353
    sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    sock.bind(("::", port))
    print(f"🛡️ Enterprise Firewall v10.0 Ultimate DNS Active on Port {port}...")

    rate_window = int(time.time())
    rate_count = 0

    while True:
        try:
            data, addr = sock.recvfrom(512)
            client_ip = addr[0][7:] if addr[0].startswith("::ffff:") else addr[0]
            ip_obj = ipaddress.ip_address(client_ip)
            if not (ip_obj.is_private or ip_obj.is_loopback):
                continue

            # DNS Flood / Rate Limiter
            now_sec = int(time.time())
            if now_sec == rate_window:
                rate_count += 1
            else:
                rate_window = now_sec
                rate_count = 1
            if config.SETTINGS["rate_limit"] and rate_count > 150:
                continue

            domain, qtype = parse_dns_query(data)
            if not domain or qtype is None:
                continue

            d_parts = domain.split(".")
            is_blocked = any(".".join(d_parts[i:]) in config.BLOCKED_DOMAINS_CACHE for i in range(len(d_parts)))

            if is_blocked:
                db.record_phone_activity(domain, qtype, "Firewall Sinkhole", "BLOCKED")
                resp = data[:2] + b'\x81\x83\x00\x01\x00\x00\x00\x00\x00\x00' + data[12:]
                sock.sendto(resp, addr)
                continue

            # SafeSearch Enforcement
            if config.SETTINGS["safe_search"] and (domain == "www.google.com" or domain.endswith(".google.com") or domain == "youtube.com"):
                ss_resp = build_safesearch_response(data, qtype)
                if ss_resp:
                    db.record_phone_activity(domain, qtype, "SafeSearch-Enforced", "ALLOWED")
                    sock.sendto(ss_resp, addr)
                    continue

            cache_key = (domain, qtype)
            with config.CACHE_LOCK:
                cached = config.DNS_CACHE.get(cache_key)
                if cached and (time.time() - cached[1] < 300):
                    db.record_phone_activity(domain, qtype, "Local-Cache", "ALLOWED")
                    sock.sendto(data[:2] + cached[0][2:], addr)
                    continue

            resp, srv_label = resolve_upstream(data)
            if resp:
                db.record_phone_activity(domain, qtype, srv_label, "ALLOWED")
                with config.CACHE_LOCK:
                    if len(config.DNS_CACHE) >= config.MAX_CACHE_SIZE:
                        config.DNS_CACHE.clear()
                    config.DNS_CACHE[cache_key] = (resp, time.time())
                sock.sendto(resp, addr)
        except Exception:
            pass

