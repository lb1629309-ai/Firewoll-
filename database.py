import os
import re
import time
import sqlite3
import ipaddress
import subprocess
import urllib.request
from datetime import datetime
import config

def is_valid_ip(ip_str):
    try:
        ipaddress.ip_address(ip_str)
        return True
    except ValueError:
        return False

def is_protected_ip(ip_str):
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return ip_obj.is_loopback or ip_obj.is_private or ip_obj.is_multicast or ip_obj.is_reserved or ip_obj.is_link_local
    except ValueError:
        return True

def is_valid_domain(domain_str):
    if not domain_str or len(domain_str) > 253:
        return False
    return bool(re.compile(r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.[A-Za-z]{2,})+$").match(domain_str))

def apply_nft_rule(ip_addr):
    if os.name == "posix" and os.geteuid() == 0:
        ip_obj = ipaddress.ip_address(ip_addr)
        proto = "ip6" if ip_obj.version == 6 else "ip"
        subprocess.run(["nft", "add", "rule", "inet", "enterprise_fw", "input", proto, "saddr", str(ip_obj), "drop"], check=False)
        subprocess.run(["nft", "add", "rule", "inet", "enterprise_fw", "forward", proto, "saddr", str(ip_obj), "drop"], check=False)
        return True
    return False

def reload_nft_rules():
    if os.name == "posix" and os.geteuid() == 0:
        subprocess.run(["nft", "add", "table", "inet", "enterprise_fw"], check=False)
        subprocess.run(["nft", "flush", "table", "inet", "enterprise_fw"], check=False)
        subprocess.run(["nft", "add", "chain", "inet", "enterprise_fw", "input", "{ type filter hook input priority 0 ; }"], check=False)
        subprocess.run(["nft", "add", "chain", "inet", "enterprise_fw", "forward", "{ type filter hook forward priority 0 ; }"], check=False)
        subprocess.run(["nft", "add", "rule", "inet", "enterprise_fw", "forward", "tcp", "dport", "853", "drop"], check=False)
        subprocess.run(["nft", "add", "rule", "inet", "enterprise_fw", "forward", "udp", "dport", "853", "drop"], check=False)
        for doh_ip in config.KNOWN_DOH_IPS_V4:
            subprocess.run(["nft", "add", "rule", "inet", "enterprise_fw", "forward", "ip", "daddr", doh_ip, "tcp", "dport", "443", "drop"], check=False)
        with config.DB_LOCK:
            conn = sqlite3.connect(config.DB_FILE)
            ips = [r[0] for r in conn.execute("SELECT ip FROM blocked_ips").fetchall()]
            conn.close()
        for ip in ips:
            if is_valid_ip(ip) and not is_protected_ip(ip):
                apply_nft_rule(ip)

def refresh_domain_cache():
    with config.DB_LOCK:
        conn = sqlite3.connect(config.DB_FILE)
        config.BLOCKED_DOMAINS_CACHE = {r[0] for r in conn.execute("SELECT domain FROM blocked_domains").fetchall()}
        conn.close()
    config.STATS["blocklist_count"] = len(config.BLOCKED_DOMAINS_CACHE)
    with config.CACHE_LOCK:
        config.DNS_CACHE.clear()

def update_adblock_feeds():
    added = 0
    domains_to_add = set()
    for url in config.ADBLOCK_SOURCES:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "EnterpriseFirewall/10.0"})
            with urllib.request.urlopen(req, timeout=12) as resp:
                for raw_line in resp:
                    line = raw_line.decode("utf-8", errors="ignore").strip()
                    if not line or line.startswith("#"):
                        continue
                    parts = line.split()
                    if len(parts) >= 2 and parts[0] in ("0.0.0.0", "127.0.0.1"):
                        dom = parts[1].lower()
                        if is_valid_domain(dom) and dom not in ("localhost", "localhost.localdomain"):
                            domains_to_add.add(dom)
                            if len(domains_to_add) >= 60000:
                                break
        except Exception:
            continue
    if domains_to_add:
        with config.DB_LOCK:
            conn = sqlite3.connect(config.DB_FILE)
            before = conn.total_changes
            conn.executemany("INSERT OR IGNORE INTO blocked_domains VALUES (?, ?)", [(d, "Auto-AdBlock") for d in domains_to_add])
            added = conn.total_changes - before
            conn.commit()
            conn.close()
        refresh_domain_cache()
        return True, f"{added} naye Ad/Malware domains blocklist mein jode gaye! (Total: {config.STATS['blocklist_count']})"
    return False, "Internet se blocklist download nahi ho saki."

def init_system():
    with config.DB_LOCK:
        conn = sqlite3.connect(config.DB_FILE)
        c = conn.cursor()
        c.execute('''CREATE TABLE IF NOT EXISTS blocked_domains (domain TEXT PRIMARY KEY, source TEXT)''')
        c.execute('''CREATE TABLE IF NOT EXISTS blocked_ips (ip TEXT PRIMARY KEY, reason TEXT)''')
        c.execute('''CREATE TABLE IF NOT EXISTS logs (id INTEGER PRIMARY KEY AUTOINCREMENT, time TEXT, target TEXT, type TEXT, status TEXT)''')
        c.executemany("INSERT OR IGNORE INTO blocked_domains VALUES (?, ?)", [
            ("doubleclick.net", "Ad-Tracker"),
            ("google-analytics.com", "Tracker"),
            ("google.com", "Ad-Tracker"),
            ("app-measurement.com", "Telemetry")
        ])
        old_logs = c.execute("SELECT time, target, type, status FROM logs ORDER BY id DESC LIMIT 100").fetchall()
        for row in reversed(old_logs):
            config.LOG_BUFFER.append(row)
        conn.commit()
        conn.close()
    refresh_domain_cache()
    reload_nft_rules()

def add_log(target, log_type, status):
    now = datetime.now().strftime("%H:%M:%S")
    entry = (now, target[:100], log_type, status)
    with config.LOG_LOCK:
        config.LOG_BUFFER.append(entry)
        if len(config.PENDING_DB_LOGS) < 5000:
            config.PENDING_DB_LOGS.append(entry)

def record_phone_activity(domain, qtype, server_ip, status):
    now = datetime.now().strftime("%H:%M:%S")
    app_name, purpose_why = config.identify_app_and_purpose(domain)
    q_label = {1: "IPv4", 28: "IPv6", 65: "HTTPS"}.get(qtype, f"DNS-{qtype}")
    server_info = f"{server_ip} ({q_label})"
    with config.LOG_LOCK:
        config.STATS["total_queries"] += 1
        config.APP_USAGE_COUNTER[app_name] += 1
        if status == "BLOCKED":
            config.STATS["blocked_queries"] += 1
        config.LIVE_PHONE_ACTIVITY.append((now, app_name, domain[:60], server_info, purpose_why, status))
    add_log(f"{app_name} -> {domain}", "PHONE-LIVE", status)

def record_attack(attacker_ip, attack_type, method_how, reason_why, status="TRAPPED & BLOCKED"):
    now = datetime.now().strftime("%H:%M:%S")
    with config.LOG_LOCK:
        config.LIVE_ATTACKS.append((now, attacker_ip, attack_type, method_how[:60], reason_why[:80], status))
    add_log(f"{attacker_ip} [{attack_type}]", "HONEYPOT/IPS", "BLOCKED")
    if not is_protected_ip(attacker_ip):
        block_ip_kernel(attacker_ip, f"{attack_type}: {reason_why[:25]}")

def flush_logs_worker():
    while True:
        time.sleep(5)
        with config.LOG_LOCK:
            if not config.PENDING_DB_LOGS:
                continue
            batch = list(config.PENDING_DB_LOGS)
            config.PENDING_DB_LOGS.clear()
        with config.DB_LOCK:
            conn = sqlite3.connect(config.DB_FILE)
            conn.executemany("INSERT INTO logs (time, target, type, status) VALUES (?, ?, ?, ?)", batch)
            conn.execute("DELETE FROM logs WHERE id NOT IN (SELECT id FROM logs ORDER BY id DESC LIMIT 1500)")
            conn.commit()
            conn.close()

def block_ip_kernel(ip_addr, reason="Manual Block"):
    if not is_valid_ip(ip_addr) or is_protected_ip(ip_addr):
        return False, "Protected or Invalid IP"
    with config.DB_LOCK:
        conn = sqlite3.connect(config.DB_FILE)
        conn.execute("INSERT OR IGNORE INTO blocked_ips VALUES (?, ?)", (ip_addr, reason[:50]))
        conn.commit()
        conn.close()
    return True, apply_nft_rule(ip_addr)

def unblock_ip_kernel(ip_addr):
    if not is_valid_ip(ip_addr):
        return False
    with config.DB_LOCK:
        conn = sqlite3.connect(config.DB_FILE)
        conn.execute("DELETE FROM blocked_ips WHERE ip = ?", (ip_addr,))
        conn.commit()
        conn.close()
    reload_nft_rules()
    return True
