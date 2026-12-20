import sqlite3
import config
import database as db
import engines

CATEGORY_DOMAINS = {
    "gaming": [
        "pubgmobile.com", "krafton.com", "battlegroundsmobileindia.com",
        "garena.com", "freefiremobile.com", "roblox.com", "epicgames.com",
        "supercell.com", "clashroyale.com", "activision.com"
    ],
    "shorts": [
        "tiktok.com", "tiktokcdn.com", "musical.ly", "bytedance.com",
        "sharechat.com", "mojapp.in", "josh.in", "mxplayer.in", "snapchat.com"
    ],
    "adult": [
        "pornhub.com", "xvideos.com", "xnxx.com", "xhamster.com",
        "redtube.com", "youporn.com", "onlyfans.com", "chaturbate.com"
    ],
    "ads": [
        "doubleclick.net", "googlesyndication.com", "googleadservices.com",
        "admob.com", "facebook.com", "facebook.com", "taboola.com",
        "outbrain.com", "criteo.com", "unity3d.com", "applovin.com"
    ]
}

def execute_action(path, params):
    msg = ""

    if path == "/switch_dns":
        prov = params.get("dns_provider", ["cloudflare"])[0]
        dns_map = {
            "cloudflare": ("1.1.1.1", "Cloudflare 1.1.1.1 (Fastest)"),
            "google": ("8.8.8.8", "Google 8.8.8.8 (Reliable)"),
            "quad9": ("9.9.9.9", "Quad9 9.9.9.9 (Malware Shield)")
        }
        ip_val, label = dns_map.get(prov, dns_map["cloudflare"])
        config.SETTINGS["upstream_dns"] = ip_val
        if hasattr(config, "UPSTREAM_DNS"):
            config.UPSTREAM_DNS = ip_val
        with config.CACHE_LOCK:
            config.DNS_CACHE.clear()
        return f"Upstream DNS Switched to {label}"

    if path == "/toggle_category":
        cat = params.get("category", [""])[0]
        act = params.get("action", ["block"])[0]
        doms = CATEGORY_DOMAINS.get(cat, [])
        if doms:
            with config.DB_LOCK:
                conn = sqlite3.connect(config.DB_FILE)
                if act == "block":
                    conn.executemany("INSERT OR IGNORE INTO blocked_domains VALUES (?, ?)", [(d, f"Cat:{cat}") for d in doms])
                    msg = f"Category '{cat.upper()}' Blocked ({len(doms)} core servers)!"
                else:
                    conn.executemany("DELETE FROM blocked_domains WHERE domain = ?", [(d,) for d in doms])
                    msg = f"Category '{cat.upper()}' Unblocked!"
                conn.commit()
                conn.close()
            db.refresh_domain_cache()

    elif path == "/toggle_setting":
        key = params.get("key", [""])[0]
        if key in config.SETTINGS:
            config.SETTINGS[key] = not config.SETTINGS[key]
            with config.CACHE_LOCK:
                config.DNS_CACHE.clear()
            labels = {
                "use_doh": "Encrypted DNS (Cloudflare DoH)",
                "safe_search": "Strict SafeSearch (Google/YouTube)",
                "rate_limit": "DNS Flood Rate-Limiter",
            }
            msg = f"{labels.get(key, key)}: {'ON' if config.SETTINGS[key] else 'OFF'}"

    elif path == "/update_adblock":
        ok, info = db.update_adblock_feeds()
        msg = f"{info}" if ok else f"Warning: {info}"

    elif path == "/toggle_gambling":
        act = params.get("action", ["block"])[0]
        with config.DB_LOCK:
            conn = sqlite3.connect(config.DB_FILE)
            if act == "block":
                conn.executemany("INSERT OR IGNORE INTO blocked_domains VALUES (?, ?)", [(d, "Gambling-Shield") for d in config.GAMBLING_DOMAINS])
                msg = "Gambling & Betting Websites Blocked!"
            else:
                conn.executemany("DELETE FROM blocked_domains WHERE domain = ?", [(d,) for d in config.GAMBLING_DOMAINS])
                msg = "Gambling Websites Unblocked!"
            conn.commit()
            conn.close()
        db.refresh_domain_cache()

    elif path == "/toggle_app":
        app_key = params.get("app_key", [""])[0]
        action = params.get("action", [""])[0]
        if app_key in config.APP_GROUPS:
            app_title, domains = config.APP_GROUPS[app_key]
            with config.DB_LOCK:
                conn = sqlite3.connect(config.DB_FILE)
                if action == "block":
                    conn.executemany("INSERT OR IGNORE INTO blocked_domains VALUES (?, ?)", [(d, f"App:{app_title}") for d in domains])
                    msg = f"{app_title} App & Servers Blocked!"
                else:
                    conn.executemany("DELETE FROM blocked_domains WHERE domain = ?", [(d,) for d in domains])
                    msg = f"{app_title} App Unblocked!"
                conn.commit()
                conn.close()
            db.refresh_domain_cache()

    elif path == "/panic_social":
        mode = params.get("mode", ["block"])[0]
        with config.DB_LOCK:
            conn = sqlite3.connect(config.DB_FILE)
            for _, (app_title, domains) in config.APP_GROUPS.items():
                if mode == "block":
                    conn.executemany("INSERT OR IGNORE INTO blocked_domains VALUES (?, ?)", [(d, f"App:{app_title}") for d in domains])
                else:
                    conn.executemany("DELETE FROM blocked_domains WHERE domain = ?", [(d,) for d in domains])
            conn.commit()
            conn.close()
        db.refresh_domain_cache()
        msg = "Panic Mode: All Social Apps Locked!" if mode == "block" else "All Social Apps Unlocked!"

    elif path == "/send_email_now":
        ok, info = engines.send_email_report("Manual Backup")
        msg = f"{info}" if ok else f"Warning: {info}"

    elif path == "/clear_logs":
        with config.LOG_LOCK:
            config.LIVE_PHONE_ACTIVITY.clear()
            config.LIVE_ATTACKS.clear()
            config.LOG_BUFFER.clear()
            config.APP_USAGE_COUNTER.clear()
        with config.DB_LOCK:
            conn = sqlite3.connect(config.DB_FILE)
            conn.execute("DELETE FROM logs")
            conn.commit()
            conn.close()
        msg = "All Live & Database Logs Cleared!"

    elif path == "/block_domain":
        dom = params.get("add_dom", [""])[0].strip().lower()
        if db.is_valid_domain(dom):
            with config.DB_LOCK:
                conn = sqlite3.connect(config.DB_FILE)
                conn.execute("INSERT OR IGNORE INTO blocked_domains VALUES (?, ?)", (dom, "Manual-Block"))
                conn.commit()
                conn.close()
            db.refresh_domain_cache()
            msg = f"Domain Blocked: {dom}"
        else:
            msg = "Invalid Domain Format!"

    elif path == "/unblock_domain":
        dom = params.get("del_dom", [""])[0].strip().lower()
        if db.is_valid_domain(dom):
            with config.DB_LOCK:
                conn = sqlite3.connect(config.DB_FILE)
                conn.execute("DELETE FROM blocked_domains WHERE domain = ?", (dom,))
                conn.commit()
                conn.close()
            db.refresh_domain_cache()
            msg = f"Website Unblocked: {dom}"

    elif path == "/block_ip":
        ip = params.get("add_ip", [""])[0].strip()
        ok, info = db.block_ip_kernel(ip, "Admin Manual Block")
        msg = f"IP {ip} Kernel-Blocked" if ok else f"Error: {info}"

    elif path == "/unblock_ip":
        ip = params.get("del_ip", [""])[0].strip()
        if db.is_valid_ip(ip) and db.unblock_ip_kernel(ip):
            msg = f"IP {ip} Unblocked"

    return msg
