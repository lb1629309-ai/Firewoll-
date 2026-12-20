import re
import json
import html
import time
import sqlite3
import threading
import urllib.parse
from datetime import datetime
import config
import database as db

SUSPICIOUS_TLDS = (".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".gq", ".buzz", ".click", ".loan", ".win")
PHISHING_KEYWORDS = ("login", "verify", "update", "bank", "kyc", "free", "gift", "reward", "claim", "upi", "paytm", "sbi", "hdfc")

# Persistent Schedule & Data Alert State
SCHEDULE_STATE = {
    "enabled": False,
    "start": "23:00",
    "end": "06:00",
    "currently_locked": False,
    "data_limit_mb": 1024.0,
    "data_alert_enabled": True,
}
_SCHED_LOCK = threading.Lock()

def _is_time_in_range(now_hhmm, start_hhmm, end_hhmm):
    if start_hhmm == end_hhmm:
        return False
    if start_hhmm < end_hhmm:
        return start_hhmm <= now_hhmm < end_hhmm
    # Crosses midnight (e.g. 23:00 to 06:00)
    return now_hhmm >= start_hhmm or now_hhmm < end_hhmm

def _apply_schedule_lock(lock_now):
    target_keys = [k for k in config.APP_GROUPS.keys() if k.lower() not in ("whatsapp", "upi", "google")]
    with config.DB_LOCK:
        conn = sqlite3.connect(config.DB_FILE)
        for k in target_keys:
            _, domains = config.APP_GROUPS[k]
            if lock_now:
                conn.executemany("INSERT OR IGNORE INTO blocked_domains VALUES (?, ?)", [(d, "Scheduled-Lock") for d in domains])
            else:
                conn.executemany("DELETE FROM blocked_domains WHERE domain = ? AND source = 'Scheduled-Lock'", [(d,) for d in domains])
        conn.commit()
        conn.close()
    db.refresh_domain_cache()

def _schedule_watcher_loop():
    while True:
        time.sleep(15)
        try:
            with _SCHED_LOCK:
                en = SCHEDULE_STATE["enabled"]
                st = SCHEDULE_STATE["start"]
                en_t = SCHEDULE_STATE["end"]
                was_locked = SCHEDULE_STATE["currently_locked"]

            if not en:
                if was_locked:
                    _apply_schedule_lock(False)
                    with _SCHED_LOCK:
                        SCHEDULE_STATE["currently_locked"] = False
                continue

            now_str = datetime.now().strftime("%H:%M")
            should_lock = _is_time_in_range(now_str, st, en_t)
            if should_lock != was_locked:
                _apply_schedule_lock(should_lock)
                with _SCHED_LOCK:
                    SCHEDULE_STATE["currently_locked"] = should_lock
        except Exception:
            pass

# Start background schedule watcher once on import
if not getattr(config, "_AEGIS_SCHED_STARTED", False):
    config._AEGIS_SCHED_STARTED = True
    threading.Thread(target=_schedule_watcher_loop, daemon=True).start()

def analyze_url(raw_url):
    u = raw_url.strip()
    if not u:
        return {"status": "EMPTY", "score": 0, "reasons": ["Please enter a URL to scan."]}
    if not u.startswith(("http://", "https://")):
        u = "http://" + u
    parsed = urllib.parse.urlparse(u)
    host = (parsed.hostname or "").lower()
    if not host:
        return {"status": "INVALID", "score": 100, "reasons": ["Invalid domain format."]}

    reasons = []
    score = 0
    if host in config.BLOCKED_DOMAINS_CACHE:
        score += 80
        reasons.append("Matched in local Firewall Malware/AdBlock database.")
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host):
        score += 50
        reasons.append("Uses raw IP address instead of a verified domain name.")
    if any(host.endswith(tld) for tld in SUSPICIOUS_TLDS):
        score += 35
        reasons.append(f"High-risk top-level domain extension ({host.split('.')[-1]}).")
    if host.count("-") >= 3 or host.count(".") >= 4:
        score += 25
        reasons.append("Excessive subdomains or hyphens (common spoofing trick).")
    matched_kw = [kw for kw in PHISHING_KEYWORDS if kw in host or kw in parsed.path.lower()]
    if matched_kw and not any(host.endswith(safe) for safe in ("google.com", "sbi.co.in", "hdfcbank.com", "paytm.com")):
        score += 30
        reasons.append(f"Sensitive banking/reward keywords detected: {', '.join(matched_kw[:3])}.")
    if parsed.scheme == "http":
        score += 15
        reasons.append("Unencrypted HTTP connection (No SSL certificate).")

    score = min(100, score)
    status = "DANGEROUS" if score >= 50 else ("SUSPICIOUS" if score >= 25 else "SAFE")
    if status == "SAFE" and not reasons:
        reasons.append("No obvious phishing patterns or local blocklist hits found.")
    return {"status": status, "host": host, "score": score, "reasons": reasons}

def toggle_vip_mode(enable=True):
    vip_block_keys = [k for k in config.APP_GROUPS.keys() if k.lower() not in ("whatsapp", "upi", "google")]
    with config.DB_LOCK:
        conn = sqlite3.connect(config.DB_FILE)
        for k in vip_block_keys:
            _, domains = config.APP_GROUPS[k]
            if enable:
                conn.executemany("INSERT OR IGNORE INTO blocked_domains VALUES (?, ?)", [(d, "VIP-Mode") for d in domains])
            else:
                conn.executemany("DELETE FROM blocked_domains WHERE domain = ? AND source = 'VIP-Mode'", [(d,) for d in domains])
        conn.commit()
        conn.close()
    db.refresh_domain_cache()
    return "VIP Focus Mode ON: Only essential apps allowed." if enable else "VIP Focus Mode OFF: Normal access restored."

def export_rules_json():
    with config.DB_LOCK:
        conn = sqlite3.connect(config.DB_FILE)
        doms = conn.execute("SELECT domain, source FROM blocked_domains WHERE source != 'Auto-AdBlock'").fetchall()
        ips = conn.execute("SELECT ip, reason FROM blocked_ips").fetchall()
        conn.close()
    return json.dumps({"domains": doms, "ips": ips}, indent=2)

def import_rules_json(raw_json):
    try:
        data = json.loads(raw_json)
        doms = data.get("domains", [])
        ips = data.get("ips", [])
        added = 0
        with config.DB_LOCK:
            conn = sqlite3.connect(config.DB_FILE)
            for d, src in doms:
                if db.is_valid_domain(d):
                    conn.execute("INSERT OR IGNORE INTO blocked_domains VALUES (?, ?)", (d.lower(), src or "Restored"))
                    added += 1
            conn.commit()
            conn.close()
        for ip, rsn in ips:
            if db.is_valid_ip(ip):
                db.block_ip_kernel(ip, rsn or "Restored")
        db.refresh_domain_cache()
        return f"Restored {added} custom domain rules successfully."
    except Exception:
        return "ERROR: Invalid backup JSON format."

def handle_tools_post(params):
    t_act = params.get("tool_act", [""])[0]
    if t_act == "scan_url":
        return {"scan_res": analyze_url(params.get("scan_url", [""])[0]), "msg": ""}
    if t_act == "vip_on":
        return {"scan_res": None, "msg": toggle_vip_mode(True)}
    if t_act == "vip_off":
        return {"scan_res": None, "msg": toggle_vip_mode(False)}
    if t_act == "restore_rules":
        return {"scan_res": None, "msg": import_rules_json(params.get("backup_json", [""])[0])}
    if t_act == "save_schedule":
        st = params.get("start_time", ["23:00"])[0].strip()
        en = params.get("end_time", ["06:00"])[0].strip()
        en_flag = (params.get("sched_enabled", [""])[0] == "1")
        if re.match(r"^\d{2}:\d{2}$", st) and re.match(r"^\d{2}:\d{2}$", en):
            with _SCHED_LOCK:
                SCHEDULE_STATE["start"] = st
                SCHEDULE_STATE["end"] = en
                SCHEDULE_STATE["enabled"] = en_flag
            now_str = datetime.now().strftime("%H:%M")
            should_lock = en_flag and _is_time_in_range(now_str, st, en)
            _apply_schedule_lock(should_lock)
            with _SCHED_LOCK:
                SCHEDULE_STATE["currently_locked"] = should_lock
            state_txt = f"ENABLED ({st} to {en})" if en_flag else "DISABLED"
            return {"scan_res": None, "msg": f"Schedule Saved: {state_txt}"}
        return {"scan_res": None, "msg": "ERROR: Invalid time selected."}
    if t_act == "save_data_limit":
        try:
            lim = float(params.get("limit_mb", ["1024"])[0])
            al_flag = (params.get("alert_enabled", [""])[0] == "1")
            with _SCHED_LOCK:
                SCHEDULE_STATE["data_limit_mb"] = max(10.0, lim)
                SCHEDULE_STATE["data_alert_enabled"] = al_flag
            return {"scan_res": None, "msg": f"Data Limit Alert set to {lim} MB ({'ON' if al_flag else 'OFF'})."}
        except Exception:
            return {"scan_res": None, "msg": "ERROR: Invalid MB value."}
    return {"scan_res": None, "msg": ""}

def build_tools_html(csrf_token, scan_res=None, msg=""):
    safe_msg = html.escape(msg)
    backup_text = html.escape(export_rules_json())
    with _SCHED_LOCK:
        st_val = SCHEDULE_STATE["start"]
        en_val = SCHEDULE_STATE["end"]
        sc_on = SCHEDULE_STATE["enabled"]
        sc_locked = SCHEDULE_STATE["currently_locked"]
        lim_mb = SCHEDULE_STATE["data_limit_mb"]
        al_on = SCHEDULE_STATE["data_alert_enabled"]

    used_mb = float(config.STATS.get("total_mb", 0.0))
    pct_used = min(100.0, round((used_mb / lim_mb * 100), 1)) if lim_mb > 0 else 0.0
    over_limit = al_on and (used_mb >= lim_mb)

    res_html = ""
    if scan_res:
        col = "#f43f5e" if scan_res["status"] == "DANGEROUS" else ("#f59e0b" if scan_res["status"] == "SUSPICIOUS" else "#10b981")
        bullets = "".join([f"<li>{html.escape(r)}</li>" for r in scan_res["reasons"]])
        block_btn = ""
        if scan_res.get("host") and scan_res["status"] != "SAFE":
            block_btn = f"""
            <form method="POST" action="/block_domain" style="margin-top:10px;">
                <input type="hidden" name="csrf_token" value="{csrf_token}">
                <input type="hidden" name="add_dom" value="{html.escape(scan_res['host'])}">
                <button type="submit" class="btn-danger">Block {html.escape(scan_res['host'])} Now</button>
            </form>"""
        res_html = f"""
        <div class="res-box" style="border-color:{col};">
            <div style="display:flex;justify-content:space-between;align-items:center;">
                <b style="color:{col};font-size:14px;">RESULT: {scan_res['status']}</b>
                <span style="font-family:monospace;font-size:12px;color:#fff;">Risk Score: {scan_res['score']}/100</span>
            </div>
            <ul style="margin:8px 0 0 18px;font-size:12px;color:#cbd5e1;line-height:1.5;">{bullets}</ul>
            {block_btn}
        </div>"""

    data_banner = ""
    if over_limit:
        data_banner = f"<div class='warn-banner'>WARNING: Daily Data Limit Reached! Used {used_mb} MB / {lim_mb} MB</div>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=1, user-scalable=no">
<title>Aegis Smart Tools</title>
<style>
  *{{box-sizing:border-box;margin:0;padding:0;}}
  body{{background:#03070b;color:#f8fafc;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;padding:12px;}}
  .topbar{{display:flex;align-items:center;justify-content:space-between;margin-bottom:14px;padding-bottom:10px;border-bottom:1px solid rgba(45,212,191,0.2);}}
  .back-btn{{background:rgba(45,212,191,0.12);border:1px solid rgba(45,212,191,0.35);color:#2dd4bf;padding:6px 12px;border-radius:10px;text-decoration:none;font-size:12px;font-weight:700;}}
  .card{{background:#09111a;border:1px solid rgba(45,212,191,0.18);border-radius:16px;padding:14px;margin-bottom:12px;}}
  h3{{font-size:14px;color:#2dd4bf;margin-bottom:6px;display:flex;justify-content:space-between;align-items:center;}}
  p{{font-size:11px;color:#94a3b8;margin-bottom:10px;line-height:1.4;}}
  input[type=text], input[type=time], input[type=number], textarea{{
    width:100%;background:#03070b;border:1px solid #1e293b;color:#f8fafc;
    padding:10px;border-radius:10px;font-size:13px;outline:none;color-scheme:dark;
  }}
  .row-2{{display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-bottom:10px;}}
  .chk-row{{display:flex;align-items:center;gap:8px;font-size:12px;color:#e2e8f0;margin:8px 0;cursor:pointer;}}
  .chk-row input{{width:17px;height:17px;accent-color:#2dd4bf;}}
  .btn{{background:linear-gradient(135deg,#10b981,#0284c7);color:#fff;border:none;padding:10px 14px;border-radius:10px;font-weight:700;font-size:12px;cursor:pointer;margin-top:6px;width:100%;}}
  .btn-danger{{background:#e11d48;color:#fff;border:none;padding:8px 14px;border-radius:9px;font-weight:700;font-size:12px;cursor:pointer;}}
  .res-box{{margin-top:12px;padding:12px;background:#050a10;border:1.5px solid #2dd4bf;border-radius:12px;}}
  .alert{{background:rgba(45,212,191,0.15);border:1px solid #2dd4bf;color:#ccfbf1;padding:10px;border-radius:11px;margin-bottom:12px;font-size:12px;font-weight:600;}}
  .warn-banner{{background:rgba(244,63,94,0.2);border:1.5px solid #f43f5e;color:#fecdd3;padding:11px;border-radius:12px;margin-bottom:12px;font-size:12px;font-weight:700;text-align:center;}}
  .pill-st{{font-size:10px;padding:3px 8px;border-radius:99px;font-weight:700;}}
  .bar-bg{{height:8px;background:#03070b;border-radius:99px;overflow:hidden;margin:8px 0;border:1px solid rgba(255,255,255,0.08);}}
  .bar-fg{{height:100%;background:{'#f43f5e' if over_limit else '#2dd4bf'};width:{pct_used}%;}}
</style>
</head>
<body>
  <div class="topbar">
    <a href="/" class="back-btn">← Dashboard</a>
    <b style="color:#2dd4bf;font-size:14px;">AEGIS SMART SECURITY TOOLS</b>
    <span style="width:60px;"></span>
  </div>
  {data_banner}
  {f"<div class='alert'>{safe_msg}</div>" if safe_msg else ""}

  <!-- 1. Scheduled Bedtime / Study Auto-Lock -->
  <div class="card">
    <h3>
      <span>Scheduled Bedtime / Study Lock</span>
      <span class="pill-st" style="background:{'rgba(244,63,94,0.2)' if sc_locked else 'rgba(45,212,191,0.15)'};color:{'#fda4af' if sc_locked else '#2dd4bf'};">
        {'LOCKED NOW' if sc_locked else ('SCHEDULED' if sc_on else 'OFF')}
      </span>
    </h3>
    <p>Pick Start & End time manually. Apps auto-lock during this window and auto-unlock when time ends.</p>
    <form method="POST" action="/tools">
      <input type="hidden" name="csrf_token" value="{csrf_token}">
      <input type="hidden" name="tool_act" value="save_schedule">
      <div class="row-2">
        <div>
          <label style="font-size:10px;color:#94a3b8;display:block;margin-bottom:4px;">START LOCK TIME</label>
          <input type="time" name="start_time" value="{st_val}" required>
        </div>
        <div>
          <label style="font-size:10px;color:#94a3b8;display:block;margin-bottom:4px;">AUTO UNLOCK TIME</label>
          <input type="time" name="end_time" value="{en_val}" required>
        </div>
      </div>
      <label class="chk-row">
        <input type="checkbox" name="sched_enabled" value="1" {'checked' if sc_on else ''}>
        <span>Enable Automatic Daily Schedule</span>
      </label>
      <button type="submit" class="btn">Save & Activate Schedule</button>
    </form>
  </div>

  <!-- 2. Daily Data Limit & Warning -->
  <div class="card">
    <h3>
      <span>Daily Data Limit & Alert</span>
      <span style="font-family:monospace;font-size:11px;color:#2dd4bf;">{used_mb} / {lim_mb} MB</span>
    </h3>
    <div class="bar-bg"><div class="bar-fg"></div></div>
    <form method="POST" action="/tools">
      <input type="hidden" name="csrf_token" value="{csrf_token}">
      <input type="hidden" name="tool_act" value="save_data_limit">
      <label style="font-size:10px;color:#94a3b8;display:block;margin-bottom:4px;">DATA LIMIT THRESHOLD (MB)</label>
      <input type="number" name="limit_mb" value="{int(lim_mb)}" min="10" step="10" required>
      <label class="chk-row">
        <input type="checkbox" name="alert_enabled" value="1" {'checked' if al_on else ''}>
        <span>Show Warning Alert When Limit Reached</span>
      </label>
      <button type="submit" class="btn">Save Data Limit</button>
    </form>
  </div>

  <!-- 3. Phishing & Fraud Link Scanner -->
  <div class="card">
    <h3><span>Phishing & Fraud Link Scanner</span></h3>
    <p>Paste any suspicious WhatsApp, SMS, or payment link to check for spoofing or malware risks.</p>
    <form method="POST" action="/tools">
      <input type="hidden" name="csrf_token" value="{csrf_token}">
      <input type="hidden" name="tool_act" value="scan_url">
      <input type="text" name="scan_url" placeholder="https://example-offer.xyz" required>
      <button type="submit" class="btn">Scan Link Safety</button>
    </form>
    {res_html}
  </div>

  <!-- 4. VIP Essential-Only Mode -->
  <div class="card">
    <h3><span>VIP Essential-Only Mode</span></h3>
    <p>Blocks social media & entertainment apps while keeping WhatsApp, Google, and essential services online.</p>
    <div class="row-2" style="margin-bottom:0;">
      <form method="POST" action="/tools" style="margin:0;">
        <input type="hidden" name="csrf_token" value="{csrf_token}">
        <input type="hidden" name="tool_act" value="vip_on">
        <button type="submit" class="btn">Enable VIP Mode</button>
      </form>
      <form method="POST" action="/tools" style="margin:0;">
        <input type="hidden" name="csrf_token" value="{csrf_token}">
        <input type="hidden" name="tool_act" value="vip_off">
        <button type="submit" class="btn" style="background:#1e293b;">Disable VIP Mode</button>
      </form>
    </div>
  </div>

  <!-- 5. Backup & Restore Custom Rules -->
  <div class="card">
    <h3><span>Backup & Restore Custom Rules</span></h3>
    <textarea rows="3" readonly onclick="this.select()">{backup_text}</textarea>
    <form method="POST" action="/tools" style="margin-top:8px;">
      <input type="hidden" name="csrf_token" value="{csrf_token}">
      <input type="hidden" name="tool_act" value="restore_rules">
      <textarea name="backup_json" rows="2" placeholder="Paste saved JSON rules here to restore..." required></textarea>
      <button type="submit" class="btn">Restore Rules</button>
    </form>
  </div>
</body>
</html>"""
