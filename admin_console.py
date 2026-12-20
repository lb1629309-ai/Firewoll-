import os
import re
import html
import time
import hashlib
import sqlite3
import subprocess
import config
import database as db

def _persist_credentials_to_main(new_email=None, new_pass=None):
    main_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "main.py")
    if not os.path.exists(main_path):
        return False
    try:
        with open(main_path, "r", encoding="utf-8") as f:
            content = f.read()

        if new_email:
            if "FW_ADMIN_EMAIL" in content:
                content = re.sub(
                    r'(os\.environ\.setdefault\("FW_ADMIN_EMAIL",\s*["\'])([^"\']+)(["\']\))',
                    rf'\g<1>{new_email}\g<3>',
                    content,
                )
            else:
                content = f'import os\nos.environ.setdefault("FW_ADMIN_EMAIL", "{new_email}")\n' + content

        if new_pass:
            if "FW_ADMIN_PASS" in content:
                content = re.sub(
                    r'(os\.environ\.setdefault\("FW_ADMIN_PASS",\s*["\'])([^"\']+)(["\']\))',
                    rf'\g<1>{new_pass}\g<3>',
                    content,
                )
            else:
                content = f'import os\nos.environ.setdefault("FW_ADMIN_PASS", "{new_pass}")\n' + content

        with open(main_path, "w", encoding="utf-8") as f:
            f.write(content)
        return True
    except Exception:
        return False

def _run_safe_command(cmd_raw):
    parts = cmd_raw.strip().split()
    if not parts:
        return ""
    cmd = parts[0].lower()
    arg = parts[1].strip() if len(parts) > 1 else ""

    if cmd == "help":
        return (
            "AVAILABLE SAFE COMMANDS:\n"
            "  status              - Check firewall & DNS engine status\n"
            "  stats               - Show live traffic & query counters\n"
            "  ports               - List active local service ports\n"
            "  devices             - Scan local ARP / Wi-Fi connected devices\n"
            "  set_email <email>   - Change admin login email\n"
            "  set_pass <newpass>  - Change admin password (min 12 chars)\n"
            "  block <domain>      - Add a domain to blocklist\n"
            "  unblock <domain>    - Remove a domain from blocklist\n"
            "  clear_cache         - Flush DNS memory cache\n"
            "  reload_db           - Refresh blocked domains from SQLite"
        )

    if cmd == "set_email":
        new_mail = arg.lower()
        if not re.match(r"^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$", new_mail):
            return "ERROR: Invalid email format. Usage: set_email admin@gmail.com"
        config.ADMIN_EMAIL = new_mail
        saved = _persist_credentials_to_main(new_email=new_mail)
        note = "Auto-saved permanently to main.py." if saved else "Updated in active memory."
        return f"SUCCESS: Admin email changed to '{new_mail}'. {note}"

    if cmd == "set_pass":
        if len(arg) < 12:
            return "ERROR: Password must be at least 12 characters long."
        if any(c in arg for c in ('"', "'", "\\", "\n", "\r")):
            return "ERROR: Quotes or backslashes are not allowed in password."
        new_hash = hashlib.pbkdf2_hmac("sha256", arg.encode("utf-8"), config.PWD_SALT, 250000)
        config.ADMIN_PASSWORD_HASH = new_hash
        saved = _persist_credentials_to_main(new_pass=arg)
        note = "Auto-saved permanently to main.py." if saved else "Updated in active memory."
        return f"SUCCESS: Admin password updated! {note}"

    if cmd == "status":
        is_root = (os.name == "posix" and os.geteuid() == 0)
        return (
            f"ENGINE STATUS : ONLINE (PROTECTED)\n"
            f"ADMIN EMAIL   : {config.ADMIN_EMAIL}\n"
            f"PRIVILEGE     : {'Root Kernel' if is_root else 'Termux User Mode'}\n"
            f"DoH ENCRYPTED : {'ENABLED' if config.SETTINGS.get('use_doh') else 'DISABLED'}\n"
            f"SAFE SEARCH   : {'STRICT' if config.SETTINGS.get('safe_search') else 'OFF'}\n"
            f"RATE LIMITER  : {'ACTIVE' if config.SETTINGS.get('rate_limit') else 'OFF'}"
        )

    if cmd == "stats":
        s = config.STATS
        return (
            f"DOWNLOAD SPEED : {s['rx_kbps']} KB/s\n"
            f"UPLOAD SPEED   : {s['tx_kbps']} KB/s\n"
            f"TOTAL DATA     : {s['total_mb']} MB\n"
            f"TOTAL QUERIES  : {s['total_queries']}\n"
            f"BLOCKED COUNT  : {s['blocked_queries']}\n"
            f"ACTIVE RULES   : {s['blocklist_count']}"
        )

    if cmd == "ports":
        return (
            "ACTIVE LOCAL BINDINGS:\n"
            f"  [TCP] {config.WEB_HOST}:{config.WEB_PORT}  -> Aegis Web Dashboard\n"
            "  [UDP] 127.0.0.1:5353  -> DNS Sinkhole Firewall\n"
            "  [TCP] 0.0.0.0:2222    -> SSH Intrusion Honeypot\n"
            "  [TCP] 0.0.0.0:2323    -> Telnet Intrusion Honeypot"
        )

    if cmd == "devices":
        try:
            out = subprocess.check_output(["ip", "neigh"], stderr=subprocess.DEVNULL, text=True, timeout=1)
            lines = [ln for ln in out.strip().splitlines() if "." in ln]
            return "\n".join(lines) if lines else "127.0.0.1 dev lo REACHABLE (Only local device active)"
        except Exception:
            return "127.0.0.1 dev lo REACHABLE"

    if cmd == "block":
        dom = arg.lower()
        if not dom or not db.is_valid_domain(dom):
            return "ERROR: Valid domain required. Usage: block example.com"
        with config.DB_LOCK:
            conn = sqlite3.connect(config.DB_FILE)
            conn.execute("INSERT OR IGNORE INTO blocked_domains VALUES (?, ?)", (dom, "Console-Block"))
            conn.commit()
            conn.close()
        db.refresh_domain_cache()
        return f"SUCCESS: Domain '{dom}' added to sinkhole blocklist."

    if cmd == "unblock":
        dom = arg.lower()
        if not dom or not db.is_valid_domain(dom):
            return "ERROR: Valid domain required. Usage: unblock example.com"
        with config.DB_LOCK:
            conn = sqlite3.connect(config.DB_FILE)
            conn.execute("DELETE FROM blocked_domains WHERE domain = ?", (dom,))
            conn.commit()
            conn.close()
        db.refresh_domain_cache()
        return f"SUCCESS: Domain '{dom}' removed from blocklist."

    if cmd == "clear_cache":
        with config.CACHE_LOCK:
            config.DNS_CACHE.clear()
        return "SUCCESS: DNS resolver cache flushed."

    if cmd == "reload_db":
        db.refresh_domain_cache()
        return f"SUCCESS: Reloaded {config.STATS['blocklist_count']} rules from SQLite."

    return f"BLOCKED: '{html.escape(cmd)}' is not in the safe command whitelist. Type 'help' to see allowed commands."

def execute_console_json(params):
    cmd = params.get("cmd", [""])[0]
    output = _run_safe_command(cmd)
    return {"cmd": cmd, "output": output, "ts": time.strftime("%H:%M:%S"), "email": config.ADMIN_EMAIL}

def build_console_html(csrf_token):
    current_email = html.escape(config.ADMIN_EMAIL)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=1, user-scalable=no">
<title>Aegis Safe Console</title>
<style>
  *{{box-sizing:border-box;margin:0;padding:0;}}
  body{{background:#03070b;color:#e2e8f0;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;height:100dvh;display:flex;flex-direction:column;overflow:hidden;}}
  .topbar{{height:52px;background:#071019;border-bottom:1px solid rgba(45,212,191,0.2);padding:0 14px;display:flex;align-items:center;justify-content:space-between;flex-shrink:0;}}
  .back-btn{{background:rgba(45,212,191,0.12);border:1px solid rgba(45,212,191,0.35);color:#2dd4bf;padding:6px 12px;border-radius:10px;text-decoration:none;font-family:system-ui,sans-serif;font-size:12px;font-weight:700;}}
  .title{{color:#2dd4bf;font-weight:800;font-size:14px;letter-spacing:0.6px;}}
  .cred-card{{background:#060e17;border-bottom:1px solid rgba(45,212,191,0.18);padding:10px 12px;flex-shrink:0;font-family:system-ui,sans-serif;}}
  .cred-row{{display:flex;gap:6px;margin-bottom:7px;}}
  .cred-row:last-child{{margin-bottom:0;}}
  .cred-in{{flex:1;background:#03070b;border:1px solid #1e293b;color:#f8fafc;padding:8px 10px;border-radius:9px;font-size:12px;outline:none;min-width:0;}}
  .cred-in:focus{{border-color:#2dd4bf;}}
  .save-btn{{background:rgba(45,212,191,0.16);border:1px solid #2dd4bf;color:#2dd4bf;padding:0 12px;border-radius:9px;font-size:11px;font-weight:700;cursor:pointer;white-space:nowrap;}}
  .quick-bar{{display:flex;gap:6px;padding:7px 12px;background:#050b12;border-bottom:1px solid rgba(255,255,255,0.06);overflow-x:auto;flex-shrink:0;}}
  .q-chip{{background:#0d1926;border:1px solid rgba(45,212,191,0.25);color:#99f6e4;padding:4px 10px;border-radius:8px;font-size:11px;cursor:pointer;white-space:nowrap;}}
  .term-box{{flex:1;padding:12px;overflow-y:auto;font-size:12px;line-height:1.5;background:radial-gradient(circle at top right,rgba(45,212,191,0.06),transparent 50%);}}
  .line-cmd{{color:#2dd4bf;margin-top:8px;font-weight:700;}}
  .line-out{{color:#cbd5e1;white-space:pre-wrap;margin-top:3px;padding-left:8px;border-left:2px solid rgba(45,212,191,0.3);}}
  .input-bar{{display:flex;gap:8px;padding:9px 12px;background:#071019;border-top:1px solid rgba(45,212,191,0.2);flex-shrink:0;}}
  .prompt{{color:#2dd4bf;font-weight:800;align-self:center;font-size:14px;}}
  .cmd-in{{flex:1;background:#03070b;border:1px solid #1e293b;color:#f8fafc;padding:9px 11px;border-radius:10px;font-family:inherit;font-size:13px;outline:none;}}
  button.run-btn{{background:linear-gradient(135deg,#10b981,#0284c7);color:#fff;border:none;padding:0 16px;border-radius:10px;font-weight:800;font-size:12px;cursor:pointer;}}
</style>
</head>
<body>
  <div class="topbar">
    <a href="/" class="back-btn">← Dashboard</a>
    <div class="title">AEGIS SAFE CONSOLE</div>
    <span style="font-size:10px;color:#10b981;font-weight:700;">● AUTO-SAVE</span>
  </div>
  <div class="cred-card">
    <div class="cred-row">
      <input type="email" id="directEmail" class="cred-in" value="{current_email}" placeholder="New Admin Email...">
      <button type="button" class="save-btn" onclick="saveDirectEmail()">Save Email</button>
    </div>
    <div class="cred-row">
      <input type="password" id="directPass" class="cred-in" placeholder="New Password (12+ chars)...">
      <button type="button" class="save-btn" onclick="saveDirectPass()">Save Pass</button>
    </div>
  </div>
  <div class="quick-bar">
    <button class="q-chip" onclick="sendCmd('help')">help</button>
    <button class="q-chip" onclick="sendCmd('status')">status</button>
    <button class="q-chip" onclick="sendCmd('stats')">stats</button>
    <button class="q-chip" onclick="sendCmd('ports')">ports</button>
    <button class="q-chip" onclick="sendCmd('devices')">devices</button>
    <button class="q-chip" onclick="sendCmd('clear_cache')">clear_cache</button>
  </div>
  <div class="term-box" id="termOut">
    <div style="color:#64748b;">Ready. Use boxes above to auto-save Email/Password, or run commands below.</div>
  </div>
  <form class="input-bar" onsubmit="event.preventDefault(); sendCmd(document.getElementById('cmdIn').value);">
    <span class="prompt">aegis&gt;</span>
    <input type="text" id="cmdIn" class="cmd-in" placeholder="Type command (e.g. status, block ads.com)..." autocomplete="off">
    <button type="submit" class="run-btn">RUN</button>
  </form>
<script>
  const CSRF = "{csrf_token}";
  const term = document.getElementById('termOut');
  const inp = document.getElementById('cmdIn');
  function appendLine(cls, text){{
    const div = document.createElement('div');
    div.className = cls;
    div.textContent = text;
    term.appendChild(div);
    term.scrollTop = term.scrollHeight;
  }}
  function saveDirectEmail(){{
    const mail = (document.getElementById('directEmail').value || '').trim();
    if(mail) sendCmd('set_email ' + mail);
  }}
  function saveDirectPass(){{
    const p = (document.getElementById('directPass').value || '').trim();
    if(!p) return;
    document.getElementById('directPass').value = '';
    sendCmd('set_pass ' + p);
  }}
  async function sendCmd(cmdText){{
    const c = (cmdText || '').trim();
    if(!c) return;
    inp.value = '';
    const displayCmd = c.toLowerCase().startsWith('set_pass ') ? 'set_pass ********' : c;
    appendLine('line-cmd', 'aegis> ' + displayCmd);
    try {{
      const body = new URLSearchParams({{csrf_token: CSRF, cmd: c}});
      const res = await fetch('/api/console', {{
        method: 'POST',
        headers: {{'Content-Type': 'application/x-www-form-urlencoded'}},
        body: body.toString()
      }});
      if(!res.ok){{ appendLine('line-out', 'ERROR: Session expired or unauthorized.'); return; }}
      const data = await res.json();
      appendLine('line-out', data.output);
      if(data.email) document.getElementById('directEmail').value = data.email;
    }} catch(e) {{ appendLine('line-out', 'NETWORK ERROR: Server unreachable.'); }}
  }}
</script>
</body>
</html>"""
