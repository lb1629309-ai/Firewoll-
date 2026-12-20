import os
import html
import sqlite3
import subprocess
import config
from ui_styles import DASHBOARD_CSS

SVG = {
    "shield": '<svg class="ico-svg" viewBox="0 0 24 24"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>',
    "menu": '<svg class="ico-svg" viewBox="0 0 24 24"><line x1="3" y1="12" x2="21" y2="12"/><line x1="3" y1="6" x2="21" y2="6"/><line x1="3" y1="18" x2="21" y2="18"/></svg>',
    "radar": '<svg class="ico-svg" viewBox="0 0 24 24"><circle cx="12" cy="12" r="10"/><circle cx="12" cy="12" r="6"/><circle cx="12" cy="12" r="2"/><line x1="12" y1="2" x2="12" y2="6"/></svg>',
    "apps": '<svg class="ico-svg" viewBox="0 0 24 24"><rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/></svg>',
    "ban": '<svg class="ico-svg" viewBox="0 0 24 24"><circle cx="12" cy="12" r="10"/><line x1="4.93" y1="4.93" x2="19.07" y2="19.07"/></svg>',
    "alert": '<svg class="ico-svg" viewBox="0 0 24 24"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>',
    "sync": '<svg class="ico-svg" viewBox="0 0 24 24"><polyline points="23 4 23 10 17 10"/><polyline points="1 20 1 14 7 14"/><path d="M3.51 9a9 9 0 0 1 14.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0 0 20.49 15"/></svg>',
    "mail": '<svg class="ico-svg" viewBox="0 0 24 24"><path d="M4 4h16c1.1 0 2 .9 2 2v12c0 1.1-.9 2-2 2H4c-1.1 0-2-.9-2-2V6c0-1.1.9-2 2-2z"/><polyline points="22,6 12,13 2,6"/></svg>',
    "download": '<svg class="ico-svg" viewBox="0 0 24 24"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>',
    "lock": '<svg class="ico-svg" viewBox="0 0 24 24"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>',
    "trash": '<svg class="ico-svg" viewBox="0 0 24 24"><polyline points="3 6 5 6 21 6"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/></svg>',
    "logout": '<svg class="ico-svg" viewBox="0 0 24 24"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" y1="12" x2="9" y2="12"/></svg>',
    "wifi": '<svg class="ico-svg" viewBox="0 0 24 24"><path d="M5 12.55a11 11 0 0 1 14.08 0"/><path d="M1.42 9a16 16 0 0 1 21.16 0"/><path d="M8.53 16.11a6 6 0 0 1 6.95 0"/><line x1="12" y1="20" x2="12.01" y2="20"/></svg>',
    "clock": '<svg class="ico-svg" viewBox="0 0 24 24"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg>',
    "max": '<svg class="ico-svg" viewBox="0 0 24 24"><polyline points="15 3 21 3 21 9"/><polyline points="9 21 3 21 3 15"/><line x1="21" y1="3" x2="14" y2="10"/><line x1="3" y1="21" x2="10" y2="14"/></svg>',
    "term": '<svg class="ico-svg" viewBox="0 0 24 24"><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></svg>',
}

def _scan_connected_devices():
    devices = []
    try:
        out = subprocess.check_output(["ip", "neigh"], stderr=subprocess.DEVNULL, text=True, timeout=1)
        for line in out.strip().splitlines():
            parts = line.split()
            if len(parts) >= 4 and "." in parts[0]:
                ip_addr = parts[0]
                iface = parts[2] if len(parts) > 2 else "wlan0"
                state = parts[-1]
                if state not in ("FAILED", "INCOMPLETE"):
                    devices.append((ip_addr, iface, state))
    except Exception:
        pass
    if not devices:
        devices.append(("127.0.0.1", "Local Host", "PROTECTED"))
    return devices

def build_dashboard_html(csrf_token, msg=""):
    with config.DB_LOCK:
        conn = sqlite3.connect(config.DB_FILE)
        blocked_doms = conn.execute("SELECT domain, source FROM blocked_domains WHERE source != 'Auto-AdBlock' LIMIT 60").fetchall()
        blocked_ips = conn.execute("SELECT ip, reason FROM blocked_ips").fetchall()
        conn.close()

    with config.LOG_LOCK:
        phone_act = list(reversed(config.LIVE_PHONE_ACTIVITY))[:45]
        attacks = list(reversed(config.LIVE_ATTACKS))[:25]
        logs = list(reversed(config.LOG_BUFFER))[:25]
        top_apps = sorted(config.APP_USAGE_COUNTER.items(), key=lambda x: x[1], reverse=True)[:5]

    safe_msg = html.escape(msg)
    is_root = (os.name == "posix" and os.geteuid() == 0)
    dns_port = 53 if is_root else 5353
    tq = config.STATS['total_queries']
    bq = config.STATS['blocked_queries']
    block_pct = round((bq / tq * 100), 1) if tq > 0 else 0.0
    max_app_req = top_apps[0][1] if top_apps else 1

    all_social_blocked = all(
        all(d in config.BLOCKED_DOMAINS_CACHE for d in doms)
        for _, doms in config.APP_GROUPS.values()
    ) if config.APP_GROUPS else False

    top_apps_html = "".join([
        f"<div class='top-item'><div class='top-meta'><span>{html.escape(a)}</span><b>{c} reqs</b></div>"
        f"<div class='top-track'><div class='top-bar' style='width:{min(100, round(c/max_app_req*100))}%'></div></div></div>"
        for a, c in top_apps
    ]) or "<small style='color:#94a3b8;'>No app traffic captured yet.</small>"

    app_cards_html = ""
    for key, (title, doms) in config.APP_GROUPS.items():
        blocked = all(d in config.BLOCKED_DOMAINS_CACHE for d in doms)
        next_act = "unblock" if blocked else "block"
        btn_cls = "btn-unblock" if blocked else "btn-block"
        btn_txt = "UNBLOCK" if blocked else "BLOCK"
        status_dot = "<span style='color:#f43f5e;'>● Locked</span>" if blocked else "<span style='color:#10b981;'>● Allowed</span>"
        app_cards_html += f"""
        <div class="app-tile">
            <div>
                <b>{html.escape(title)}</b><br><small>{status_dot}</small>
                <div style="margin-top:6px;display:flex;gap:4px;">
                    <button type="button" class="timer-pill" onclick="startAppTimer('{key}', '{html.escape(title)}', 30)">⏱ 30m</button>
                    <button type="button" class="timer-pill" onclick="startAppTimer('{key}', '{html.escape(title)}', 60)">⏱ 1h</button>
                </div>
            </div>
            <form method="POST" action="/toggle_app" id="app-form-{key}" style="margin:0;">
                <input type="hidden" name="csrf_token" value="{csrf_token}">
                <input type="hidden" name="app_key" value="{key}">
                <input type="hidden" name="action" value="{next_act}">
                <button type="submit" class="{btn_cls}">{btn_txt}</button>
            </form>
        </div>"""

    devices = _scan_connected_devices()
    devices_html = "".join([
        f"<div class='dev-row'><div><b style='font-family:monospace;font-size:12px;'>{html.escape(ip)}</b>"
        f"<br><small style='color:var(--muted);'>Interface: {html.escape(iface)}</small></div>"
        f"<span class='dev-badge'>{html.escape(st)}</span></div>"
        for ip, iface, st in devices
    ])

    def render_feed_item(t, app, dom, srv, why, st):
        is_blk = (st == "BLOCKED")
        app_low = app.lower()
        color_cls = "tag-yt" if "youtube" in app_low else (
                    "tag-ig" if "instagram" in app_low else (
                    "tag-wa" if "whatsapp" in app_low else (
                    "tag-fb" if "facebook" in app_low or "meta" in app_low else "tag-def")))
        action_btn = (
            f"<span class='st-blk'>BLOCKED</span>" if is_blk else
            f"<form method='POST' action='/block_domain' style='margin:0;'>"
            f"<input type='hidden' name='csrf_token' value='{csrf_token}'>"
            f"<input type='hidden' name='add_dom' value='{html.escape(dom)}'>"
            f"<button type='submit' class='mini-blk'>Block</button></form>"
        )
        return f"""
        <div class="feed-item {'feed-blocked' if is_blk else ''}" data-status="{html.escape(st)}">
            <div class="feed-top">
                <span class="app-pill {color_cls}">{html.escape(app)}</span>
                <span class="feed-time">{html.escape(t)} • {html.escape(srv)}</span>
            </div>
            <div class="feed-mid">
                <div>
                    <div class="feed-dom">{html.escape(dom)}</div>
                    <div class="feed-why">{html.escape(why)}</div>
                </div>
                <div class="feed-act">{action_btn}</div>
            </div>
        </div>"""

    feed_html = "".join([render_feed_item(*row) for row in phone_act]) or (
        "<div class='empty-box'>Live Transport Monitor Ready<br><small>Connect phone DNS to 127.0.0.1:5353 to inspect real-time app packets.</small></div>"
    )

    attacks_html = "".join([
        f"<tr><td>{html.escape(t)}</td><td><b>{html.escape(ip)}</b></td>"
        f"<td><span class='badge-red'>{html.escape(atype)}</span></td>"
        f"<td>{html.escape(how)}</td><td>{html.escape(why)}</td>"
        f"<td style='color:#2dd4bf;font-weight:bold;'>{html.escape(st)}</td></tr>"
        for t, ip, atype, how, why, st in attacks
    ]) or "<tr><td colspan='6' style='text-align:center;color:#94a3b8;'>System Clean: No intrusions detected</td></tr>"

    dom_html = "".join([
        f"<div class='chip'><span>{html.escape(d)} <small>({html.escape(s)})</small></span>"
        f"<form method='POST' action='/unblock_domain' style='margin:0;'>"
        f"<input type='hidden' name='csrf_token' value='{csrf_token}'>"
        f"<input type='hidden' name='del_dom' value='{html.escape(d)}'>"
        f"<button type='submit' class='x-btn'>✕</button></form></div>"
        for d, s in blocked_doms
    ]) or "<small style='color:#94a3b8;'>No manual domains blocked.</small>"

    ip_html = "".join([
        f"<div class='chip'><span>{html.escape(i)} <small>({html.escape(r)})</small></span>"
        f"<form method='POST' action='/unblock_ip' style='margin:0;'>"
        f"<input type='hidden' name='csrf_token' value='{csrf_token}'>"
        f"<input type='hidden' name='del_ip' value='{html.escape(i)}'>"
        f"<button type='submit' class='x-btn'>✕</button></form></div>"
        for i, r in blocked_ips
    ]) or "<small style='color:#94a3b8;'>No IPs blocked.</small>"

    logs_html = "".join([
        f"<tr><td>{html.escape(t)}</td><td>{html.escape(tg)}</td><td>{html.escape(tp)}</td>"
        f"<td style='color:{'#f43f5e' if s=='BLOCKED' else '#10b981'};font-weight:bold;'>{html.escape(s)}</td></tr>"
        for t, tg, tp, s in logs
    ])

    doh_on = config.SETTINGS["use_doh"]
    ss_on = config.SETTINGS["safe_search"]
    rl_on = config.SETTINGS["rate_limit"]

    return f"""<!DOCTYPE html>
    <html lang="en"><head>
    <title>Aegis Firewall Pro</title>
    <meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=1, user-scalable=no">
    <meta name="theme-color" content="#03070b">
    <style>{DASHBOARD_CSS}</style></head>
    <body>
    <div class="drawer-overlay" id="overlay" onclick="toggleMenu()"></div>

    <!-- Native App Style Side Drawer -->
    <div class="drawer" id="drawer">
        <div class="drawer-profile">
            <div class="avatar-circle">{SVG['shield']}</div>
            <div style="overflow:hidden;">
                <b style="font-size:14px;color:#fff;display:block;">Aegis Security Pro</b>
                <span style="font-size:10px;color:#2dd4bf;display:block;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">{html.escape(config.ADMIN_EMAIL)}</span>
                <span style="font-size:9px;color:var(--muted);">DNS Port {dns_port} • {'Root Kernel' if is_root else 'User Mode'}</span>
            </div>
        </div>

        <div class="drawer-sec-lbl">Advanced Modules</div>

        <a href="/tools" class="drawer-row">
            <div class="drawer-row-left">
                <div class="row-ico">{SVG['shield']}</div>
                <div>
                    <span class="row-title">Smart Security Tools</span>
                    <span class="row-sub">Link Scanner, VIP Mode & Backup</span>
                </div>
            </div>
        </a>

        <a href="/console" class="drawer-row">
            <div class="drawer-row-left">
                <div class="row-ico">{SVG['term']}</div>
                <div>
                    <span class="row-title">Safe Admin Console</span>
                    <span class="row-sub">Auto-save Email/Pass & CLI</span>
                </div>
            </div>
        </a>

        <div class="drawer-sec-lbl">Protection & Controls</div>

        <form method="POST" action="/panic_social" style="margin:0;">
            <input type="hidden" name="csrf_token" value="{csrf_token}">
            <input type="hidden" name="mode" value="{'unblock' if all_social_blocked else 'block'}">
            <button type="submit" class="drawer-row">
                <div class="drawer-row-left">
                    <div class="row-ico amber">{SVG['lock']}</div>
                    <div>
                        <span class="row-title">Social Focus Lock</span>
                        <span class="row-sub">{'All social apps blocked' if all_social_blocked else 'Block FB, IG, YT, X'}</span>
                    </div>
                </div>
                <div class="sw-track {'on' if all_social_blocked else ''}"><div class="sw-thumb"></div></div>
            </button>
        </form>

        <form method="POST" action="/update_adblock" style="margin:0;">
            <input type="hidden" name="csrf_token" value="{csrf_token}">
            <button type="submit" class="drawer-row">
                <div class="drawer-row-left">
                    <div class="row-ico">{SVG['sync']}</div>
                    <div>
                        <span class="row-title">Threat & AdBlock Sync</span>
                        <span class="row-sub">Update 50k+ malware rules</span>
                    </div>
                </div>
            </button>
        </form>

        <div class="drawer-sec-lbl">Reports & Maintenance</div>

        <form method="POST" action="/send_email_now" style="margin:0;">
            <input type="hidden" name="csrf_token" value="{csrf_token}">
            <button type="submit" class="drawer-row">
                <div class="drawer-row-left">
                    <div class="row-ico">{SVG['mail']}</div>
                    <div>
                        <span class="row-title">Instant Email Backup</span>
                        <span class="row-sub">Send audit report to Gmail</span>
                    </div>
                </div>
            </button>
        </form>

        <a href="/export_csv" class="drawer-row">
            <div class="drawer-row-left">
                <div class="row-ico">{SVG['download']}</div>
                <div>
                    <span class="row-title">Export CSV Logs</span>
                    <span class="row-sub">Download traffic history</span>
                </div>
            </div>
        </a>

        <form method="POST" action="/clear_logs" style="margin:0;">
            <input type="hidden" name="csrf_token" value="{csrf_token}">
            <button type="submit" class="drawer-row">
                <div class="drawer-row-left">
                    <div class="row-ico amber">{SVG['trash']}</div>
                    <div>
                        <span class="row-title">Purge Activity Logs</span>
                        <span class="row-sub">Reset live & database logs</span>
                    </div>
                </div>
            </button>
        </form>

        <div style="margin-top:auto;padding-top:12px;">
            <form method="POST" action="/logout" style="margin:0;">
                <input type="hidden" name="csrf_token" value="{csrf_token}">
                <button type="submit" class="drawer-row" style="border-color:rgba(244,63,94,0.35);">
                    <div class="drawer-row-left">
                        <div class="row-ico rose">{SVG['logout']}</div>
                        <div>
                            <span class="row-title" style="color:#fda4af;">Lock & End Session</span>
                            <span class="row-sub">Sign out safely</span>
                        </div>
                    </div>
                </button>
            </form>
        </div>
    </div>

    <div class="appbar">
        <div class="app-title"><button class="menu-btn" onclick="toggleMenu()">{SVG['menu']}</button> AEGIS FIREWALL</div>
        <div class="right-badges">
            <button type="button" class="fs-mini" onclick="goFull()" title="Full Screen">{SVG['max']}</button>
            <div class="live-badge" id="live-pill"><span class="dot"></span><span id="live-txt">ACTIVE</span></div>
        </div>
    </div>

    <div class="container" id="mainScroll">
        {f"<div class='alert'>{safe_msg}</div>" if safe_msg else ""}

        <div class="hero">
            <div class="hero-left">
                <h2>{SVG['shield']} Zero-Trust Defense Active</h2>
                <p>Port {dns_port} • {'Cloudflare DoH' if doh_on else 'Standard DNS'} • {config.STATS['blocklist_count']} Threat Rules</p>
                <div class="meter-bar"><div class="meter-fill" id="meter-fill" style="width:{min(100, block_pct)}%;"></div></div>
            </div>
            <div class="hero-badge">
                <b id="blk-pct">{block_pct}%</b>
                <span>Shielded</span>
            </div>
        </div>

        <div class="stats">
            <div class="stat-box"><div class="stat-lbl">Down</div><div class="stat-val" id="rx">{config.STATS['rx_kbps']} KB/s</div></div>
            <div class="stat-box"><div class="stat-lbl">Up</div><div class="stat-val" id="tx">{config.STATS['tx_kbps']} KB/s</div></div>
            <div class="stat-box"><div class="stat-lbl">Data</div><div class="stat-val" id="mb">{config.STATS['total_mb']} MB</div></div>
            <div class="stat-box"><div class="stat-lbl">Queries</div><div class="stat-val" id="tq">{tq}</div></div>
            <div class="stat-box"><div class="stat-lbl">Blocked</div><div class="stat-val" id="bq" style="color:#fda4af;">{bq}</div></div>
            <div class="stat-box"><div class="stat-lbl">Rules</div><div class="stat-val" id="blc" style="color:#6ee7b7;">{config.STATS['blocklist_count']}</div></div>
        </div>

        <div id="tab-home" class="section active">
            <div class="card">
                <div class="card-hdr"><h3>{SVG['wifi']} Connected Wi-Fi / Local Devices</h3><span class="dev-badge">{len(devices)} Online</span></div>
                {devices_html}
            </div>
            <div class="card">
                <div class="card-hdr"><h3>{SVG['apps']} Top Active Apps</h3></div>
                <div id="top-apps">{top_apps_html}</div>
            </div>
            <div class="card">
                <div class="card-hdr">
                    <h3>{SVG['radar']} Live Network Transport</h3>
                    <button type="button" class="pause-btn" id="pauseBtn" onclick="togglePause()">Pause</button>
                    <div class="toolbar">
                        <input type="text" id="searchInput" placeholder="Filter by app or domain..." onkeyup="applyFilter()">
                        <select id="statusFilter" onchange="applyFilter()">
                            <option value="ALL">All</option>
                            <option value="ALLOWED">Allowed</option>
                            <option value="BLOCKED">Blocked</option>
                        </select>
                    </div>
                </div>
                <div class="feed-list" id="feed-list">{feed_html}</div>
            </div>
        </div>

        <div id="tab-shield" class="section">
            <div class="card">
                <h3>{SVG['shield']} Real-Time Threat & Custom DNS Shields</h3>
                <div class="app-grid" style="margin-top:12px;">
                    <div class="app-tile">
                        <div><b>Encrypted DoH</b><br><small style="color:#2dd4bf;">{'Cloudflare 1.1.1.1' if doh_on else 'Disabled'}</small></div>
                        <form method="POST" action="/toggle_setting" style="margin:0;">
                            <input type="hidden" name="csrf_token" value="{csrf_token}">
                            <input type="hidden" name="key" value="use_doh">
                            <button type="submit" style="background:none;border:none;padding:0;cursor:pointer;">
                                <div class="sw-track {'on' if doh_on else ''}"><div class="sw-thumb"></div></div>
                            </button>
                        </form>
                    </div>
                    <div class="app-tile">
                        <div><b>SafeSearch Lock</b><br><small style="color:#2dd4bf;">{'Strict Family Filter' if ss_on else 'Disabled'}</small></div>
                        <form method="POST" action="/toggle_setting" style="margin:0;">
                            <input type="hidden" name="csrf_token" value="{csrf_token}">
                            <input type="hidden" name="key" value="safe_search">
                            <button type="submit" style="background:none;border:none;padding:0;cursor:pointer;">
                                <div class="sw-track {'on' if ss_on else ''}"><div class="sw-thumb"></div></div>
                            </button>
                        </form>
                    </div>
                    <div class="app-tile">
                        <div><b>DDoS Flood Guard</b><br><small style="color:#2dd4bf;">{'Rate-Limiter Active' if rl_on else 'Disabled'}</small></div>
                        <form method="POST" action="/toggle_setting" style="margin:0;">
                            <input type="hidden" name="csrf_token" value="{csrf_token}">
                            <input type="hidden" name="key" value="rate_limit">
                            <button type="submit" style="background:none;border:none;padding:0;cursor:pointer;">
                                <div class="sw-track {'on' if rl_on else ''}"><div class="sw-thumb"></div></div>
                            </button>
                        </form>
                    </div>
                    <div class="app-tile">
                        <div><b>Gambling Shield</b><br><small style="color:#94a3b8;">Betting & Casino Block</small></div>
                        <form method="POST" action="/toggle_gambling" style="margin:0;">
                            <input type="hidden" name="csrf_token" value="{csrf_token}">
                            <input type="hidden" name="action" value="block">
                            <button type="submit" class="btn-block">ACTIVATE</button>
                        </form>
                    </div>
                </div>
            </div>
            <div class="card">
                <h3>{SVG['sync']} Phishing & Malware Threat Feed</h3>
                <p style="font-size:12px;color:var(--muted);">Sync 50,000+ latest malicious, phishing, and ad-tracker domains into your local sinkhole.</p>
                <form method="POST" action="/update_adblock">
                    <input type="hidden" name="csrf_token" value="{csrf_token}">
                    <button type="submit" class="btn-sm">Sync Threat Database</button>
                </form>
            </div>
        </div>

        <div id="tab-apps" class="section">
            <div class="card">
                <div class="card-hdr">
                    <h3>{SVG['clock']} App Blocker & Focus Timers</h3>
                    <span id="active-timer-badge" style="font-size:11px;color:#fcd34d;font-weight:700;"></span>
                </div>
                <div class="app-grid">{app_cards_html}</div>
            </div>
        </div>

        <div id="tab-rules" class="section">
            <div class="card">
                <h3>{SVG['ban']} Custom Domain Blocker</h3>
                <form method="POST" action="/block_domain" style="margin-top:10px;display:flex;gap:8px;">
                    <input type="hidden" name="csrf_token" value="{csrf_token}">
                    <input type="text" name="add_dom" placeholder="example.com" required style="flex:1;">
                    <button type="submit" class="btn-sm">Block</button>
                </form>
                <div class="chip-wrap">{dom_html}</div>
            </div>
            <div class="card">
                <h3>{SVG['lock']} Kernel IP Blocker</h3>
                <form method="POST" action="/block_ip" style="margin-top:10px;display:flex;gap:8px;">
                    <input type="hidden" name="csrf_token" value="{csrf_token}">
                    <input type="text" name="add_ip" placeholder="1.2.3.4" required style="flex:1;">
                    <button type="submit" class="btn-sm">Block IP</button>
                </form>
                <div class="chip-wrap">{ip_html}</div>
            </div>
        </div>

        <div id="tab-attacks" class="section">
            <div class="card">
                <h3>{SVG['alert']} Honeypot Intrusion Traps</h3>
                <table><thead><tr><th>Time</th><th>IP</th><th>Type</th><th>Method</th><th>Reason</th><th>Status</th></tr></thead>
                <tbody id="attack-body">{attacks_html}</tbody></table>
            </div>
            <div class="card">
                <h3>{SVG['radar']} System Audit Logs</h3>
                <table><thead><tr><th>Time</th><th>Target</th><th>Type</th><th>Status</th></tr></thead>
                <tbody id="logs-body">{logs_html}</tbody></table>
            </div>
        </div>
    </div>

    <nav class="bottom-nav">
        <button class="nav-item active" data-tab="home" onclick="showTab('home', this)">{SVG['radar']}<span>Transport</span></button>
        <button class="nav-item" data-tab="shield" onclick="showTab('shield', this)">{SVG['shield']}<span>Shields</span></button>
        <button class="nav-item" data-tab="apps" onclick="showTab('apps', this)">{SVG['apps']}<span>Apps</span></button>
        <button class="nav-item" data-tab="rules" onclick="showTab('rules', this)">{SVG['ban']}<span>Rules</span></button>
        <button class="nav-item" data-tab="attacks" onclick="showTab('attacks', this)">{SVG['alert']}<span>Logs</span></button>
    </nav>

    <script>
        const CSRF = "{csrf_token}";
        let isPaused = false;

        function goFull(){{
            const e = document.documentElement;
            if(!document.fullscreenElement && e.requestFullscreen){{
                e.requestFullscreen().catch(()=>{{}});
            }} else if(document.exitFullscreen){{
                document.exitFullscreen().catch(()=>{{}});
            }}
        }}
        function toggleMenu(){{
            const d = document.getElementById('drawer');
            const o = document.getElementById('overlay');
            d.classList.toggle('open');
            o.style.display = d.classList.contains('open') ? 'block' : 'none';
        }}
        function togglePause(){{
            isPaused = !isPaused;
            const btn = document.getElementById('pauseBtn');
            const txt = document.getElementById('live-txt');
            btn.innerText = isPaused ? 'Resume' : 'Pause';
            btn.classList.toggle('paused', isPaused);
            txt.innerText = isPaused ? 'PAUSED' : 'ACTIVE';
        }}
        function showTab(name, btn){{
            document.querySelectorAll('.section').forEach(s => s.classList.remove('active'));
            document.querySelectorAll('.nav-item').forEach(b => b.classList.remove('active'));
            const sec = document.getElementById('tab-' + name);
            if(sec) sec.classList.add('active');
            if(btn) btn.classList.add('active');
            sessionStorage.setItem('aegis_active_tab', name);
            const sc = document.getElementById('mainScroll');
            if(sc) sc.scrollTo({{top: 0, behavior: 'smooth'}});
        }}

        function startAppTimer(appKey, appTitle, mins){{
            const until = Date.now() + mins * 60000;
            localStorage.setItem('timer_' + appKey, JSON.stringify({{title: appTitle, until: until}}));
            const form = document.getElementById('app-form-' + appKey);
            if(form){{
                form.querySelector('input[name="action"]').value = 'block';
                form.submit();
            }}
        }}
        function checkTimers(){{
            const badge = document.getElementById('active-timer-badge');
            let activeMsg = '';
            for(let i = 0; i < localStorage.length; i++){{
                const k = localStorage.key(i);
                if(k && k.startsWith('timer_')){{
                    const appKey = k.replace('timer_', '');
                    const data = JSON.parse(localStorage.getItem(k) || '{{}}');
                    if(data.until && Date.now() >= data.until){{
                        localStorage.removeItem(k);
                        const form = document.getElementById('app-form-' + appKey);
                        if(form){{
                            form.querySelector('input[name="action"]').value = 'unblock';
                            form.submit();
                            return;
                        }}
                    }} else if(data.until){{
                        const rem = Math.ceil((data.until - Date.now()) / 60000);
                        activeMsg = data.title + ' locked (' + rem + 'm left)';
                    }}
                }}
            }}
            if(badge) badge.innerText = activeMsg;
        }}
        setInterval(checkTimers, 5000);
        checkTimers();

        window.addEventListener('DOMContentLoaded', () => {{
            const saved = sessionStorage.getItem('aegis_active_tab');
            if(saved){{
                const btn = document.querySelector('.nav-item[data-tab="' + saved + '"]');
                if(btn) showTab(saved, btn);
            }}
        }});

        function applyFilter(){{
            const q = (document.getElementById('searchInput').value || '').toLowerCase();
            const st = document.getElementById('statusFilter').value;
            document.querySelectorAll('#feed-list .feed-item').forEach(el => {{
                const txt = el.innerText.toLowerCase();
                const rowSt = el.getAttribute('data-status');
                const matchTxt = txt.includes(q);
                const matchSt = (st === 'ALL' || rowSt === st);
                el.style.display = (matchTxt && matchSt) ? '' : 'none';
            }});
        }}

        setInterval(async () => {{
            if(isPaused) return;
            try {{
                const res = await fetch('/api/live');
                if(!res.ok) return;
                const d = await res.json();
                document.getElementById('rx').innerText = d.stats.rx_kbps + ' KB/s';
                document.getElementById('tx').innerText = d.stats.tx_kbps + ' KB/s';
                document.getElementById('mb').innerText = d.stats.total_mb + ' MB';
                document.getElementById('tq').innerText = d.stats.total_queries;
                document.getElementById('bq').innerText = d.stats.blocked_queries;
                document.getElementById('blc').innerText = d.stats.blocklist_count;
                const pct = d.stats.total_queries > 0 ? ((d.stats.blocked_queries / d.stats.total_queries) * 100).toFixed(1) : '0.0';
                document.getElementById('blk-pct').innerText = pct + '%';
                document.getElementById('meter-fill').style.width = Math.min(100, pct) + '%';
            }} catch(e) {{}}
        }}, 2500);
    </script>
    </body></html>"""
