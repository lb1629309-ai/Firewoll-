# login_view.py - Custom SVG App Logo & Radar HUD Login

# Home Screen & Browser Tab App Icon (Data URI SVG)
APP_FAVICON = "data:image/svg+xml,%3Csvg xmlns='http://w3.org' viewBox='0 0 64 64'%3E%3Crect width='64' height='64' rx='16' fill='%23020408'/%3E%3Cpath d='M32 6L12 15V30C12 44.5 20.5 56.8 32 60C43.5 56.8 52 44.5 52 30V15L32 6Z' fill='%2310b981' fill-opacity='0.25' stroke='%2334d399' stroke-width='4'/%3E%3Ccircle cx='32' cy='31' r='9' stroke='%2338bdf8' stroke-width='3'/%3E%3C/svg%3E"

# Mini Logo for Top Bar
MINI_LOGO_SVG = """<svg width="20" height="20" viewBox="0 0 64 64" fill="none" xmlns="http://w3.org" style="vertical-align:middle;margin-right:6px;">
<path d="M32 4L10 14V30C10 45.5 19.4 58.6 32 62C44.6 58.6 54 45.5 54 30V14L32 4Z" fill="#10b981" fill-opacity="0.25" stroke="#34d399" stroke-width="4.5"/>
<circle cx="32" cy="31" r="9" stroke="#38bdf8" stroke-width="4"/>
</svg>"""

# Main Center Radar App Logo
MAIN_APP_LOGO_SVG = """<svg width="44" height="44" viewBox="0 0 64 64" fill="none" xmlns="http://w3.org">
<defs>
    <linearGradient id="aegisGrad" x1="0" y1="0" x2="64" y2="64" gradientUnits="userSpaceOnUse">
        <stop offset="0%" stop-color="#34d399"/>
        <stop offset="100%" stop-color="#38bdf8"/>
    </linearGradient>
</defs>
<path d="M32 4L10 14V30C10 45.5 19.4 58.6 32 62C44.6 58.6 54 45.5 54 30V14L32 4Z" fill="url(#aegisGrad)" fill-opacity="0.22" stroke="url(#aegisGrad)" stroke-width="3.5" stroke-linejoin="round"/>
<circle cx="32" cy="31" r="10" stroke="#38bdf8" stroke-width="2.5" stroke-dasharray="4 2"/>
<path d="M32 25V31L36 34" stroke="#ffffff" stroke-width="2.5" stroke-linecap="round"/>
</svg>"""

LOGIN_HTML_TEMPLATE = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <title>Aegis Firewall • Fixed Login</title>
    <meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=1, user-scalable=no">
    <meta name="theme-color" content="#020408">
    <link rel="icon" type="image/svg+xml" href="{APP_FAVICON}">
    <link rel="apple-touch-icon" href="{APP_FAVICON}">
    <style>
        *{{box-sizing:border-box;margin:0;padding:0;-webkit-tap-highlight-color:transparent;}}
        html,body{{
            position:fixed;
            inset:0;
            width:100vw;
            height:100dvh;
            overflow:hidden;
            font-family:'Segoe UI',system-ui,-apple-system,sans-serif;
            background:#020408;
            background-image:
                radial-gradient(circle at 50% 8%, rgba(16,185,129,0.22), transparent 55%),
                radial-gradient(circle at 90% 92%, rgba(56,189,248,0.14), transparent 50%);
            color:#f8fafc;
            display:flex;
            flex-direction:column;
            justify-content:space-between;
        }}
        .top-bar{{
            width:100%;
            height:54px;
            padding:0 18px;
            display:flex;
            justify-content:space-between;
            align-items:center;
            border-bottom:1px solid rgba(52,211,153,0.16);
            background:rgba(6,10,18,0.85);
            flex-shrink:0;
        }}
        .brand{{display:flex;align-items:center;font-size:13px;font-weight:800;letter-spacing:1px;color:#34d399;}}
        .fs-btn{{
            background:rgba(56,189,248,0.12);border:1px solid rgba(56,189,248,0.35);
            color:#38bdf8;padding:6px 12px;border-radius:99px;font-size:11px;font-weight:700;cursor:pointer;
        }}
        .main-area{{
            width:100%;
            flex:1;
            display:flex;
            flex-direction:column;
            justify-content:center;
            padding:16px 22px;
            overflow:hidden;
        }}
        .radar{{
            width:82px;height:82px;
            margin:0 auto 14px;
            border-radius:50%;
            background:radial-gradient(circle, rgba(16,185,129,0.28), rgba(6,182,212,0.06) 70%);
            border:1.5px solid rgba(52,211,153,0.55);
            display:flex;align-items:center;justify-content:center;
            position:relative;
            box-shadow:0 0 30px rgba(16,185,129,0.3);
        }}
        .radar::after{{
            content:'';position:absolute;inset:-6px;border-radius:50%;
            border:1.5px dashed rgba(56,189,248,0.4);
            animation:spin 12s linear infinite;
        }}
        @keyframes spin{{100%{{transform:rotate(360deg);}}}}
        h1{{
            text-align:center;font-size:23px;font-weight:900;letter-spacing:0.5px;
            background:linear-gradient(90deg,#34d399,#38bdf8);
            -webkit-background-clip:text;-webkit-text-fill-color:transparent;
            margin-bottom:4px;
        }}
        .sub{{text-align:center;font-size:12px;color:#94a3b8;margin-bottom:22px;}}
        .err{{
            background:rgba(244,63,94,0.16);border:1px solid rgba(244,63,94,0.55);
            color:#fda4af;padding:10px 12px;border-radius:12px;
            font-size:12px;margin-bottom:14px;font-weight:600;text-align:center;
        }}
        .field{{position:relative;margin-bottom:14px;width:100%;}}
        .field label{{display:block;font-size:10px;color:#94a3b8;margin:0 0 5px 4px;font-weight:700;letter-spacing:0.6px;}}
        .field input{{
            width:100%;padding:14px 44px 14px 15px;
            border-radius:14px;border:1px solid #1e293b;
            background:rgba(10,15,24,0.95);color:#f8fafc;font-size:14px;
        }}
        .field input:focus{{outline:none;border-color:#10b981;box-shadow:0 0 0 3px rgba(16,185,129,0.2);}}
        .eye-btn{{
            position:absolute;right:14px;bottom:13px;
            background:none;border:none;color:#94a3b8;
            font-size:17px;cursor:pointer;
        }}
        .unlock-btn{{
            width:100%;padding:15px;margin-top:8px;
            border-radius:14px;border:none;
            background:linear-gradient(135deg,#10b981,#0284c7);
            color:#fff;font-weight:800;font-size:14px;letter-spacing:0.6px;
            cursor:pointer;box-shadow:0 10px 26px rgba(16,185,129,0.3);
        }}
        .sec-foot{{
            width:100%;height:42px;
            display:flex;align-items:center;justify-content:center;
            border-top:1px solid rgba(255,255,255,0.06);
            font-size:10px;color:#64748b;letter-spacing:0.5px;
            background:rgba(6,10,18,0.85);
            flex-shrink:0;
        }}
    </style>
</head>
<body>
    <div class="top-bar">
        <span class="brand">{MINI_LOGO_SVG} AEGIS ZERO-TRUST</span>
        <button type="button" class="fs-btn" onclick="goFull()">⛶ Full Screen</button>
    </div>

    <div class="main-area">
        <div class="radar">{MAIN_APP_LOGO_SVG}</div>
        <h1>AEGIS FIREWALL PRO</h1>
        <p class="sub">Fixed Local Defense Console</p>
        __ERR_BLOCK__
        <form method="POST" action="/login">
            <div class="field">
                <label>ADMIN EMAIL ADDRESS</label>
                <input type="email" name="email" placeholder="admin@gmail.com" required autocomplete="email">
            </div>
            <div class="field">
                <label>MASTER PASSWORD</label>
                <input type="password" id="pwdBox" name="password" placeholder="••••••••••••" required>
                <button type="button" class="eye-btn" onclick="togglePwd()">👁️</button>
            </div>
            <button type="submit" class="unlock-btn">UNLOCK COMMAND CENTER →</button>
        </form>
    </div>

    <div class="sec-foot">🔒 PBKDF2-SHA256 • 127.0.0.1 LOCALHOST LOCKED</div>

    <script>
        function togglePwd(){{
            const p = document.getElementById('pwdBox');
            p.type = (p.type === 'password') ? 'text' : 'password';
        }}
        function goFull(){{
            const el = document.documentElement;
            if(!document.fullscreenElement && el.requestFullscreen){{
                el.requestFullscreen().catch(()=>{{}});
            }} else if(document.exitFullscreen){{
                document.exitFullscreen().catch(()=>{{}});
            }}
        }}
    </script>
</body>
</html>"""

def build_login_html(err=""):
    err_msg = "<div class='err'>⛔ Too many failed attempts! Locked for 10 mins.</div>" if err == "locked" else (
              "<div class='err'>❌ Invalid Admin Email or Password!</div>" if err == "1" else "")
    return LOGIN_HTML_TEMPLATE.replace("__ERR_BLOCK__", err_msg)
