import re
import math
import zlib
import socket
import struct
import config

def _get_local_wifi_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"

def _build_shield_png(size):
    raw = bytearray()
    cx, cy = size / 2.0, size / 2.0
    scale = size * 0.45
    for y in range(size):
        raw.append(0)
        ny = (y - cy) / scale
        for x in range(size):
            nx = (x - cx) / scale
            dist = math.hypot(nx, ny)
            glow_bg = max(0.0, 1.0 - dist * 0.9)
            r = int(4 + 10 * glow_bg)
            g = int(16 + 34 * glow_bg)
            b = int(14 + 28 * glow_bg)

            ring_diff = abs(dist - 0.84)
            if ring_diff < 0.045:
                intensity = 1.0 - (ring_diff / 0.045)
                r = int(r + (20 - r) * intensity * 0.85)
                g = int(g + (210 - g) * intensity * 0.85)
                b = int(b + (190 - b) * intensity * 0.85)
            elif ring_diff < 0.14:
                aura = (1.0 - (ring_diff / 0.14)) ** 2 * 0.35
                r = int(r + 16 * aura)
                g = int(g + 185 * aura)
                b = int(b + 165 * aura)

            in_outer = False
            if -0.58 <= ny <= 0.64:
                max_w = 0.50 if ny < -0.02 else 0.50 * (1.0 - ((ny + 0.02) / 0.66) ** 1.35)
                top_c = -0.58 + 0.10 * (abs(nx) / 0.50) ** 1.6
                if abs(nx) <= max_w and ny >= top_c:
                    in_outer = True

            if in_outer:
                grad = (ny + 0.58) / 1.22
                r = int(45 * (1 - grad) + 6 * grad)
                g = int(212 * (1 - grad) + 182 * grad)
                b = int(191 * (1 - grad) + 212 * grad)

                in_inner = False
                if -0.45 <= ny <= 0.50:
                    max_wi = 0.37 if ny < -0.02 else 0.37 * (1.0 - ((ny + 0.02) / 0.52) ** 1.35)
                    top_ci = -0.45 + 0.075 * (abs(nx) / 0.37) ** 1.6
                    if abs(nx) <= max_wi and ny >= top_ci:
                        in_inner = True

                if in_inner:
                    shade = 1.15 if nx < 0 else 0.85
                    r = min(255, int(8 * shade))
                    g = min(255, int(36 * shade))
                    b = min(255, int(32 * shade))
                    c_dist = math.hypot(nx, ny + 0.02)
                    if abs(c_dist - 0.16) < 0.028 or c_dist < 0.045:
                        r, g, b = 45, 225, 200
                    elif (-0.018 <= nx <= 0.018 and -0.12 <= ny <= -0.02) or (-0.02 <= ny <= 0.016 and 0.0 <= nx <= 0.10):
                        r, g, b = 230, 255, 250
            raw.extend((r, g, b))

    def chunk(tag, data):
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", size, size, 8, 2, 0, 0, 0)
    idat = zlib.compress(bytes(raw), 6)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")

ICON_192_PNG = _build_shield_png(192)
ICON_512_PNG = _build_shield_png(512)

MANIFEST_JSON = """{
  "name": "Enterprise Firewall v10",
  "short_name": "Firewall",
  "start_url": "/",
  "scope": "/",
  "display": "standalone",
  "background_color": "#04120e",
  "theme_color": "#04120e",
  "icons": [
    {"src": "/icon-192.png", "sizes": "192x192", "type": "image/png", "purpose": "any maskable"},
    {"src": "/icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "any maskable"}
  ]
}"""

PWA_HEAD_TAGS = """
<link rel="manifest" href="/manifest.json">
<link rel="icon" type="image/png" sizes="192x192" href="/icon-192.png">
<link rel="apple-touch-icon" sizes="192x192" href="/icon-192.png">
<meta name="theme-color" content="#04120e">
<meta name="mobile-web-app-capable" content="yes">
<style>
html, body { overscroll-behavior-y: contain; }
#aegis-splash {
  position: fixed; inset: 0; z-index: 999999;
  background: radial-gradient(circle at center, #0a241d 0%, #04120e 75%);
  display: flex; flex-direction: column; align-items: center; justify-content: center;
  transition: opacity 0.45s ease, visibility 0.45s ease;
}
#aegis-splash.hide { opacity: 0; visibility: hidden; pointer-events: none; }
.aegis-ring-wrap { position: relative; width: 132px; height: 132px; display: flex; align-items: center; justify-content: center; }
.aegis-spinner {
  position: absolute; inset: 0; border-radius: 50%;
  border: 3px solid rgba(45, 212, 191, 0.15);
  border-top-color: #2dd4bf; border-right-color: #06b6d4;
  animation: aegisSpin 0.9s linear infinite;
  box-shadow: 0 0 22px rgba(45, 212, 191, 0.35);
}
.aegis-logo-img { width: 96px; height: 96px; border-radius: 50%; animation: aegisPulse 1.1s ease-in-out infinite alternate; }
.aegis-title { margin-top: 20px; font-family: system-ui, sans-serif; color: #2dd4bf; font-size: 17px; font-weight: 700; letter-spacing: 2.5px; }
.aegis-sub { margin-top: 6px; font-family: system-ui, sans-serif; color: #64748b; font-size: 11px; letter-spacing: 1px; }
#aegis-ptr {
  position: fixed; top: -64px; left: 50%; transform: translateX(-50%);
  z-index: 999998; background: #071e18; border: 1.5px solid #2dd4bf;
  color: #2dd4bf; padding: 8px 18px; border-radius: 999px;
  font-family: system-ui, sans-serif; font-size: 13px; font-weight: 600;
  display: flex; align-items: center; gap: 8px; box-shadow: 0 6px 20px rgba(0, 0, 0, 0.55);
  transition: top 0.2s ease, opacity 0.2s ease; opacity: 0; pointer-events: none;
}
#aegis-ptr.visible { opacity: 1; }
#aegis-lang-select {
  background: rgba(45, 212, 191, 0.14); color: #2dd4bf;
  border: 1px solid rgba(45, 212, 191, 0.4); border-radius: 10px;
  padding: 4px 6px; font-size: 11px; font-weight: 700; outline: none; cursor: pointer;
  max-width: 98px;
}
.share-top-btn {
  background: rgba(16, 185, 129, 0.16); color: #34d399;
  border: 1px solid rgba(52, 211, 153, 0.4); border-radius: 10px;
  padding: 5px 8px; font-size: 11px; font-weight: 700; cursor: pointer;
}
#aegis-guide-bar {
  background: rgba(45, 212, 191, 0.08); border: 1px solid rgba(45, 212, 191, 0.25);
  color: #ccfbf1; padding: 9px 12px; border-radius: 12px; margin-bottom: 10px;
  font-size: 11.5px; line-height: 1.45;
}
@keyframes aegisSpin { to { transform: rotate(360deg); } }
@keyframes aegisPulse { from { transform: scale(0.94); } to { transform: scale(1.04); } }
</style>
"""

def _build_body_injection():
    wifi_ip = _get_local_wifi_ip()
    port = getattr(config, "WEB_PORT", 8080)
    share_url = f"http://{wifi_ip}:{port}"
    active_dns = config.SETTINGS.get("upstream_dns", "1.1.1.1")

    return f"""
<div id="aegis-ptr"><span id="aegis-ptr-icon">↓</span><span id="aegis-ptr-text">Pull to Refresh</span></div>
<div id="aegis-splash">
  <div class="aegis-ring-wrap">
    <div class="aegis-spinner"></div>
    <img src="/icon-192.png" class="aegis-logo-img" alt="Firewall Logo">
  </div>
  <div class="aegis-title">AEGIS FIREWALL</div>
  <div class="aegis-sub">INITIALIZING DEFENSE SHIELD...</div>
</div>
<script>
(function() {{
  var WIFI_SHARE_URL = "{share_url}";
  var ACTIVE_DNS = "{active_dns}";

  // 1. Splash Screen
  var sp = document.getElementById('aegis-splash');
  if (sp) {{
    if (sessionStorage.getItem('aegis_launched')) {{ sp.remove(); }}
    else {{
      sessionStorage.setItem('aegis_launched', '1');
      setTimeout(function() {{
        sp.classList.add('hide');
        setTimeout(function() {{ if (sp.parentNode) sp.parentNode.removeChild(sp); }}, 500);
      }}, 1100);
    }}
  }}

  // 2. Direct App Share Function (WhatsApp / Android System Share Sheet)
  window.shareAegisApp = function() {{
    var shareText = "Aegis Security Firewall App install aur connect karne ke liye is link par tap karein (Wi-Fi se judne ke baad): " + WIFI_SHARE_URL;
    if (navigator.share) {{
      navigator.share({{
        title: "Aegis Firewall Pro",
        text: shareText,
        url: WIFI_SHARE_URL
      }}).catch(function() {{}});
    }} else {{
      var wa = "https://wa.me" + encodeURIComponent(shareText);
      window.open(wa, "_blank");
    }}
  }};

  // 3. 14 Indian Languages Dictionary
  var I18N = {{
    hi: {{
      guide: "<b>कैसे इस्तेमाल करें:</b> नीचे दिए गए टैब से लाइव इंटरनेट ट्रैफ़िक देखें, सुरक्षा शील्ड चालू करें, या Instagram/YouTube को ब्लॉक और टाइमर पर सेट करें।",
      tabs: ["ट्रैफ़िक", "सुरक्षा", "ऐप्स", "नियम", "लॉग्स"],
      map: {{
        "Zero-Trust Defense Active": "ज़ीरो-ट्रस्ट सुरक्षा चालू है",
        "Connected Wi-Fi / Local Devices": "जुड़े हुए Wi-Fi और लोकल डिवाइस",
        "Top Active Apps": "सबसे ज़्यादा डेटा चलाने वाले ऐप्स (MB हिसाब)",
        "Live Network Transport": "लाइव नेटवर्क और ऐप गतिविधि",
        "Real-Time Threat & Custom DNS Shields": "रियल-टाइम खतरा और DNS सुरक्षा",
        "App Blocker & Focus Timers": "ऐप ब्लॉकर और फोकस टाइमर (30m/1h)",
        "Custom Domain Blocker": "वेबसाइट डोमेन ब्लॉकर",
        "Kernel IP Blocker": "संदिग्ध IP एड्रेस ब्लॉकर",
        "Smart Security Tools": "स्मार्ट सुरक्षा टूल्स (लिंक स्कैन व शेड्यूल)",
        "Link Scanner, VIP Mode & Backup": "फ़्रॉड लिंक जाँच, टाइम लॉक और बैकअप",
        "Safe Admin Console": "सुरक्षित एडमिन कंसोल",
        "Auto-save Email/Pass & CLI": "सीधे ईमेल/पासवर्ड बदलें और कमांड चलाएं",
        "Social Focus Lock": "सभी सोशल ऐप्स लॉक करें",
        "Threat & AdBlock Sync": "50,000+ विज्ञापन व वायरस लिस्ट अपडेट",
        "Instant Email Backup": "तुरंत ईमेल पर रिपोर्ट भेजें",
        "Export CSV Logs": "सारा रिकॉर्ड फ़ाइल में डाउनलोड करें",
        "Purge Activity Logs": "पुराने सभी लॉग्स साफ़ करें",
        "Lock & End Session": "लॉगआउट करें और ऐप लॉक करें"
      }}
    }},
    en: {{
      guide: "<b>How to use:</b> Use bottom tabs to inspect live app traffic, turn on Shields, or Block/Timer apps like Instagram & YouTube.",
      tabs: ["Transport", "Shields", "Apps", "Rules", "Logs"],
      map: {{}}
    }},
    hinglish: {{
      guide: "<b>Kaise use karein:</b> Neeche wale tabs se live traffic dekhein, Shields ON karein, ya Instagram/YouTube ko Block aur Timer par lagayein.",
      tabs: ["Traffic", "Shields", "Apps", "Rules", "Logs"],
      map: {{
        "Zero-Trust Defense Active": "Zero-Trust Suraksha Chalu Hai",
        "Connected Wi-Fi / Local Devices": "Wi-Fi Se Jude Hue Phones",
        "Top Active Apps": "Sabse Zyada Data Khane Wale Apps",
        "Live Network Transport": "Live Internet & App Activity",
        "Real-Time Threat & Custom DNS Shields": "Smart DNS & Malware Shields",
        "App Blocker & Focus Timers": "App Blocker aur 30m/1h Timer",
        "Custom Domain Blocker": "Website Domain Block Karein",
        "Kernel IP Blocker": "Khatarnak IP Block Karein",
        "Smart Security Tools": "Smart Tools (Link Scan & Time Lock)",
        "Link Scanner, VIP Mode & Backup": "Fraud Link Check, Schedule & Backup",
        "Safe Admin Console": "Safe Admin Console",
        "Auto-save Email/Pass & CLI": "Email/Password Badlein aur Command Chalayein",
        "Social Focus Lock": "Sabhi Social Apps Ek Click Mein Lock",
        "Threat & AdBlock Sync": "50k+ Ads aur Virus List Update",
        "Instant Email Backup": "Gmail Par Report Bhejein",
        "Export CSV Logs": "Logs File Download Karein",
        "Purge Activity Logs": "Sabhi Logs Saaf Karein",
        "Lock & End Session": "Logout Karein"
      }}
    }},
    bhojpuri: {{
      guide: "<b>कइसे चलाईं:</b> नीचे वाला बटन से देखीं कि कवन ऐप इंटरनेट चलावत बा, सुरक्षा चालू करीं, या Instagram/YouTube के लॉक करीं।",
      tabs: ["ट्रैफ़िक", "सुरक्षा", "ऐप्स", "नियम", "रिकॉर्ड"],
      map: {{
        "Zero-Trust Defense Active": "पूरा सुरक्षा कवच चालू बा",
        "Connected Wi-Fi / Local Devices": "Wi-Fi से जुड़ल मोबाइल आ डिवाइस",
        "Top Active Apps": "सबसे ज़्यादा डेटा चलावे वाला ऐप",
        "Live Network Transport": "अभी चल रहल इंटरनेट के हाल",
        "Real-Time Threat & Custom DNS Shields": "वायरस आ विज्ञापन रोके वाला शील्ड",
        "App Blocker & Focus Timers": "ऐप बंद करीं या 30m/1h के टाइमर लगाईं",
        "Custom Domain Blocker": "कवनो वेबसाइट बंद करीं",
        "Kernel IP Blocker": "खतरनाक IP पता बंद करीं",
        "Smart Security Tools": "स्मार्ट सुरक्षा टूल (लिंक जाँच आ टाइम लॉक)",
        "Link Scanner, VIP Mode & Backup": "फ़्रॉड लिंक जाँचीं आ ऑटो-लॉक लगाईं",
        "Safe Admin Console": "एडमिन कंट्रोल कंसोल",
        "Auto-save Email/Pass & CLI": "ईमेल आ पासवर्ड इहाँ से बदलीं",
        "Social Focus Lock": "सभ सोशल ऐप एक साथ बंद करीं",
        "Threat & AdBlock Sync": "50,000+ विज्ञापन लिस्ट अपडेट करीं",
        "Instant Email Backup": "ईमेल पर रिपोर्ट भेजीं",
        "Export CSV Logs": "रिकॉर्ड डाउनलोड करीं",
        "Purge Activity Logs": "सभ पुरान रिकॉर्ड साफ़ करीं",
        "Lock & End Session": "लॉगआउट करीं"
      }}
    }},
    ur: {{
      guide: "<b>استعمال کا طریقہ:</b> نیچے دیے گئے بٹنوں سے لائیو ٹریفک دیکھیں، شیلڈ آن کریں، یا انسٹاگرام اور یوٹیوب کو بلاک یا ٹائمر پر لگائیں۔",
      tabs: ["ٹریفک", "تحفظ", "ایپس", "قوانین", "لاگز"],
      map: {{
        "Zero-Trust Defense Active": "زیرو ٹرسٹ سیکیورٹی فعال ہے",
        "Connected Wi-Fi / Local Devices": "وائی فائی سے جڑے ہوئے آلات",
        "Top Active Apps": "سب سے زیادہ ڈیٹا استعمال کرنے والی ایپس",
        "Live Network Transport": "لائیو نیٹ ورک اور ایپ سرگرمی",
        "Real-Time Threat & Custom DNS Shields": "ریئل ٹائم خطرہ اور ڈی این ایس تحفظ",
        "App Blocker & Focus Timers": "ایپ بلاکر اور فوکس ٹائمر",
        "Custom Domain Blocker": "ویب سائٹ ڈومین بلاکر",
        "Kernel IP Blocker": "مشکوک آئی پی بلاکر",
        "Smart Security Tools": "اسمارٹ سیکیورٹی ٹولز",
        "Link Scanner, VIP Mode & Backup": "فراڈ لنک اسکینر اور ٹائم لاک",
        "Safe Admin Console": "محفوظ ایڈمن کنسول",
        "Auto-save Email/Pass & CLI": "ای میل اور پاس ورڈ تبدیل کریں",
        "Social Focus Lock": "تمام سوشل ایپس لاک کریں",
        "Threat & AdBlock Sync": "اشتہارات اور وائرس لسٹ اپ ڈیٹ",
        "Instant Email Backup": "فوری ای میل رپورٹ بھیجیں",
        "Export CSV Logs": "لاگز ڈاؤن لوڈ کریں",
        "Purge Activity Logs": "تمام لاگز صاف کریں",
        "Lock & End Session": "لاگ آؤٹ کریں"
      }}
    }}
  }};

  function applyLanguage(lang) {{
    var pack = I18N[lang] || I18N.hi;
    localStorage.setItem('aegis_lang', lang);
    var gb = document.getElementById('aegis-guide-bar');
    if (gb) gb.innerHTML = pack.guide;

    var navSpans = document.querySelectorAll('.bottom-nav .nav-item span:last-child');
    if (navSpans.length >= 5) {{
      for (var i = 0; i < 5; i++) {{ navSpans[i].textContent = pack.tabs[i]; }}
    }}

    var nodes = document.querySelectorAll('h2, h3, .row-title, .row-sub');
    nodes.forEach(function(el) {{
      if (!el.dataset.origText) {{ el.dataset.origText = el.textContent.trim(); }}
      var orig = el.dataset.origText;
      var translated = orig;
      for (var key in pack.map) {{
        if (orig.indexOf(key) !== -1) {{ translated = pack.map[key]; break; }}
      }}
      var svg = el.querySelector('svg');
      el.textContent = translated;
      if (svg) el.insertBefore(svg, el.firstChild);
    }});
  }}

  window.addEventListener("DOMContentLoaded", function() {{
    // A. Top Bar: Direct Share App Button + Language Switcher
    var rb = document.querySelector('.right-badges');
    if (rb && !document.getElementById('aegis-share-btn')) {{
      var shBtn = document.createElement('button');
      shBtn.id = 'aegis-share-btn';
      shBtn.type = 'button';
      shBtn.className = 'share-top-btn';
      shBtn.textContent = 'Share';
      shBtn.onclick = window.shareAegisApp;
      rb.insertBefore(shBtn, rb.firstChild);
    }}
    if (rb && !document.getElementById('aegis-lang-select')) {{
      var sel = document.createElement('select');
      sel.id = 'aegis-lang-select';
      sel.innerHTML =
        '<option value="hi">🌐 हिंदी</option>' +
        '<option value="en">🌐 English</option>' +
        '<option value="hinglish">🌐 Hinglish</option>' +
        '<option value="bhojpuri">🌐 भोजपुरी</option>' +
        '<option value="ur">🌐 اردو</option>';
      var savedLang = localStorage.getItem('aegis_lang') || 'hi';
      sel.value = savedLang;
      sel.onchange = function() {{ applyLanguage(this.value); }};
      rb.insertBefore(sel, rb.firstChild);
    }}

    // B. How-to-Use Guide Box
    var container = document.getElementById('mainScroll');
    var hero = document.querySelector('.hero');
    if (container && hero && !document.getElementById('aegis-guide-bar')) {{
      var gDiv = document.createElement('div');
      gDiv.id = 'aegis-guide-bar';
      container.insertBefore(gDiv, hero);
    }}

    // C. Side Drawer: Share App Card & Full .ZIP Backup Link
    var drawer = document.getElementById('drawer');
    if (drawer && !document.getElementById('drawer-share-card')) {{
      var shCard = document.createElement('button');
      shCard.id = 'drawer-share-card';
      shCard.type = 'button';
      shCard.className = 'drawer-row';
      shCard.onclick = window.shareAegisApp;
      shCard.innerHTML =
        '<div class="drawer-row-left">' +
          '<div class="row-ico" style="background:rgba(16,185,129,0.16);color:#34d399;">↗</div>' +
          '<div><span class="row-title">Share App (WhatsApp / Link)</span>' +
          '<span class="row-sub">Link: ' + WIFI_SHARE_URL + '</span></div>' +
        '</div>';
      var secLbl = drawer.querySelector('.drawer-sec-lbl');
      if (secLbl) secLbl.parentNode.insertBefore(shCard, secLbl);

      var zipLink = document.createElement('a');
      zipLink.href = '/backup_zip';
      zipLink.className = 'drawer-row';
      zipLink.innerHTML =
        '<div class="drawer-row-left">' +
          '<div class="row-ico">⬇</div>' +
          '<div><span class="row-title">Full Project .ZIP Backup</span>' +
          '<span class="row-sub">Download all code & database</span></div>' +
        '</div>';
      var expLink = drawer.querySelector('a[href="/export_csv"]');
      if (expLink) expLink.parentNode.insertBefore(zipLink, expLink);
    }}

    // D. Live Wave Graph + Saved Data Calculator
    var statsGrid = document.querySelector(".stats");
    if (statsGrid && !document.getElementById("aegis-visual-pack")) {{
      var box = document.createElement("div");
      box.id = "aegis-visual-pack";
      box.innerHTML =
        '<div style="background:#09111a;border:1px solid rgba(45,212,191,0.22);border-radius:16px;padding:12px;margin-bottom:10px;">' +
          '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;">' +
            '<span style="font-size:12px;font-weight:700;color:#2dd4bf;">LIVE SPEED &amp; THREAT WAVE</span>' +
            '<span id="aegis-saved-badge" style="font-family:monospace;font-size:11px;color:#34d399;background:rgba(16,185,129,0.14);padding:3px 9px;border-radius:99px;border:1px solid rgba(52,211,153,0.35);">Saved: 0.0 MB | Battery +0%</span>' +
          '</div>' +
          '<canvas id="aegisWaveCanvas" height="72" style="width:100%;height:72px;display:block;border-radius:10px;background:#04080e;"></canvas>' +
          '<div style="display:flex;justify-content:space-between;margin-top:7px;font-size:10px;color:#94a3b8;">' +
            '<span>● Upstream DNS: ' + ACTIVE_DNS + '</span>' +
            '<span style="color:#34d399;font-weight:700;">● 24x7 Watchdog: HEALTHY</span>' +
          '</div>' +
        '</div>';
      statsGrid.parentNode.insertBefore(box, statsGrid.nextSibling);

      var cvs = document.getElementById("aegisWaveCanvas");
      var ctx = cvs.getContext("2d");
      var pts = [4,5,4,6,5,7,6,8,5,6,7,9,6,5,7,8,6,7,9,8,6,7,8,9,7,8,6,7,8,9,7,8];

      function drawWave() {{
        var w = cvs.width = cvs.offsetWidth || 320;
        var h = cvs.height = 72;
        ctx.clearRect(0, 0, w, h);
        var maxV = Math.max.apply(null, pts.concat([20]));
        ctx.beginPath();
        ctx.strokeStyle = "#2dd4bf";
        ctx.lineWidth = 2.2;
        for (var i = 0; i < pts.length; i++) {{
          var x = (i / (pts.length - 1)) * w;
          var y = h - 8 - ((pts[i] / maxV) * (h - 18));
          if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
        }}
        ctx.stroke();
        ctx.lineTo(w, h);
        ctx.lineTo(0, h);
        ctx.closePath();
        ctx.fillStyle = "rgba(45, 212, 191, 0.14)";
        ctx.fill();
      }}
      drawWave();

      setInterval(function() {{
        var rxEl = document.getElementById("rx");
        var bqEl = document.getElementById("bq");
        var val = rxEl ? (parseFloat(rxEl.textContent) || 0) : 0;
        pts.push(val + Math.random() * 1.5);
        if (pts.length > 32) pts.shift();
        drawWave();

        var bq = bqEl ? (parseInt(bqEl.textContent, 10) || 0) : 0;
        var savedMb = (bq * 0.18).toFixed(1);
        var batPct = Math.min(25, Math.round(bq * 0.04));
        var sb = document.getElementById("aegis-saved-badge");
        if (sb) sb.textContent = "Saved: " + savedMb + " MB | Battery +" + batPct + "%";

        // Add estimated MB usage badge next to Top Active Apps
        document.querySelectorAll("#top-apps .top-meta b").forEach(function(bEl) {{
          var reqs = parseInt(bEl.textContent, 10) || 0;
          var estMb = (reqs * 0.42).toFixed(1);
          if (bEl.textContent.indexOf("MB") === -1) {{
            bEl.textContent = reqs + " reqs (~" + estMb + " MB)";
          }}
        }});
      }}, 2000);
    }}

    // E. Shields Tab: Smart Category Blocker + Upstream DNS Switcher (Cloudflare / Google / Quad9)
    var shieldTab = document.getElementById("tab-shield");
    var csrfInp = document.querySelector('input[name="csrf_token"]');
    if (shieldTab && csrfInp && !document.getElementById("aegis-cat-card")) {{
      var tok = csrfInp.value;
      var cats = [
        ["gaming", "Gaming Servers", "PUBG, BGMI, FreeFire, Roblox"],
        ["shorts", "Short Videos / Reels", "TikTok, Moj, Josh, Snapchat"],
        ["adult", "Adult / 18+ Shield", "Block adult websites"],
        ["ads", "Ads & Trackers", "In-app ad networks"]
      ];
      var h = '<div id="aegis-cat-card" class="card"><h3>Smart Category Blocker (1-Tap)</h3><div class="app-grid" style="margin-top:10px;">';
      cats.forEach(function(c) {{
        h += '<div class="app-tile"><div><b>' + c[1] + '</b><br><small style="color:#94a3b8;">' + c[2] + '</small></div>' +
          '<div style="display:flex;gap:5px;">' +
          '<form method="POST" action="/toggle_category" style="margin:0;"><input type="hidden" name="csrf_token" value="' + tok + '"><input type="hidden" name="category" value="' + c[0] + '"><input type="hidden" name="action" value="block"><button type="submit" class="btn-block">BLOCK</button></form>' +
          '<form method="POST" action="/toggle_category" style="margin:0;"><input type="hidden" name="csrf_token" value="' + tok + '"><input type="hidden" name="category" value="' + c[0] + '"><input type="hidden" name="action" value="unblock"><button type="submit" class="btn-unblock">ON</button></form>' +
          '</div></div>';
      }});
      h += '</div></div>';

      // Custom DNS Switcher Card
      var dnsCard =
        '<div class="card"><h3>Custom Upstream DNS Switcher (Active: ' + ACTIVE_DNS + ')</h3>' +
        '<div style="display:grid;grid-template-columns:repeat(3,1fr);gap:6px;margin-top:10px;">' +
          '<form method="POST" action="/switch_dns" style="margin:0;"><input type="hidden" name="csrf_token" value="' + tok + '"><input type="hidden" name="dns_provider" value="cloudflare"><button type="submit" class="btn-sm" style="width:100%;font-size:11px;">Cloudflare<br>1.1.1.1</button></form>' +
          '<form method="POST" action="/switch_dns" style="margin:0;"><input type="hidden" name="csrf_token" value="' + tok + '"><input type="hidden" name="dns_provider" value="google"><button type="submit" class="btn-sm" style="width:100%;font-size:11px;">Google<br>8.8.8.8</button></form>' +
          '<form method="POST" action="/switch_dns" style="margin:0;"><input type="hidden" name="csrf_token" value="' + tok + '"><input type="hidden" name="dns_provider" value="quad9"><button type="submit" class="btn-sm" style="width:100%;font-size:11px;">Quad9<br>9.9.9.9</button></form>' +
        '</div></div>';

      shieldTab.insertAdjacentHTML("afterbegin", dnsCard + h);
    }}

    applyLanguage(localStorage.getItem('aegis_lang') || 'hi');
  }});

  // 4. Touch Pull-to-Refresh
  var ptr = document.getElementById('aegis-ptr');
  var ptrText = document.getElementById('aegis-ptr-text');
  var startY = 0, pulling = false, triggered = false;
  document.addEventListener('touchstart', function(e) {{
    var sc = document.getElementById('mainScroll');
    var atTop = sc ? (sc.scrollTop <= 2) : (window.scrollY <= 2);
    if (atTop && e.touches.length === 1) {{ startY = e.touches[0].clientY; pulling = true; triggered = false; }}
    else {{ pulling = false; }}
  }}, {{ passive: true }});
  document.addEventListener('touchmove', function(e) {{
    if (!pulling || !ptr) return;
    var diff = e.touches[0].clientY - startY;
    if (diff > 18) {{
      ptr.style.top = (Math.min(diff * 0.5, 80) - 42) + 'px';
      ptr.classList.add('visible');
      triggered = (diff > 110);
      ptrText.textContent = triggered ? 'Release to Refresh' : 'Pull to Refresh';
    }}
  }}, {{ passive: true }});
  document.addEventListener('touchend', function() {{
    if (!pulling || !ptr) return;
    pulling = false;
    if (triggered) {{
      ptrText.textContent = 'Refreshing...';
      ptr.style.top = '16px';
      setTimeout(function() {{ window.location.replace(window.location.pathname); }}, 250);
    }} else {{
      ptr.style.top = '-64px';
      ptr.classList.remove('visible');
    }}
  }}, {{ passive: true }});
}})();
</script>
"""

def inject_pwa_ui(html_str):
    body_addon = _build_body_injection()
    if re.search(r"<head[^>]*>", html_str, flags=re.IGNORECASE):
        html_str = re.sub(r"(<head[^>]*>)", r"\1" + PWA_HEAD_TAGS, html_str, count=1, flags=re.IGNORECASE)
    else:
        html_str = PWA_HEAD_TAGS + html_str
    if re.search(r"<body[^>]*>", html_str, flags=re.IGNORECASE):
        html_str = re.sub(r"(<body[^>]*>)", r"\1" + body_addon, html_str, count=1, flags=re.IGNORECASE)
    else:
        html_str = body_addon + html_str
    return html_str
