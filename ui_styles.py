DASHBOARD_CSS = """
:root{
    --bg:#03070b;--surface:#09111a;--surface-2:#0f1926;
    --border:rgba(45,212,191,0.16);--emerald:#10b981;--teal:#2dd4bf;--cyan:#38bdf8;
    --rose:#f43f5e;--amber:#f59e0b;--text:#f8fafc;--muted:#94a3b8;
}
*{box-sizing:border-box;-webkit-tap-highlight-color:transparent;}
html,body{
    position:fixed;inset:0;width:100vw;height:100dvh;overflow:hidden;
    font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;
    background:var(--bg);
    background-image:radial-gradient(circle at 85% 0%,rgba(45,212,191,0.09),transparent 45%),
                     radial-gradient(circle at 10% 35%,rgba(56,189,248,0.06),transparent 45%);
    color:var(--text);margin:0;padding:0;display:flex;flex-direction:column;
}
.ico-svg{width:17px;height:17px;stroke:currentColor;stroke-width:2;fill:none;stroke-linecap:round;stroke-linejoin:round;flex-shrink:0;}
.appbar{
    width:100%;height:56px;background:rgba(5,10,16,0.96);
    padding:0 14px;display:flex;align-items:center;justify-content:space-between;
    border-bottom:1px solid var(--border);flex-shrink:0;z-index:100;
}
.menu-btn{
    background:rgba(45,212,191,0.08);border:1px solid var(--border);
    color:var(--teal);padding:7px 9px;border-radius:12px;margin-right:10px;
    display:flex;align-items:center;justify-content:center;cursor:pointer;
}
.app-title{font-size:15px;font-weight:800;display:flex;align-items:center;letter-spacing:0.4px;}
.right-badges{display:flex;align-items:center;gap:8px;}
.fs-mini{
    background:rgba(56,189,248,0.1);border:1px solid rgba(56,189,248,0.3);
    color:var(--cyan);padding:6px 8px;border-radius:10px;cursor:pointer;
    display:flex;align-items:center;justify-content:center;
}
.live-badge{
    display:flex;align-items:center;gap:6px;font-size:10px;padding:5px 10px;
    border-radius:99px;background:rgba(16,185,129,0.12);color:#34d399;
    border:1px solid rgba(52,211,153,0.35);font-weight:700;letter-spacing:0.6px;
}
.dot{width:7px;height:7px;border-radius:50%;background:#10b981;box-shadow:0 0 8px #10b981;animation:pulse 1.6s infinite;}
@keyframes pulse{0%,100%{opacity:1;}50%{opacity:0.35;}}

/* Native App Side Drawer */
.drawer-overlay{display:none;position:fixed;inset:0;background:rgba(0,0,0,0.82);backdrop-filter:blur(6px);z-index:199;}
.drawer{
    position:fixed;top:0;left:-86vw;width:82vw;max-width:310px;height:100dvh;
    background:#060c13;z-index:200;transition:0.25s cubic-bezier(0.4,0,0.2,1);
    padding:18px 14px;border-right:1px solid var(--border);overflow-y:auto;
    display:flex;flex-direction:column;
}
.drawer.open{left:0;}
.drawer-profile{
    display:flex;align-items:center;gap:11px;padding:12px;
    background:linear-gradient(135deg,rgba(45,212,191,0.12),rgba(15,25,38,0.9));
    border:1px solid var(--border);border-radius:16px;margin-bottom:14px;
}
.avatar-circle{
    width:40px;height:40px;border-radius:12px;background:rgba(45,212,191,0.18);
    border:1px solid var(--teal);color:var(--teal);display:flex;align-items:center;justify-content:center;
}
.drawer-sec-lbl{
    font-size:10px;font-weight:700;text-transform:uppercase;letter-spacing:1px;
    color:var(--muted);margin:12px 4px 6px;
}
.drawer-row{
    display:flex;align-items:center;justify-content:space-between;width:100%;
    padding:11px 12px;margin-bottom:7px;border:1px solid rgba(255,255,255,0.06);
    border-radius:14px;background:var(--surface);color:var(--text);
    text-decoration:none;cursor:pointer;transition:transform 0.12s ease,background 0.15s;
}
.drawer-row:active{transform:scale(0.97);background:var(--surface-2);}
.drawer-row-left{display:flex;align-items:center;gap:11px;text-align:left;}
.row-ico{
    width:32px;height:32px;border-radius:10px;background:rgba(45,212,191,0.1);
    color:var(--teal);display:flex;align-items:center;justify-content:center;
}
.row-ico.amber{background:rgba(245,158,11,0.12);color:var(--amber);}
.row-ico.rose{background:rgba(244,63,94,0.14);color:var(--rose);}
.row-title{font-size:13px;font-weight:600;display:block;color:#f1f5f9;}
.row-sub{font-size:10px;color:var(--muted);display:block;margin-top:1px;}

/* iOS/Android Native Toggle Switch */
.sw-track{
    width:40px;height:22px;border-radius:99px;background:#1e293b;
    position:relative;transition:0.2s;flex-shrink:0;border:1px solid rgba(255,255,255,0.1);
}
.sw-track.on{background:var(--teal);border-color:var(--teal);}
.sw-thumb{
    width:16px;height:16px;border-radius:50%;background:#fff;
    position:absolute;top:2px;left:2px;transition:0.2s;box-shadow:0 1px 3px rgba(0,0,0,0.4);
}
.sw-track.on .sw-thumb{left:20px;background:#03070b;}

.container{
    width:100%;flex:1;overflow-y:auto;overflow-x:hidden;
    -webkit-overflow-scrolling:touch;padding:12px;margin:0;
}
.hero{
    width:100%;
    background:linear-gradient(135deg,rgba(45,212,191,0.14),rgba(56,189,248,0.08) 60%,rgba(9,17,26,0.95));
    border:1px solid rgba(45,212,191,0.3);border-radius:18px;
    padding:14px;margin-bottom:10px;display:flex;justify-content:space-between;align-items:center;gap:10px;
}
.hero-left{flex:1;}
.hero-left h2{margin:0 0 3px;font-size:15px;color:#ecfdf5;display:flex;align-items:center;gap:6px;}
.hero-left p{margin:0;font-size:11px;color:var(--muted);}
.hero-badge{
    background:rgba(4,9,15,0.8);border:1px solid var(--teal);color:var(--teal);
    padding:8px 12px;border-radius:14px;text-align:center;min-width:80px;
}
.hero-badge b{display:block;font-family:ui-monospace,monospace;font-size:15px;color:#fff;}
.hero-badge span{font-size:9px;text-transform:uppercase;letter-spacing:0.6px;}
.meter-bar{height:6px;background:#04070d;border-radius:99px;overflow:hidden;margin-top:8px;border:1px solid rgba(255,255,255,0.06);}
.meter-fill{height:100%;background:linear-gradient(90deg,#10b981,#2dd4bf);transition:width 0.4s;}

.stats{width:100%;display:grid;grid-template-columns:repeat(3,1fr);gap:7px;margin-bottom:10px;}
@media(min-width:720px){.stats{grid-template-columns:repeat(6,1fr);}}
.stat-box{background:var(--surface);padding:10px 6px;border-radius:14px;border:1px solid var(--border);text-align:center;}
.stat-lbl{font-size:9px;color:var(--muted);text-transform:uppercase;letter-spacing:0.5px;font-weight:700;}
.stat-val{font-family:ui-monospace,monospace;font-size:14px;font-weight:800;color:var(--teal);margin-top:3px;}

.section{display:none;width:100%;}
.section.active{display:block;}

.card{width:100%;background:var(--surface);padding:14px;border-radius:16px;border:1px solid var(--border);margin-bottom:10px;overflow-x:auto;}
.card-hdr{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:8px;margin-bottom:10px;}
.card h3{margin:0;font-size:14px;color:#e0f2fe;display:flex;align-items:center;gap:7px;}

.toolbar{display:flex;gap:7px;width:100%;}
.toolbar input{flex:1;min-width:120px;}
.pause-btn{
    background:var(--surface-2);color:#34d399;border:1px solid var(--border);
    padding:5px 12px;border-radius:99px;font-size:11px;font-weight:700;cursor:pointer;
    display:flex;align-items:center;gap:5px;
}
.pause-btn.paused{background:rgba(245,158,11,0.2);color:#fcd34d;border-color:#f59e0b;}

.top-item{margin-bottom:9px;width:100%;}
.top-meta{display:flex;justify-content:space-between;font-size:12px;margin-bottom:4px;}
.top-meta b{font-family:ui-monospace,monospace;color:#34d399;}
.top-track{height:6px;background:#04070d;border-radius:99px;overflow:hidden;}
.top-bar{height:100%;background:linear-gradient(90deg,#2dd4bf,#10b981);border-radius:99px;}

.feed-list{display:flex;flex-direction:column;gap:8px;width:100%;}
.feed-item{width:100%;background:#050911;border:1px solid rgba(255,255,255,0.06);border-left:4px solid #10b981;border-radius:13px;padding:11px 12px;}
.feed-item.feed-blocked{border-left-color:#f43f5e;background:rgba(225,29,72,0.09);}
.feed-top{display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:5px;}
.feed-time{font-family:ui-monospace,monospace;font-size:10px;color:var(--muted);}
.app-pill{font-size:10px;font-weight:700;padding:3px 9px;border-radius:99px;}
.tag-yt{background:rgba(244,63,94,0.18);color:#fda4af;}
.tag-ig{background:rgba(217,70,239,0.18);color:#f0abfc;}
.tag-wa{background:rgba(16,185,129,0.18);color:#6ee7b7;}
.tag-fb{background:rgba(56,189,248,0.18);color:#7dd3fc;}
.tag-def{background:rgba(148,163,184,0.14);color:#cbd5e1;}
.feed-mid{display:flex;justify-content:space-between;align-items:center;gap:10px;}
.feed-dom{font-family:ui-monospace,monospace;font-size:12px;font-weight:700;color:#f8fafc;word-break:break-all;}
.feed-why{font-size:10px;color:var(--muted);margin-top:2px;}
.mini-blk{background:rgba(244,63,94,0.16);color:#fda4af;border:1px solid rgba(244,63,94,0.45);padding:5px 11px;border-radius:99px;font-size:10px;font-weight:700;cursor:pointer;white-space:nowrap;}
.st-blk{background:#e11d48;color:#fff;padding:4px 9px;border-radius:99px;font-size:10px;font-weight:800;}
.empty-box{text-align:center;padding:26px 12px;color:var(--muted);font-size:12px;line-height:1.6;}

.app-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:8px;width:100%;}
.app-tile{background:#050911;border:1px solid var(--border);padding:12px;border-radius:14px;display:flex;justify-content:space-between;align-items:center;gap:8px;}
.timer-pill{
    background:rgba(245,158,11,0.14);color:#fcd34d;border:1px solid rgba(245,158,11,0.35);
    padding:4px 8px;border-radius:8px;font-size:10px;font-weight:700;cursor:pointer;
}
.btn-block{background:rgba(225,29,72,0.2);color:#fda4af;border:1px solid rgba(244,63,94,0.45);padding:5px 11px;border-radius:99px;font-size:10px;font-weight:700;cursor:pointer;}
.btn-unblock{background:rgba(16,185,129,0.2);color:#6ee7b7;border:1px solid rgba(52,211,153,0.45);padding:5px 11px;border-radius:99px;font-size:10px;font-weight:700;cursor:pointer;}

.dev-row{
    display:flex;justify-content:space-between;align-items:center;padding:10px 12px;
    background:#050911;border:1px solid rgba(255,255,255,0.06);border-radius:12px;margin-bottom:7px;
}
.dev-badge{font-size:10px;padding:3px 8px;border-radius:99px;background:rgba(45,212,191,0.14);color:var(--teal);font-weight:700;}

table{width:100%;border-collapse:collapse;font-size:11px;}
th,td{padding:9px 7px;border-bottom:1px solid rgba(255,255,255,0.06);text-align:left;}
th{background:#050911;color:var(--teal);font-weight:700;text-transform:uppercase;font-size:10px;}
.badge-red{background:rgba(244,63,94,0.18);color:#fda4af;border:1px solid rgba(244,63,94,0.35);padding:2px 8px;border-radius:99px;font-size:10px;}
input[type=text], select{padding:10px 11px;border-radius:11px;border:1px solid #1e293b;background:#04070d;color:#f8fafc;font-size:12px;}
input[type=text]:focus, select:focus{outline:none;border-color:var(--teal);}
.btn-sm{padding:10px 14px;background:linear-gradient(135deg,#10b981,#0284c7);color:#fff;border:none;border-radius:11px;cursor:pointer;font-weight:800;font-size:12px;}
.chip-wrap{display:flex;flex-wrap:wrap;gap:7px;margin-top:10px;}
.chip{font-family:ui-monospace,monospace;background:#050911;border:1px solid var(--border);padding:5px 10px;border-radius:99px;display:flex;align-items:center;gap:7px;font-size:11px;}
.x-btn{background:#e11d48;color:#fff;border:none;border-radius:50%;width:17px;height:17px;cursor:pointer;font-size:10px;line-height:1;}
.alert{width:100%;background:rgba(45,212,191,0.14);border:1px solid var(--teal);color:#ccfbf1;padding:10px 14px;border-radius:12px;margin-bottom:10px;font-size:12px;font-weight:600;}

.bottom-nav{
    width:100%;height:62px;background:rgba(5,10,16,0.98);
    border-top:1px solid var(--border);
    display:grid;grid-template-columns:repeat(5,1fr);padding:5px 4px;
    flex-shrink:0;z-index:150;
}
.nav-item{
    background:none;border:none;color:var(--muted);
    display:flex;flex-direction:column;align-items:center;justify-content:center;gap:3px;
    font-size:10px;font-weight:700;padding:4px 2px;cursor:pointer;border-radius:12px;
}
.nav-item.active{color:var(--teal);background:rgba(45,212,191,0.12);}
"""
