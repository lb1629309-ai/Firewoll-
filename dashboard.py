import io
import os
import csv
import json
import zipfile
import secrets
import threading
import urllib.parse
from datetime import datetime
from socketserver import ThreadingMixIn
from http.server import BaseHTTPRequestHandler, HTTPServer
import config
import ui_views
import login_view
import pwa_assets
import auth_security
import firewall_actions
import admin_console
import smart_tools

class BoundedThreadingHTTPServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True
    max_threads = 35
    _active_threads = 0
    _thread_lock = threading.Lock()

    def process_request(self, request, client_address):
        with self._thread_lock:
            if self._active_threads >= self.max_threads:
                request.close()
                return
            self._active_threads += 1
        super().process_request(request, client_address)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            with self._thread_lock:
                self._active_threads -= 1

class EnterpriseV10Handler(BaseHTTPRequestHandler):
    timeout = 5

    def log_message(self, format, *args):
        pass

    def send_html(self, html_str):
        html_str = pwa_assets.inject_pwa_ui(html_str)
        body = html_str.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        auth_security.apply_security_headers(self)
        self.end_headers()
        self.wfile.write(body)

    def send_bytes(self, content_type, data):
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        client_ip = self.client_address[0]
        length = int(self.headers.get("Content-Length", 0))
        if length <= 0 or length > 8192:
            self.send_error(400, "Bad Request")
            return

        params = urllib.parse.parse_qs(self.rfile.read(length).decode("utf-8", errors="ignore"))

        if self.path == "/login":
            auth_security.handle_login(self, client_ip, params)
            return

        sid, valid_csrf = auth_security.get_active_session(self.headers, client_ip)
        submitted_csrf = params.get("csrf_token", [""])[0]
        if not sid or not secrets.compare_digest(valid_csrf, submitted_csrf):
            self.send_response(302)
            self.send_header("Location", "/?err=expired")
            self.end_headers()
            return

        if self.path == "/logout":
            auth_security.handle_logout(self, sid)
            return

        if self.path == "/api/console":
            res_data = json.dumps(admin_console.execute_console_json(params)).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            auth_security.apply_security_headers(self)
            self.end_headers()
            self.wfile.write(res_data)
            return

        if self.path == "/tools":
            out = smart_tools.handle_tools_post(params)
            self.send_html(smart_tools.build_tools_html(valid_csrf, scan_res=out["scan_res"], msg=out["msg"]))
            return

        msg = firewall_actions.execute_action(self.path, params)
        self.send_html(ui_views.build_dashboard_html(valid_csrf, msg))

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        params = urllib.parse.parse_qs(parsed.query)

        if parsed.path == "/manifest.json":
            self.send_bytes("application/manifest+json", pwa_assets.MANIFEST_JSON.encode("utf-8"))
            return
        if parsed.path in ("/icon-192.png", "/favicon.ico"):
            self.send_bytes("image/png", pwa_assets.ICON_192_PNG)
            return
        if parsed.path == "/icon-512.png":
            self.send_bytes("image/png", pwa_assets.ICON_512_PNG)
            return

        sid, csrf_token = auth_security.get_active_session(self.headers, self.client_address[0])
        if not sid:
            self.send_html(login_view.build_login_html(params.get("err", [""])[0]))
            return

        if parsed.path == "/console":
            self.send_html(admin_console.build_console_html(csrf_token))
            return

        if parsed.path == "/tools":
            self.send_html(smart_tools.build_tools_html(csrf_token))
            return

        if parsed.path == "/backup_zip":
            buf = io.BytesIO()
            base_dir = os.path.dirname(os.path.abspath(__file__))
            with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
                for fn in os.listdir(base_dir):
                    if fn.endswith((".py", ".txt", ".db")):
                        zf.write(os.path.join(base_dir, fn), arcname=fn)
            zip_bytes = buf.getvalue()
            self.send_response(200)
            self.send_header("Content-Type", "application/zip")
            self.send_header("Content-Disposition", f"attachment; filename=Aegis_Firewall_Backup_{datetime.now().strftime('%Y%m%d')}.zip")
            auth_security.apply_security_headers(self)
            self.end_headers()
            self.wfile.write(zip_bytes)
            return

        if parsed.path == "/export_csv":
            output = io.StringIO()
            writer = csv.writer(output)
            writer.writerow(["Time", "App", "Domain", "Server", "Purpose", "Status"])
            with config.LOG_LOCK:
                for row in reversed(config.LIVE_PHONE_ACTIVITY):
                    writer.writerow(row)
            csv_bytes = output.getvalue().encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/csv; charset=utf-8")
            self.send_header("Content-Disposition", f"attachment; filename=firewall_v10_{datetime.now().strftime('%Y%m%d_%H%M')}.csv")
            auth_security.apply_security_headers(self)
            self.end_headers()
            self.wfile.write(csv_bytes)
            return

        if parsed.path == "/api/live":
            with config.LOG_LOCK:
                phone_act = list(reversed(config.LIVE_PHONE_ACTIVITY))[:45]
                attacks = list(reversed(config.LIVE_ATTACKS))[:25]
                logs = list(reversed(config.LOG_BUFFER))[:25]
                top_apps = sorted(config.APP_USAGE_COUNTER.items(), key=lambda x: x[1], reverse=True)[:5]
                stats_copy = dict(config.STATS)
            payload = json.dumps({
                "stats": stats_copy,
                "phone": phone_act,
                "attacks": attacks,
                "logs": logs,
                "top_apps": top_apps,
            }).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-type", "application/json; charset=utf-8")
            auth_security.apply_security_headers(self)
            self.end_headers()
            self.wfile.write(payload)
            return

        self.send_html(ui_views.build_dashboard_html(csrf_token))
