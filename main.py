import os
os.environ.setdefault("FW_ADMIN_EMAIL", "vaibhav763130@gmail.com")
os.environ.setdefault("FW_ADMIN_PASS", "7631304621@badal")

import time
import threading
import config
import database as db
import engines
from dashboard import BoundedThreadingHTTPServer, EnterpriseV10Handler

def _watchdog_supervisor():
    workers = [
        ("SpeedMonitor", engines.monitor_live_speed, ()),
        ("LogFlusher", db.flush_logs_worker, ()),
        ("EmailWorker", engines.auto_email_worker, ()),
        ("DNSFirewall", engines.start_dns_firewall, ()),
        ("HoneypotSSH", engines.start_honeypot_service, (2222, "SSH", b"SSH-2.0-OpenSSH_8.9p1\r\n")),
        ("HoneypotTelnet", engines.start_honeypot_service, (2323, "Telnet", b"Login: ")),
    ]
    threads = {}
    while True:
        for name, fn, args in workers:
            t = threads.get(name)
            if t is None or not t.is_alive():
                nt = threading.Thread(target=fn, args=args, name=name, daemon=True)
                nt.start()
                threads[name] = nt
        time.sleep(3)

def start_all():
    db.init_system()
    threading.Thread(target=_watchdog_supervisor, name="AegisWatchdog", daemon=True).start()
    server = BoundedThreadingHTTPServer((config.WEB_HOST, config.WEB_PORT), EnterpriseV10Handler)
    print(f"Aegis Firewall v10.0 + 24x7 Auto-Healing Watchdog Active: http://{config.WEB_HOST}:{config.WEB_PORT}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nFirewall Stopped.")

if __name__ == "__main__":
    start_all()
