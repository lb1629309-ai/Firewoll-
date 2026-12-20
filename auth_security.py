import time
import hashlib
import secrets
from http import cookies
import config
import database as db


def get_active_session(headers, client_ip):
    if "Cookie" in headers:
        c = cookies.SimpleCookie(headers["Cookie"])
        if "sid" in c:
            sid = c["sid"].value
            with config.SESSION_LOCK:
                sess = config.ACTIVE_SESSIONS.get(sid)
                if sess and sess["ip"] == client_ip and time.time() < sess["expires"]:
                    return sid, sess["csrf"]
                config.ACTIVE_SESSIONS.pop(sid, None)
    return None, None


def apply_security_headers(handler):
    handler.send_header("X-Frame-Options", "DENY")
    handler.send_header("X-Content-Type-Options", "nosniff")
    handler.send_header("Referrer-Policy", "no-referrer")
    handler.send_header("Cache-Control", "no-store, max-age=0")
    handler.send_header(
        "Content-Security-Policy",
        "default-src 'self'; img-src 'self' data:; style-src 'unsafe-inline'; script-src 'unsafe-inline'; frame-ancestors 'none';",
    )


def handle_login(handler, client_ip, params):
    now = time.time()
    with config.SESSION_LOCK:
        attempts, lock_until = config.FAILED_LOGINS.get(client_ip, [0, 0])

    if now < lock_until:
        handler.send_response(302)
        handler.send_header("Location", "/?err=locked")
        handler.end_headers()
        return

    email_in = params.get("email", [""])[0].strip().lower()
    pwd = params.get("password", [""])[0].strip()
    pwd_hash = hashlib.pbkdf2_hmac("sha256", pwd.encode(), config.PWD_SALT, 250000)

    if secrets.compare_digest(email_in, config.ADMIN_EMAIL) and secrets.compare_digest(pwd_hash, config.ADMIN_PASSWORD_HASH):
        sid = secrets.token_hex(32)
        csrf = secrets.token_hex(24)
        with config.SESSION_LOCK:
            config.FAILED_LOGINS.pop(client_ip, None)
            config.ACTIVE_SESSIONS[sid] = {"csrf": csrf, "expires": now + 3600, "ip": client_ip}
        handler.send_response(302)
        handler.send_header("Set-Cookie", f"sid={sid}; Path=/; HttpOnly; SameSite=Lax")
        handler.send_header("Location", "/")
        handler.end_headers()
    else:
        with config.SESSION_LOCK:
            attempts += 1
            lock_time = now + 600 if attempts >= 4 else 0
            config.FAILED_LOGINS[client_ip] = [attempts, lock_time]
        db.record_attack(client_ip, "Web Login Brute-Force", f"Email: {email_in[:25]}", "Invalid Login Attempt", "LOGGED")
        handler.send_response(302)
        handler.send_header("Location", "/?err=1")
        handler.end_headers()


def handle_logout(handler, sid):
    with config.SESSION_LOCK:
        config.ACTIVE_SESSIONS.pop(sid, None)
    handler.send_response(302)
    handler.send_header("Location", "/")
    handler.end_headers()
