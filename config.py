import os
import sys
import secrets
import hashlib
import threading
from collections import deque, defaultdict

DB_FILE = "enterprise_firewall_v10.db"
UPSTREAM_DNS = ("1.1.1.1", 53)
DOH_URL = "https://1.1.1"
WEB_HOST = "127.0.0.1"  # Local-Only Security Lock
WEB_PORT = 8080

# --- 1. AUTHENTICATION ---
ADMIN_EMAIL = os.environ.get("FW_ADMIN_EMAIL", "").strip().lower()
RAW_PASSWORD = os.environ.get("FW_ADMIN_PASS", "").strip()
SMTP_APP_PASS = os.environ.get("FW_SMTP_PASS", "").strip()

if not ADMIN_EMAIL or "@" not in ADMIN_EMAIL or len(RAW_PASSWORD) < 12:
    print("❌ CRITICAL ERROR: Email aur Strong Password (12+ chars) set karein:")
    print("FW_ADMIN_EMAIL='your_email@gmail.com' FW_ADMIN_PASS='YourStrongPass2026' python main.py")
    sys.exit(1)

PWD_SALT = secrets.token_bytes(32)
ADMIN_PASSWORD_HASH = hashlib.pbkdf2_hmac("sha256", RAW_PASSWORD.encode(), PWD_SALT, 250000)

# --- 2. GLOBAL LOCKS & LIVE BUFFERS ---
DB_LOCK = threading.Lock()
LOG_LOCK = threading.Lock()
CACHE_LOCK = threading.Lock()
SESSION_LOCK = threading.Lock()

BLOCKED_DOMAINS_CACHE = set()
LOG_BUFFER = deque(maxlen=200)
LIVE_ATTACKS = deque(maxlen=150)
LIVE_PHONE_ACTIVITY = deque(maxlen=150)
PENDING_DB_LOGS = []
APP_USAGE_COUNTER = defaultdict(int)

DNS_CACHE = {}
MAX_CACHE_SIZE = 5000
ACTIVE_SESSIONS = {}
FAILED_LOGINS = {}

# Runtime Toggles
SETTINGS = {
    "use_doh": True,
    "safe_search": False,
    "rate_limit": True
}

STATS = {
    "rx_kbps": 0.0,
    "tx_kbps": 0.0,
    "total_mb": 0.0,
    "total_queries": 0,
    "blocked_queries": 0,
    "blocklist_count": 0
}

KNOWN_DOH_IPS_V4 = [
    "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1",
    "9.9.9.9", "149.112.112.112", "208.67.222.222", "208.67.220.220"
]

GAMBLING_DOMAINS = [
    "dream11.com", "my11circle.com", "mpl.live", "winzogames.com",
    "bet365.com", "1xbet.com", "parimatch.com", "rummycircle.com", "jungleerummy.com"
]

ADBLOCK_SOURCES = [
    "https://githubusercontent.com",
    "https://adaway.org"
]

APP_GROUPS = {
    "youtube": ("YouTube", ["youtube.com", "googlevideo.com", "ytimg.com", "youtu.be"]),
    "instagram": ("Instagram", ["instagram.com", "cdninstagram.com"]),
    "facebook": ("Facebook", ["facebook.com", "fbcdn.net", "fb.com"]),
    "whatsapp": ("WhatsApp", ["whatsapp.com", "whatsapp.net"]),
    "snapchat": ("Snapchat", ["snapchat.com", "sc-cdn.net"]),
    "telegram": ("Telegram", ["telegram.org", "t.me"]),
    "twitter": ("X (Twitter)", ["x.com", "twitter.com", "twimg.com"]),
    "netflix": ("Netflix", ["netflix.com", "nflxvideo.net"])
}

APP_SIGNATURES = {
    "youtube.com": ("YouTube App / Web", "Video Streaming & Feed"),
    "googlevideo.com": ("YouTube Video Server", "HD Video Chunk Download"),
    "ytimg.com": ("YouTube Media CDN", "Thumbnails & UI Assets"),
    "instagram.com": ("Instagram App", "Social Feed & Reels"),
    "cdninstagram.com": ("Instagram Media Server", "Photos & Reels Stream"),
    "facebook.com": ("Facebook App", "Social Graph & Login"),
    "fbcdn.net": ("Meta CDN Server", "Media & Static Content"),
    "whatsapp.net": ("WhatsApp Messenger", "Encrypted Chat & Calls"),
    "whatsapp.com": ("WhatsApp Web/API", "Account & Media Sync"),
    "google.com": ("Chrome / Google Search", "Web Search & Browsing"),
    "googleapis.com": ("Android Google Services", "Background API & Play Services"),
    "gstatic.com": ("Google Static Server", "Browser Fonts & Scripts"),
    "snapchat.com": ("Snapchat App", "Snaps & Stories"),
    "telegram.org": ("Telegram App", "Cloud Messaging"),
    "x.com": ("X (Twitter)", "Timeline & Media"),
    "twitter.com": ("X (Twitter)", "Timeline & Media"),
    "netflix.com": ("Netflix App", "Movie Streaming"),
    "amazon.in": ("Amazon Shopping", "E-Commerce Browsing"),
    "flipkart.com": ("Flipkart App", "Shopping & Orders"),
    "paytm.com": ("Paytm UPI", "Payment Gateway"),
    "phonepe.com": ("PhonePe UPI", "Payment Gateway")
}

def identify_app_and_purpose(domain):
    for key, (app_label, purpose) in APP_SIGNATURES.items():
        if domain == key or domain.endswith("." + key):
            return app_label, purpose
    return "Chrome / Web Browser", "Website Visit / Background Sync"
