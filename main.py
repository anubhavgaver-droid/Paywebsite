import os
import re
import io
import json
import time
import hmac
import base64
import email
import hashlib
import secrets
import sqlite3
import asyncio
import imaplib
import logging
import threading
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from html import unescape
from urllib.parse import urlencode, quote

from aiohttp import web
import segno

logging.basicConfig(level=logging.INFO)
log = logging.getLogger("payverify")

# ---------- settings (Render > Environment) ----------
SESSION_SECRET = os.environ.get("SESSION_SECRET", "")                    # any long random text
ENC_SECRET = os.environ.get("ENC_SECRET", "")                            # any long random text (encrypts App Passwords)
DATABASE_URL = os.environ.get("DATABASE_URL", "")                        # Postgres (recommended). Empty = local SQLite file
ADMIN_KEY = os.environ.get("ADMIN_KEY", "")                            # your own password for /admin
PORT = int(os.environ.get("PORT", 10000))
SEARCH_QUERY = os.environ.get("SEARCH_QUERY", "newer_than:2d FMPIB")
WINDOW_HOURS = int(os.environ.get("WINDOW_HOURS", "24"))
IST = timezone(timedelta(hours=5, minutes=30))

LOCKS = {}
CACHE = {}
HITS = defaultdict(deque)
IMAP_SEM = asyncio.Semaphore(4)


# ================= database (Postgres or SQLite) =================
SCHEMA = [
    "CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY, email TEXT UNIQUE, pw_hash TEXT, gmail TEXT, app_pw TEXT, key_hash TEXT, key_prefix TEXT, created BIGINT)",
    "CREATE INDEX IF NOT EXISTS idx_users_key ON users(key_hash)",
    "CREATE TABLE IF NOT EXISTS verified(user_id TEXT, txn TEXT, created BIGINT, PRIMARY KEY(user_id, txn))",
]
_pool = None
_lite = None
_lite_lock = threading.Lock()


def _pg(sql):
    n, out = 0, []
    for ch in sql:
        if ch == "?":
            n += 1
            out.append("$%d" % n)
        else:
            out.append(ch)
    return "".join(out)


async def add_name_column():
    try:
        await q_exec("ALTER TABLE users ADD COLUMN name TEXT")
    except Exception:
        pass  # already there


async def db_init():
    global _pool, _lite
    if DATABASE_URL:
        import asyncpg
        _pool = await asyncpg.create_pool(DATABASE_URL, min_size=1, max_size=5)
        for s in SCHEMA:
            await _pool.execute(s)
    else:
        _lite = sqlite3.connect(os.environ.get("DB_FILE", "payverify.db"), check_same_thread=False)
        _lite.row_factory = sqlite3.Row
        for s in SCHEMA:
            _lite.execute(s)
        _lite.commit()


def _lite_run(sql, args, mode):
    with _lite_lock:
        cur = _lite.execute(sql, args)
        if mode == "one":
            r = cur.fetchone()
            return dict(r) if r else None
        if mode == "all":
            return [dict(r) for r in cur.fetchall()]
        _lite.commit()
        return None


async def q_one(sql, *a):
    if _pool:
        r = await _pool.fetchrow(_pg(sql), *a)
        return dict(r) if r else None
    return await asyncio.to_thread(_lite_run, sql, a, "one")


async def q_all(sql, *a):
    if _pool:
        return [dict(r) for r in await _pool.fetch(_pg(sql), *a)]
    return await asyncio.to_thread(_lite_run, sql, a, "all")


async def q_exec(sql, *a):
    if _pool:
        await _pool.execute(_pg(sql), *a)
        return
    await asyncio.to_thread(_lite_run, sql, a, "exec")


# ================= security helpers =================
def _fernet():
    from cryptography.fernet import Fernet
    return Fernet(base64.urlsafe_b64encode(hashlib.sha256(("enc:" + ENC_SECRET).encode()).digest()))


def enc(s):
    return _fernet().encrypt(s.encode()).decode()


def dec(s):
    return _fernet().decrypt(s.encode()).decode()


def _sig(data):
    return hmac.new(SESSION_SECRET.encode(), data.encode(), hashlib.sha256).hexdigest()[:40]


def make_session(uid, days=30):
    d = "%s.%d" % (uid, int(time.time()) + days * 86400)
    return d + "." + _sig(d)


def read_session(c):
    try:
        uid, exp, sig = (c or "").split(".")
        if hmac.compare_digest(sig, _sig("%s.%s" % (uid, exp))) and int(exp) > time.time():
            return uid
    except Exception:
        pass
    return None


def hash_key(k):
    return hashlib.sha256(k.encode()).hexdigest()


def limited(bucket, per_window, window=60):
    q, now = HITS[bucket], time.time()
    while q and q[0] < now - window:
        q.popleft()
    q.append(now)
    return len(q) > per_window


def hash_pw(pw, salt=None):
    salt = salt or secrets.token_bytes(16)
    h = hashlib.scrypt(pw.encode(), salt=salt, n=2 ** 14, r=8, p=1, dklen=32)
    return "s1$%s$%s" % (salt.hex(), h.hex())


def check_pw(pw, stored):
    try:
        _, salt, h = stored.split("$")
        calc = hashlib.scrypt(pw.encode(), salt=bytes.fromhex(salt), n=2 ** 14, r=8, p=1, dklen=32)
        return hmac.compare_digest(calc.hex(), h)
    except Exception:
        return False


FAKE_HASH = hash_pw("not-a-real-password")
EMAIL_RE = r"[\w.+\-]+@[\w.\-]+\.\w{2,}"


async def register(email, pw, name=""):
    email = (email or "").strip().lower()
    if not re.fullmatch(EMAIL_RE, email):
        return None, "Enter a valid email address."
    if len(pw or "") < 8:
        return None, "Password must be at least 8 characters."
    if await q_one("SELECT 1 AS x FROM users WHERE email=?", email):
        return None, "This email is already registered. Please log in."
    uid = secrets.token_hex(8)
    h = await asyncio.to_thread(hash_pw, pw)
    try:
        await q_exec("INSERT INTO users(id,email,pw_hash,created,name) VALUES(?,?,?,?,?)", uid, email, h, int(time.time()), str(name or "").strip()[:60])
    except Exception:
        return None, "This email is already registered. Please log in."
    return uid, ""


async def authenticate(email, pw):
    u = await q_one("SELECT * FROM users WHERE email=?", (email or "").strip().lower())
    ok = await asyncio.to_thread(check_pw, pw or "", u["pw_hash"] if u else FAKE_HASH)
    return u if (u and ok) else None


# ================= reading the payment email =================
def html_to_text(h):
    h = re.sub(r"(?is)<(script|style).*?>.*?</\1>", " ", h)
    return unescape(re.sub(r"(?s)<[^>]+>", "\n", h))


def parse_payment(text, msg_date=None):
    t = re.sub(r"[ \t\r\f\v\u00a0]+", " ", text)
    txn = re.search(r"\b(FMPIB\d{6,20})\b", t, re.I)
    if not txn:
        return None
    utr = re.search(r"UTR\s*:?\s*(\d{9,22})", t, re.I)
    amt = re.search(r"received\s*(?:₹|Rs\.?|INR)?\s*([\d,]+(?:\.\d+)?)", t, re.I | re.S)
    sender = re.search(r"from\s+([\w.\-]+@[\w.\-]+)", t, re.I)
    when = msg_date
    d = re.search(r"(\d{1,2}:\d{2}\s*[AP]M)\s*IST,?\s*(\d{1,2}\s+[A-Za-z]+\s+\d{4})", t, re.I)
    if d:
        try:
            when = datetime.strptime(re.sub(r"\s+", " ", d.group(1) + " " + d.group(2)).upper(), "%I:%M %p %d %B %Y").replace(tzinfo=IST)
        except ValueError:
            pass
    if not amt or when is None:
        return None
    return {"transaction_id": txn.group(1).upper(), "utr": utr.group(1) if utr else "",
            "amount": float(amt.group(1).replace(",", "")), "sender": sender.group(1) if sender else "", "date": when}


def _message_text(raw):
    msg = email.message_from_bytes(raw)
    parts = []
    for part in msg.walk():
        if part.get_content_type() in ("text/plain", "text/html"):
            s = (part.get_payload(decode=True) or b"").decode(part.get_content_charset() or "utf-8", "replace")
            parts.append(html_to_text(s) if part.get_content_type() == "text/html" else s)
    d = None
    try:
        d = parsedate_to_datetime(msg["Date"]).astimezone(IST)
    except Exception:
        pass
    return "\n".join(parts), d


def _connect(gmail, app_pw):
    M = imaplib.IMAP4_SSL("imap.gmail.com", timeout=25)
    M.login(gmail, app_pw)
    typ, _ = M.select('"[Gmail]/All Mail"', readonly=True)      # read-only: we never change your mailbox
    if typ != "OK":
        M.select("INBOX", readonly=True)
    return M


def _search(M, query):
    typ, data = M.uid("SEARCH", "X-GM-RAW", '"%s"' % query)
    return [u.decode() for u in (data[0].split() if typ == "OK" and data and data[0] else [])]


def _fetch_blocking(gmail, app_pw):
    M = _connect(gmail, app_pw)
    try:
        out = []
        for uid in _search(M, SEARCH_QUERY)[-60:]:
            typ, data = M.uid("FETCH", uid, "(BODY.PEEK[])")
            if typ != "OK" or not data or not isinstance(data[0], tuple):
                continue
            text, d = _message_text(data[0][1])
            p = parse_payment(text, d)
            if p:
                out.append(p)
        return out
    finally:
        try:
            M.logout()
        except Exception:
            pass


def _test_login_blocking(gmail, app_pw):
    M = imaplib.IMAP4_SSL("imap.gmail.com", timeout=20)
    try:
        M.login(gmail, app_pw)
    finally:
        try:
            M.logout()
        except Exception:
            pass


async def get_payments(user, force=False):
    c = CACHE.get(user["id"])
    if c and not force and time.time() - c[0] < 8:
        return c[1]
    async with IMAP_SEM:
        data = await asyncio.to_thread(_fetch_blocking, user["gmail"], dec(user["app_pw"]))
    CACHE[user["id"]] = (time.time(), data)
    return data


def _find(payments, utr, tid, amount):
    cut = datetime.now(IST) - timedelta(hours=WINDOW_HOURS)
    for p in payments:
        if (utr and p["utr"] != utr) or (tid and p["transaction_id"] != tid):
            continue
        if amount is not None and abs(p["amount"] - amount) > 0.005:
            continue
        if p["date"] >= cut:
            return p
    return None


async def core_verify(user, utr, tid, amount):
    if not user.get("gmail") or not user.get("app_pw"):
        return 409, {"success": False, "message": "Connect your Gmail in the dashboard first."}
    lock = LOCKS.setdefault(user["id"], asyncio.Lock())
    async with lock:
        try:
            p = _find(await get_payments(user), utr, tid, amount)
            if not p:                                   # maybe it just arrived: read the mailbox again
                p = _find(await get_payments(user, True), utr, tid, amount)
        except Exception as e:
            log.error("mailbox error for %s: %s", user["id"], e)
            return 502, {"success": False, "message": "Could not read the mailbox. Reconnect your Gmail in the dashboard."}
        if not p:
            return 200, {"success": True, "received": False, "already_verified": False,
                         "message": "No matching payment found in the last %d hours." % WINDOW_HOURS}
        if await q_one("SELECT 1 AS x FROM verified WHERE user_id=? AND txn=?", user["id"], p["transaction_id"]):
            return 200, {"success": True, "received": False, "already_verified": True,
                         "message": "This payment was already verified earlier."}
        await q_exec("INSERT INTO verified(user_id,txn,created) VALUES(?,?,?) ON CONFLICT DO NOTHING",
                     user["id"], p["transaction_id"], int(time.time()))
        return 200, {"success": True, "received": True, "already_verified": False, "amount": p["amount"], "currency": "INR",
                     "transaction_id": p["transaction_id"], "utr": p["utr"], "sender_name": p["sender"],
                     "date": p["date"].isoformat(), "message": "Payment verified."}


# ================= web handlers =================
J = web.json_response
STATIC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")


async def session_user(request):
    uid = read_session(request.cookies.get("sid"))
    return await q_one("SELECT * FROM users WHERE id=?", uid) if uid else None


def csrf_ok(request):
    return request.headers.get("X-CSRF") == "1"


async def verify(request):
    ip = request.headers.get("X-Forwarded-For", request.remote or "").split(",")[0].strip()
    if limited("ip:" + ip, 120):
        return J({"success": False, "message": "Too many requests"}, status=429)
    k = request.headers.get("Authorization", "").replace("Bearer", "").strip() or request.headers.get("X-API-Key", "")
    user = await q_one("SELECT * FROM users WHERE key_hash=?", hash_key(k)) if k else None
    if not user:
        return J({"success": False, "message": "Invalid API key"}, status=401)
    if limited("key:" + user["id"], 40):
        return J({"success": False, "message": "Too many requests, slow down"}, status=429)
    try:
        b = await request.json()
    except Exception:
        return J({"success": False, "message": "Send JSON"}, status=400)
    utr, tid = str(b.get("utr") or "").strip(), str(b.get("transaction_id") or "").strip().upper()
    if not utr and not tid:
        return J({"success": False, "message": "utr or transaction_id is required"}, status=400)
    if utr and not re.fullmatch(r"\d{9,22}", utr):
        return J({"success": False, "message": "utr must be 9-22 digits"}, status=400)
    if tid and not re.fullmatch(r"FMPIB\d{6,20}", tid):
        return J({"success": False, "message": "transaction_id looks like FMPIB1234567890"}, status=400)
    amount = None
    if b.get("amount") not in (None, ""):
        try:
            amount = float(b["amount"])
        except (TypeError, ValueError):
            return J({"success": False, "message": "amount must be a number"}, status=400)
    status, body = await core_verify(user, utr, tid, amount)
    return J(body, status=status)


async def qr(request):
    q = request.query
    upi = q.get("upi_id", "").strip()
    if not re.fullmatch(r"[\w.\-]{2,}@[\w.\-]{2,}", upi):
        return J({"success": False, "message": "upi_id is required, like name@bank"}, status=400)
    params = {"pa": upi, "cu": "INR"}
    if q.get("name"):
        params["pn"] = q["name"][:40]
    if q.get("amount"):
        try:
            a = float(q["amount"])
            if a <= 0:
                raise ValueError
            params["am"] = "%.2f" % a
        except ValueError:
            return J({"success": False, "message": "amount must be a positive number"}, status=400)
    if q.get("note"):
        params["tn"] = q["note"][:50]
    buf = io.BytesIO()
    segno.make("upi://pay?" + urlencode(params, quote_via=quote), error="m").save(buf, kind="svg", scale=8, border=2, xmldecl=False)
    return web.Response(body=buf.getvalue(), content_type="image/svg+xml", headers={"Cache-Control": "no-store"})


# ----- sign up / log in -----
def ip_of(request):
    return request.headers.get("X-Forwarded-For", request.remote or "").split(",")[0].strip()


def start_session(resp, request, uid, remember=True):
    resp.set_cookie("sid", make_session(uid, 30 if remember else 1), max_age=30 * 86400 if remember else None, httponly=True,
                    secure=request.headers.get("X-Forwarded-Proto", request.scheme) == "https", samesite="Lax")


async def api_signup(request):
    if not csrf_ok(request):
        return J({"error": "Reload the page and try again."}, status=403)
    if limited("signup:" + ip_of(request), 8, 3600):
        return J({"error": "Too many sign-ups from this network. Try later."}, status=429)
    b = await request.json()
    uid, err = await register(b.get("email"), b.get("password"), b.get("name"))
    if not uid:
        return J({"error": err}, status=400)
    resp = J({"ok": True})
    start_session(resp, request, uid, b.get("remember", True) is True)
    return resp


async def api_login(request):
    if not csrf_ok(request):
        return J({"error": "Reload the page and try again."}, status=403)
    if limited("login:" + ip_of(request), 15):
        return J({"error": "Too many tries. Wait a minute."}, status=429)
    b = await request.json()
    u = await authenticate(b.get("email"), b.get("password"))
    if not u:
        return J({"error": "Wrong email or password."}, status=400)
    resp = J({"ok": True})
    start_session(resp, request, u["id"], b.get("remember", True) is True)
    return resp


async def api_password(request):
    u = await session_user(request)
    if not u or not csrf_ok(request):
        return J({"error": "login"}, status=401)
    b = await request.json()
    if not await asyncio.to_thread(check_pw, b.get("old") or "", u["pw_hash"]):
        return J({"error": "Current password is wrong."}, status=400)
    if len(b.get("new") or "") < 8:
        return J({"error": "New password must be at least 8 characters."}, status=400)
    await q_exec("UPDATE users SET pw_hash=? WHERE id=?", await asyncio.to_thread(hash_pw, b["new"]), u["id"])
    return J({"ok": True})


async def logout(request):
    resp = web.HTTPFound("/")
    resp.del_cookie("sid")
    raise resp


def admin_ok(request):
    return bool(ADMIN_KEY) and hmac.compare_digest(request.headers.get("X-Admin", "").encode(), ADMIN_KEY.encode())


async def api_admin(request):
    if not admin_ok(request):
        return J({"error": "unauthorized"}, status=401)
    if request.method == "GET":
        rows = await q_all("SELECT id,email,gmail,key_prefix,created FROM users ORDER BY created DESC LIMIT 500")
        return J({"users": [{"id": r["id"], "email": r["email"], "gmail": r["gmail"] or "", "key": r["key_prefix"] or "", "created": r["created"]} for r in rows]})
    b = await request.json()
    uid = str(b.get("id") or "")
    if b.get("action") == "reset":
        new = secrets.token_urlsafe(9)
        await q_exec("UPDATE users SET pw_hash=? WHERE id=?", await asyncio.to_thread(hash_pw, new), uid)
        return J({"password": new})
    if b.get("action") == "delete":
        await q_exec("DELETE FROM verified WHERE user_id=?", uid)
        await q_exec("DELETE FROM users WHERE id=?", uid)
        CACHE.pop(uid, None)
        return J({"ok": True})
    return J({"error": "bad action"}, status=400)


# ----- dashboard API (needs the login cookie) -----
async def api_me(request):
    u = await session_user(request)
    if not u:
        return J({"error": "login"}, status=401)
    n = await q_one("SELECT COUNT(*) AS n FROM verified WHERE user_id=?", u["id"])
    return J({"name": u.get("name") or "", "created": u["created"], "verified": n["n"], "email": u["email"], "gmail": u["gmail"] or "", "key_prefix": u["key_prefix"] or ""})


async def api_mailbox(request):
    u = await session_user(request)
    if not u or not csrf_ok(request):
        return J({"error": "login"}, status=401)
    if request.method == "DELETE":
        await q_exec("UPDATE users SET gmail=NULL, app_pw=NULL WHERE id=?", u["id"])
        CACHE.pop(u["id"], None)
        return J({"ok": True})
    if limited("login:" + u["id"], 6):
        return J({"error": "Too many tries, wait a minute."}, status=429)
    b = await request.json()
    gmail = str(b.get("gmail") or "").strip().lower()
    pw = re.sub(r"\s+", "", str(b.get("app_password") or ""))
    if not re.fullmatch(r"[\w.+\-]+@[\w.\-]+\.\w+", gmail) or len(pw) != 16:
        return J({"error": "Enter your Gmail address and the 16-letter App Password."}, status=400)
    try:
        await asyncio.to_thread(_test_login_blocking, gmail, pw)
    except Exception as e:
        log.info("gmail test failed for %s: %s", u["id"], e)
        return J({"error": "Gmail rejected the login. Check the address and the App Password (and that IMAP is enabled)."}, status=400)
    await q_exec("UPDATE users SET gmail=?, app_pw=? WHERE id=?", gmail, enc(pw), u["id"])
    CACHE.pop(u["id"], None)
    return J({"ok": True, "gmail": gmail})


async def api_key(request):
    u = await session_user(request)
    if not u or not csrf_ok(request):
        return J({"error": "login"}, status=401)
    k = "pv_" + secrets.token_urlsafe(24)
    await q_exec("UPDATE users SET key_hash=?, key_prefix=? WHERE id=?", hash_key(k), k[:10], u["id"])
    return J({"key": k})                                   # shown only now, only the hash is stored


async def api_delete(request):
    u = await session_user(request)
    if not u or not csrf_ok(request):
        return J({"error": "login"}, status=401)
    await q_exec("DELETE FROM verified WHERE user_id=?", u["id"])
    await q_exec("DELETE FROM users WHERE id=?", u["id"])
    CACHE.pop(u["id"], None)
    resp = J({"ok": True})
    resp.del_cookie("sid")
    return resp


def page(name):
    async def h(request):
        return web.FileResponse(os.path.join(STATIC, name))
    return h


async def dashboard(request):
    if not await session_user(request):
        raise web.HTTPFound("/login")
    return web.FileResponse(os.path.join(STATIC, "dashboard.html"))


async def health(request):
    return J({"ok": True, "database": "postgres" if _pool else "sqlite", "admin_set": bool(ADMIN_KEY)})


async def on_startup(app):
    await db_init()
    await add_name_column()


def make_app():
    app = web.Application()
    app.on_startup.append(on_startup)
    app.add_routes([
        web.get("/", page("index.html")), web.get("/privacy", page("privacy.html")), web.get("/dashboard", dashboard),
        web.get("/health", health), web.get("/login", page("auth.html")), web.get("/signup", page("auth.html")), web.get("/ui.css", page("ui.css")), web.get("/ui.js", page("ui.js")), web.get("/admin", page("admin.html")), web.post("/api/signup", api_signup),
        web.post("/api/login", api_login), web.post("/api/password", api_password), web.get("/api/admin", api_admin),
        web.post("/api/admin", api_admin), web.get("/logout", logout), web.get("/api/me", api_me), web.post("/api/mailbox", api_mailbox),
        web.delete("/api/mailbox", api_mailbox), web.post("/api/key", api_key), web.post("/api/delete", api_delete),
        web.post("/api/v1/payment/verify", verify), web.get("/api/v1/qr", qr)])
    return app


if __name__ == "__main__":
    for n, v in (("SESSION_SECRET", SESSION_SECRET), ("ENC_SECRET", ENC_SECRET), ("ADMIN_KEY", ADMIN_KEY)):
        if not v:
            log.warning("%s is not set", n)
    web.run_app(make_app(), host="0.0.0.0", port=PORT)
