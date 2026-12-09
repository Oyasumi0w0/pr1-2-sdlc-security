import os
import secrets
import time
import logging
import sqlite3

from flask import Flask, request, render_template, redirect, make_response, session
from markupsafe import escape
from werkzeug.security import check_password_hash

app = Flask(__name__)

# CONF-1: секрет лише зі змінної оточення; якщо не задано — генерую
# одноразовий випадковий ключ для локального запуску (а не хардкожу його).
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)

# Безпечні атрибути сесійної cookie.
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("FORCE_SECURE_COOKIE", "0") == "1",
)

DB_PATH = os.environ.get("DB_PATH", "demo.sqlite3")

# LOG-1: аудит логінів/невдалих спроб.
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
audit_log = logging.getLogger("audit")

# AUTH-2: блокування після N невдалих спроб логіну (проста in-memory реалізація
# для демо; у продакшні — зовнішнє сховище з TTL, напр. Redis).
MAX_ATTEMPTS = 5
LOCKOUT_SECONDS = 60
_failed_attempts = {}  # username -> (count, locked_until_ts)


def is_locked(username: str) -> bool:
    count, locked_until = _failed_attempts.get(username, (0, 0))
    return time.time() < locked_until


def register_failure(username: str) -> None:
    count, _ = _failed_attempts.get(username, (0, 0))
    count += 1
    locked_until = time.time() + LOCKOUT_SECONDS if count >= MAX_ATTEMPTS else 0
    _failed_attempts[username] = (count, locked_until)


def register_success(username: str) -> None:
    _failed_attempts.pop(username, None)


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


@app.after_request
def set_security_headers(resp):
    # HDR-1: базові захисні заголовки відповіді.
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Content-Security-Policy", "default-src 'self'")
    return resp


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/echo")
def echo():
    # Було вразливо до reflected XSS: параметр підставлявся напряму в HTML.
    # Виправлення: markupsafe.escape екранує спецсимволи перед вставкою.
    msg = request.args.get("msg", "")
    return f"<h1>Echo</h1><p>{escape(msg)}</p>"


@app.route("/search")
def search():
    q = request.args.get("q", "")
    conn = get_db()
    cur = conn.cursor()
    # Було вразливо до SQL-ін'єкції через f-string. Виправлення: параметризований
    # запит із плейсхолдерами замість підстановки рядка.
    like = f"%{q}%"
    sql = "SELECT id, title, body FROM posts WHERE title LIKE ? OR body LIKE ?"
    rows = cur.execute(sql, (like, like)).fetchall()
    return render_template("search.html", q=q, rows=rows, sql=sql)


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")

        if is_locked(username):
            audit_log.warning("login_locked username=%s ip=%s", username, request.remote_addr)
            return render_template("login.html", error="Акаунт тимчасово заблоковано. Спробуйте пізніше.")

        conn = get_db()
        cur = conn.cursor()
        row = cur.execute(
            "SELECT id, username, password_hash FROM users WHERE username = ?", (username,)
        ).fetchone()

        # Було: порівняння пароля у відкритому вигляді. Виправлення: перевірка
        # через хеш (PBKDF2, задається generate_password_hash у db.py).
        if row and check_password_hash(row["password_hash"], password):
            register_success(username)
            session.clear()
            session["user_id"] = row["id"]
            audit_log.info("login_success username=%s ip=%s", username, request.remote_addr)
            resp = make_response(redirect("/profile"))
            return resp

        register_failure(username)
        audit_log.warning("login_failed username=%s ip=%s", username, request.remote_addr)
        return render_template("login.html", error="Невірні облікові дані")
    return render_template("login.html")


@app.route("/profile")
def profile():
    if "user_id" not in session:
        return redirect("/login")
    conn = get_db()
    cur = conn.cursor()
    user = cur.execute("SELECT id, username FROM users WHERE id = ?", (session["user_id"],)).fetchone()
    return render_template("profile.html", user=user)


if __name__ == "__main__":
    # Було: debug=True на 0.0.0.0 (RCE-ризик у продакшні). Виправлення:
    # debug вимкнено за замовчуванням, хост береться зі змінної оточення.
    debug_mode = os.environ.get("FLASK_DEBUG", "0") == "1"
    host = os.environ.get("APP_HOST", "127.0.0.1")
    app.run(host=host, port=5000, debug=debug_mode)
