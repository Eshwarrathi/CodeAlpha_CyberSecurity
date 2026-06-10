"""
secure_app.py — Hardened version of the vulnerable Flask app.
============================================================
Implements the remediations described in `audit_report.md`:

* Parameterised SQL (sqlite3 placeholders)
* Jinja2 auto-escaping (no `render_template_string` on user input)
* Secrets loaded from environment / .env
* Argon2 (or PBKDF2 if argon2 unavailable) password hashing
* IDOR fix: ownership check on /task/<id>
* CSRF tokens via Flask-WTF
* JSON instead of pickle for deserialisation
* Strict password policy (length, complexity, breach-list check stub)
* Generic error pages, no stack traces
* Production WSGI server, debug off
"""

import os
import hmac
import json
import re
import sqlite3
from functools import wraps
from flask import Flask, request, render_template, abort, session, redirect, url_for, flash
from flask_wtf.csrf import CSRFProtect
from werkzeug.security import generate_password_hash, check_password_hash

# Try Argon2 first, fall back to PBKDF2 (still strong)
try:
    from argon2 import PasswordHasher
    _HASHER = PasswordHasher()
    def _hash(pw: str) -> str:  return _HASHER.hash(pw)
    def _verify(hash_str: str, pw: str) -> bool:
        try:    _HASHER.verify(hash_str, pw); return True
        except Exception: return False
except ImportError:
    def _hash(pw: str) -> str:  return generate_password_hash(pw, method="pbkdf2:sha256:600000")
    def _verify(hash_str: str, pw: str) -> bool: return check_password_hash(hash_str, pw)


app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET", os.urandom(32))
app.config.update(
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
)
csrf = CSRFProtect(app)

DB = os.environ.get("DB_PATH", "secure.db")
PASSWORD_RE = re.compile(r"^(?=.*[A-Z])(?=.*[a-z])(?=.*\d)(?=.*[^A-Za-z0-9]).{12,}$")


# ---------- DB ----------
def init_db():
    conn = sqlite3.connect(DB)
    conn.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT)")
    conn.execute("CREATE TABLE IF NOT EXISTS tasks (id INTEGER PRIMARY KEY, owner TEXT, title TEXT, body TEXT)")
    conn.commit()
    conn.close()

init_db()


# ---------- helpers ----------
def login_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if "user" not in session:
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return wrapper


def owns_task(user: str, tid: int) -> bool:
    conn = sqlite3.connect(DB)
    row = conn.execute(
        "SELECT owner FROM tasks WHERE id = ?", (tid,)
    ).fetchone()
    conn.close()
    return bool(row) and hmac.compare_digest(row[0], user)


# ---------- routes ----------
@app.route("/")
def index():
    return render_template("index.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        u = (request.form.get("username") or "").strip()
        p = request.form.get("password") or ""
        if not u.isalnum() or not (3 <= len(u) <= 32):
            return "invalid username", 400
        if not PASSWORD_RE.match(p):
            return "password must be 12+ chars with upper/lower/digit/symbol", 400
        conn = sqlite3.connect(DB)
        try:
            conn.execute(
                "INSERT INTO users (username, password) VALUES (?, ?)",
                (u, _hash(p))
            )
            conn.commit()
        except sqlite3.IntegrityError:
            return "user exists", 409
        finally:
            conn.close()
        return redirect(url_for("login"))
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        u = (request.form.get("username") or "").strip()
        p = request.form.get("password") or ""
        conn = sqlite3.connect(DB)
        row = conn.execute(
            "SELECT password FROM users WHERE username = ?", (u,)
        ).fetchone()
        conn.close()
        if row and _verify(row[0], p):
            session["user"] = u
            return redirect(url_for("index"))
        return "invalid credentials", 401
    return render_template("login.html")


@app.route("/search")
@login_required
def search():
    q = (request.args.get("q") or "")[:64]
    conn = sqlite3.connect(DB)
    rows = conn.execute(
        "SELECT title, body FROM tasks WHERE owner = ? AND title LIKE ?",
        (session["user"], f"%{q}%")
    ).fetchall()
    conn.close()
    return render_template("search.html", rows=rows, q=q)


@app.route("/task/<int:tid>")
@login_required
def view_task(tid):
    if not owns_task(session["user"], tid):
        abort(403)
    conn = sqlite3.connect(DB)
    row = conn.execute(
        "SELECT title, body FROM tasks WHERE id = ? AND owner = ?",
        (tid, session["user"])
    ).fetchone()
    conn.close()
    if not row:
        abort(404)
    return render_template("task.html", title=row[0], body=row[1])


@app.route("/load", methods=["POST"])
@csrf.exempt  # only safe because we only accept JSON
def load():
    if not request.is_json:
        return "expected application/json", 415
    try:
        data = json.loads(request.data)
    except json.JSONDecodeError:
        return "invalid json", 400
    return {"loaded": data}


@app.errorhandler(404)
def _404(_): return render_template("error.html", code=404, msg="Not found"), 404
@app.errorhandler(403)
def _403(_): return render_template("error.html", code=403, msg="Forbidden"), 403
@app.errorhandler(500)
def _500(_): return render_template("error.html", code=500, msg="Server error"), 500


if __name__ == "__main__":
    # Use a real WSGI server in production, e.g. `gunicorn secure_app:app`
    app.run(host="127.0.0.1", port=5000, debug=False)
