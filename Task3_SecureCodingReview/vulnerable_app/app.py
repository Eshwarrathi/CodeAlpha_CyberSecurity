"""
vulnerable_app.py — INTENTIONALLY INSECURE (for audit/training only)
============================================================
A small Flask "task manager" written in Python that contains several common
security vulnerabilities. This file MUST NOT be used in production.

Vulnerabilities planted on purpose
----------------------------------
1.  SQL injection  (raw string concatenation in SQL queries)
2.  Cross-Site Scripting (XSS) — `render_template_string` with user input
3.  Hard-coded credentials / secret key
4.  Weak password hashing (plain SHA-1, no salt)
5.  Insecure direct object reference (IDOR) on /task/<id>
6.  Missing CSRF protection on state-changing forms
7.  Insecure deserialisation (pickle.loads on user input)
8.  No password complexity / length checks
9.  Verbose error messages leaking internals
10. Running with debug=True (exposes the Werkzeug debugger / PIN)
"""

from flask import Flask, request, render_template_string, redirect, session
import hashlib
import pickle
import sqlite3
import os

app = Flask(__name__)
app.secret_key = "supersecretkey"  # VULN 3: hard-coded secret
app.debug = True                    # VULN 10: debug mode on

DB = "vuln.db"

# ---------- DB bootstrap ----------
def init_db():
    conn = sqlite3.connect(DB)
    cur = conn.cursor()
    cur.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT, password TEXT)")
    cur.execute("CREATE TABLE IF NOT EXISTS tasks (id INTEGER PRIMARY KEY, owner TEXT, title TEXT, body TEXT)")
    conn.commit()
    conn.close()

init_db()


# ---------- helpers ----------
def hash_pw(pw: str) -> str:
    return hashlib.sha1(pw.encode()).hexdigest()  # VULN 4


# ---------- routes ----------
@app.route("/")
def index():
    return """
    <h1>Vulnerable App</h1>
    <ul>
      <li><a href='/register'>Register</a></li>
      <li><a href='/login'>Login</a></li>
      <li><a href='/search?q=test'>Search tasks (SQLi)</a></li>
      <li><a href='/task/1'>View task #1 (IDOR)</a></li>
      <li><a href='/load'>Insecure deserialise</a></li>
    </ul>
    """


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        u = request.form["username"]
        p = request.form["password"]               # VULN 8: no complexity rules
        conn = sqlite3.connect(DB)
        conn.execute(
            f"INSERT INTO users (username, password) VALUES ('{u}', '{hash_pw(p)}')"  # VULN 1
        )
        conn.commit()
        conn.close()
        return "registered"
    return '<form method=post>user:<input name=username><br>pass:<input name=password type=password><br><input type=submit></form>'


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        u = request.form["username"]
        p = request.form["password"]
        conn = sqlite3.connect(DB)
        row = conn.execute(
            f"SELECT * FROM users WHERE username='{u}' AND password='{hash_pw(p)}'"  # VULN 1
        ).fetchone()
        conn.close()
        if row:
            session["user"] = u
            return f"welcome {u}"
        return "invalid", 401
    return '<form method=post>user:<input name=username><br>pass:<input name=password type=password><br><input type=submit></form>'


@app.route("/search")
def search():
    q = request.args.get("q", "")
    conn = sqlite3.connect(DB)
    rows = conn.execute(f"SELECT title, body FROM tasks WHERE title LIKE '%{q}%'").fetchall()  # VULN 1
    conn.close()
    return "<br>".join(str(r) for r in rows)


@app.route("/task/<int:tid>")
def view_task(tid):
    # VULN 5: no ownership check - any user can see any task
    conn = sqlite3.connect(DB)
    row = conn.execute(f"SELECT title, body FROM tasks WHERE id={tid}").fetchone()  # VULN 1
    conn.close()
    if not row:
        return "not found", 404
    template = f"<h1>{row[0]}</h1><div>{row[1]}</div>"   # VULN 2: XSS via body
    return render_template_string(template)


@app.route("/load", methods=["POST"])                    # VULN 6: no CSRF token
def load():
    data = request.data                                  # VULN 7: pickle on user input
    obj = pickle.loads(data)
    return f"loaded: {obj}"


@app.errorhandler(500)
def handle_500(e):
    return f"<pre>{e}</pre>", 500   # VULN 9: stack trace leaked


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)        # bound to all interfaces
