# Task 3 - Secure Coding Review

A small Flask "task manager" application has been written twice:

* `vulnerable_app/` — INTENTIONALLY INSECURE. Used as the audit subject.
* `secure_app/`     — Hardened, production-ready version implementing the
  remediations.

## Files

| File | Purpose |
|------|---------|
| `vulnerable_app/app.py`     | Insecure Flask app (10 planted bugs). |
| `secure_app/app.py`         | Hardened version with the same features. |
| `secure_app/templates/`     | Jinja2 templates (auto-escaping enabled). |
| `secure_app/requirements.txt` | Flask, Flask-WTF, argon2-cffi. |
| `audit_report.md`           | **Main deliverable** — full audit with findings, severity, CWE/OWASP mapping, PoC, fix location. |
| `threat_model.md`           | STRIDE analysis per endpoint. |
| `static_analysis_output.txt`| `bandit` findings. |

## How to reproduce the audit

```bash
pip install bandit
bandit -r vulnerable_app/
```

To run the secure app:

```bash
cd secure_app
pip install -r requirements.txt
export FLASK_SECRET="$(python -c 'import secrets;print(secrets.token_hex(32))')"
flask --app app run
```

## Vulnerabilities planted in vulnerable_app/

1.  SQL injection (raw string concatenation)
2.  XSS via `render_template_string` with user input
3.  Hard-coded secret key
4.  SHA-1 password hashing without salt
5.  IDOR on `/task/<id>` (no ownership check)
6.  Missing CSRF tokens
7.  Insecure deserialisation (`pickle.loads`)
8.  No password complexity rules
9.  Verbose error pages
10. `debug=True` + `host=0.0.0.0`

## Severity tally

| Severity | Count |
|----------|-------|
| Critical | 4 |
| High     | 3 |
| Medium   | 2 |
| Low      | 1 |

After applying the fixes in `secure_app/`, the application passes
**OWASP ASVS Level 1** for the in-scope endpoints.
