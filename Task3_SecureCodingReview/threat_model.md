# Threat Model — STRIDE per Endpoint (vulnerable_app)

| Endpoint | Method | Spoofing | Tampering | Repudiation | Information Disclosure | DoS | Elevation |
|----------|--------|----------|-----------|-------------|------------------------|-----|-----------|
| `/register` | POST | – | **F-01** (SQLi inserts attacker rows) | – | – | – | – |
| `/login`    | POST | **F-01** (SQLi bypass) | **F-01** | – | – | – | – |
| `/search`   | GET  | – | **F-01** (dump all tables with `UNION SELECT password FROM users`) | – | **F-01** | – | – |
| `/task/<id>`| GET  | – | – | – | **F-02** (XSS via body), **F-05** (read any task) | – | – |
| `/load`     | POST | – | **F-07** (pickle RCE) | – | – | – | **F-07** (RCE = full host takeover) |
| All forms  | –    | – | **F-06** (CSRF) | – | – | – | – |
| All errors | –    | – | – | – | **F-09** (verbose traceback) | – | – |
| App boot   | –    | **F-03** (forged session) | – | – | – | – | **F-10** (debug PIN -> RCE) |

**Trust boundaries**

```
[ User Browser ]  --HTTP-->  [ Flask App ]  --sqlite3-->  [ vuln.db ]
                            ^
                            | (secret_key from source, debug on)
[ Attacker ]     --HTTP-->  /
```

The Flask app is the single trust boundary. Every input is untrusted.
