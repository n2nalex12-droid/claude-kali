# WebSentry Practice Target — "SentryShop"

A deliberately vulnerable web application (Python stdlib only, no pip install
needed) for **authorized** security labs and localhost practice. It plants
**51 real vulnerabilities (V01–V51)** covering every major bug class, so the
WebSentry scanner in the repository root can be validated end-to-end.

> AUTHORIZED SECURITY LAB ONLY — bind it to localhost / private networks and
> never expose it to the internet. Scanning systems you do not own or lack
> written permission to test is illegal.

## Run

```bash
python3 test_server.py                 # http://127.0.0.1:8080
python3 test_server.py --port 9000     # custom port
python3 test_server.py --cheatsheet    # list all 51 planted bugs
```

## Planted bug classes

| Category | Highlights |
|---|---|
| Injection | SQLi (auth bypass / UNION / blind), command injection, XXE, SSTI (str.format), pickle deserialization, HTML injection |
| XSS | Reflected, stored (comments), DOM (query + hash), SVG upload XSS |
| SSRF & redirects | Internal admin service SSRF, `file://` read, open redirect, CRLF response splitting |
| Auth & session | Weak creds (`admin/admin123`), no rate limit, forgeable base64 session, fixation, JWT alg=none + weak secret, predictable reset token, Host header poisoning, `is_admin=1` cookie bypass |
| Access control | IDOR on profiles, unauthenticated internal admin endpoint, mass-assignment escalation |
| File handling | Path traversal, LFI, unrestricted upload, directory listing |
| Info disclosure | `.env`, `.git`, `backup.sql`, `robots.txt`, debug endpoint, verbose tracebacks |
| API & GraphQL | Excessive data exposure (b64 passwords), introspection, sensitive fields, CORS misconfig |
| Business logic | Price tampering, negative quantity, coupon race condition, coupon enumeration |
| Headers | Missing security headers, clickjacking, cache deception |

## Validate a full scan

```bash
# from the repository root
python3 vuln_detector.py http://127.0.0.1:8080 --authorized
```

The scan should report ~50 findings across ~33 modules, including the two
criticals (weak default credentials and JWT `alg=none`). Every finding is a
lead — verify manually before writing a report.
