# WebSentry — Educational Web Vulnerability Detector

A lightweight Python toolkit for **authorized** penetration testing and security education. It bundles a multi-module web vulnerability scanner, a curated XSS payload reference, and a deliberately vulnerable demo application so you can practice safely on `localhost`.

> **Ethics & legality** — This project exists for education and authorized testing only. Scanning systems you do not own or lack *written* permission to test is illegal in most jurisdictions (e.g., CFAA in the US, IT Act 2000 Sec 43/66 in India, Computer Misuse Act in the UK). The scanner enforces an `--authorized` gate to make you acknowledge this before every run.

---

## Repository contents

| File | Description |
|---|---|
| `vuln_detector.py` | The WebSentry scanner — 9 detection modules (only dependency: `requests`) |
| `xss-inject.txt` | ~350 XSS payloads organized into 13 categories (basic injection, event handlers, encoding bypasses, context breaking, mXSS, etc.) |
| `demo_vuln_server.py` | A deliberately vulnerable demo app with 5 planted flaws, for safe local testing |

---

## Features

`vuln_detector.py` ships nine modules that run in a single pass:

1. **Security response headers audit** — checks for CSP, `X-Frame-Options`, `X-Content-Type-Options`, HSTS, Referrer-Policy and more.
2. **Reflected XSS** — probes discovered forms and URL parameters with payload variants; auto-discovers HTML forms.
3. **Error-based SQL injection** — fingerprinting for MySQL, MSSQL, PostgreSQL, Oracle and SQLite error signatures.
4. **Sensitive file exposure** — scans 24 common paths (`.env`, `.git/config`, `phpinfo.php`, backup archives, …).
5. **Directory listing** — detects `Index of /` pages that leak directory contents.
6. **Open redirect** — tests redirect parameters for unvalidated external targets.
7. **Cookie security flags** — flags cookies missing `HttpOnly`, `Secure`, or `SameSite`.
8. **Weak TLS cipher suites** — enumerates SSL/TLS ciphers and reports deprecated ones (SSLv3, RC4, 3DES, …).
9. **Information disclosure** — server banners, version fingerprints, verbose error pages.

The JSON report groups every finding by severity (`CRITICAL` → `HIGH` → `MEDIUM` → `LOW` → `INFO`) with evidence and a suggested remediation for each.

---

## Quick start

```bash
# 1. Start the intentionally vulnerable demo app (port 8080)
python3 demo_vuln_server.py

# 2. In another terminal, scan it
python3 vuln_detector.py http://127.0.0.1:8080 --authorized

# 3. Tune request pacing (seconds between requests)
python3 vuln_detector.py http://127.0.0.1:8080 --authorized --delay 0.5
```

A scan against the demo server produces a JSON report similar to `vuln_report_*.json`, detecting all five planted vulnerabilities: reflected XSS on `/search`, SQL error leakage on `/product`, exposed `.env`, directory listing under `/uploads/`, and an open redirect at `/redirect`.

**Requirements:** Python 3.7+ and the `requests` library (`pip install requests`).

**Note:** `--authorized` is mandatory; without it the scanner exits with an authorization-gate message.

---

## Using the XSS payload list

`xss-inject.txt` is a plain-text cheat sheet grouped by technique:

- Basic script/tag injection
- Event handlers (`onerror`, `onload`, `onfocus`, …)
- Encoding & filter-bypass variants (HTML entities, UTF-7, case tricks)
- Storage-oriented vectors (comment fields, profile fields)
- DOM-based sinks (`innerHTML`, `document.write`, `location.*`)
- CSP-bypass ideas and polyglot payloads

Use it as reference material while manually testing forms, URLs, and rich-text inputs on targets you own.

---

## Demo app vulnerability map

`demo_vuln_server.py` plants exactly five flaws so you can validate the scanner end-to-end:

| # | Endpoint | Flaw |
|---|---|---|
| 1 | `/search?q=` | Reflected XSS (raw output) |
| 2 | `/product?id=` | Error-based SQLi (verbose DB error) |
| 3 | `/.env` | Sensitive credential file exposed |
| 4 | `/uploads/` | Directory listing enabled |
| 5 | `/redirect?url=` | Unvalidated open redirect |

---

## Responsible use checklist

- [ ] I own the target **or** hold signed written permission.
- [ ] I am scanning only the agreed scope (hosts, ports, endpoints).
- [ ] I set a polite `--delay` to avoid disrupting the service.
- [ ] I will report findings privately to the owner and not publish them without consent.

## License

Released for educational purposes. You are responsible for how you use it — scan only what you are authorized to scan.
