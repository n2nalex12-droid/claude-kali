# WebSentry - Educational Web Vulnerability Detector

Lightweight Python-based web vulnerability scanner for **AUTHORIZED** security testing only.

> **LEGAL WARNING**: Scanning websites without written permission is ILLEGAL
> (IT Act 2000 Sec 43/66, CFAA, Computer Misuse Act). Only scan targets you
> own or have explicit authorization to test (e.g. bug bounty scope).

## Files

| File | Description |
|---|---|
| `vuln_detector.py` | Main scanner (9 detection modules) |
| `xss-inject.txt` | 350+ XSS payload reference list |
| `demo_vuln_server.py` | Deliberately vulnerable localhost app for testing the scanner |

## Installation

```bash
pip install requests
```

## Usage

```bash
python3 vuln_detector.py <target-url> --authorized
python3 vuln_detector.py http://localhost:8080 --authorized
python3 vuln_detector.py http://yoursite.com --authorized --delay 0.5
```

The `--authorized` flag is **required** (authorization gate). Without it the tool refuses to run.

## Detection Modules

| # | Module | Detects |
|---|---|---|
| 1 | Reachability & Banner | Server version / tech-stack disclosure |
| 2 | Security Headers | Missing CSP, X-Frame-Options, HSTS, Referrer-Policy etc. |
| 3 | Reflected XSS | Auto-discovers HTML forms, probes with 10 payloads |
| 4 | Error-based SQLi | MySQL / MSSQL / PostgreSQL / Oracle / SQLite error signatures |
| 5 | Sensitive Files | .env, .git, backups, phpinfo, phpMyAdmin, id_rsa (24 paths) |
| 6 | Directory Listing | Open indexes on uploads/images/backup dirs |
| 7 | Open Redirect | redirect / url / next / return params |
| 8 | TLS Check | Plain HTTP, weak ciphers (RC4/3DES) |
| 9 | Cookie Security | Missing HttpOnly / Secure flags |

Findings are sorted by severity (critical / high / medium / low / info)
and a JSON report is saved after every scan:

```
vuln_report_<host>_<timestamp>.json
```

## Test It Locally (safe demo)

```bash
# Terminal 1: start the deliberately vulnerable demo app
python3 demo_vuln_server.py

# Terminal 2: scan it
python3 vuln_detector.py http://127.0.0.1:8080 --authorized
```

The demo app contains 5 planted vulnerabilities:

1. Reflected XSS at `/search?q=`
2. Error-based SQLi at `/product?id=`
3. Exposed `/.env` file
4. Directory listing at `/uploads/`
5. Open redirect at `/redirect?url=`

The scanner detects all 5 plus header/cookie issues (16 findings total).

## Sample Report Output

```
==========================================================
 SCAN REPORT
==========================================================
 Target   : http://127.0.0.1:8080
 Requests : 161
 Summary  : HIGH=5  MEDIUM=6  LOW=4  INFO=1
==========================================================

 1. [HIGH] Possible reflected XSS in param 'q'
    Raw payload reflected without encoding at /search
    evidence: payload=<script>alert(1)</script>

 2. [HIGH] Possible SQLi (mysql) via param 'id'
    Database error leaked at /product?id=: 'warning: mysql_'

 3. [HIGH] Exposed: /.env
    Environment file exposed - may contain secrets/keys
```

## Scope & Limits

This is an **educational** scanner (a mini Nikto/ZAP). It does NOT do:
- Blind SQLi (time/boolean based)
- Stored XSS
- Authenticated scanning
- Exploitation / data extraction

For real engagements use: **OWASP ZAP**, **Burp Suite**, **sqlmap**, **Nikto**.
