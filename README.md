# WebSentry v2.2 — All-in-One Web Pentesting & Bug Bounty Detector (64 Modules, 2432 Templates)

A single-file Python toolkit for **authorized** penetration testing and security education. WebSentry v2.2 packs **64 detection modules** backed by a **2432-template pattern database** covering the vulnerability classes that still get paid in today's bug bounty era — from classic injection to request smuggling, JWT attacks, GraphQL abuse, prototype pollution, str.format SSTI, weak/default credentials and form-POST injection probing.

**New in v2.2**
- **2432+ detection templates** (1730 path + 106 body-pattern + 596 payload templates across 15 stack families) — `websentry_templates.py`
- **Progressive 3-phase scanning** — recon first, pattern-guided deep-dive on what was found, remaining modules after
- **Smart-skip engine** — pattern recognition disables useless scanning (no login form → no credential brute; no GraphQL markers → no GraphQL probes; catch-all SPA without parameters → no injection sweeps)
- **Anti-false-positive baseline** — random-path fingerprinting detects SPA catch-alls (Flutter/React soft-404s); every path probe is byte-compared + body-marker validated, so "everything returns 200" sites no longer produce 35 fake findings
- **Reports directory** — JSON reports saved to `reports/` next to the script (override with `--report-dir`)

> **Ethics & legality** — For education and authorized testing ONLY. Scanning systems you do not own or lack *written* permission to test is illegal in most jurisdictions (CFAA in the US, IT Act 2000 Sec 43/66 in India, Computer Misuse Act in the UK, EU NIS2). The scanner enforces a mandatory `--authorized` gate before every run.

---

## Repository contents

| File | Description |
|---|---|
| `vuln_detector.py` | WebSentry scanner — 64 modules, single file, only dependency is `requests` |
| `websentry_templates.py` | 2432-template detection database (auto-loaded when placed next to the script) |
| `xss-inject.txt` | ~357 XSS payloads across 12 categories (auto-loaded by the XSS module when placed next to the script) |
| `test_server/test_server.py` | Deliberately vulnerable practice app ("SentryShop") with **51 planted flaws** for safe localhost testing |
| `test_server/mock_catchall_spa.py` | Mock Flutter-style catch-all SPA fixture — reproduce the anti-false-positive baseline validation (55 fake findings → 17 real) |
| `sample_report_demo.json` | Sample JSON report from a full v2.2 scan against the practice app (53 findings, `templates` + `skipped_modules` fields included) |
| `websentry/` | **Modular toolkit** — 53 independent tools across 7 categories with a unified CLI (see `websentry/README.md`) |
| `reports/` | JSON scan reports land here automatically (created on first scan) |

---

## Quick start

```bash
pip install requests

# 1. Start the intentionally vulnerable practice app (port 8080)
python3 test_server/test_server.py

# (optional) list all 51 planted bugs
python3 test_server/test_server.py --cheatsheet

# 2. Full scan
python3 vuln_detector.py http://127.0.0.1:8080 --authorized

# 3. Fast mode (skips time-based SQLi, smuggling & command-timing checks)
python3 vuln_detector.py https://your-target.example --authorized --fast

# 4. Run selected modules only
python3 vuln_detector.py https://your-target.example --authorized --modules sqli,ssrf,jwt,cors

# 5. Skip noisy modules
python3 vuln_detector.py https://your-target.example --authorized --skip rate_limit,email_enumeration

# 6. List all 64 modules
python3 vuln_detector.py --list-modules

# 7. Template database stats (families + counts)
python3 vuln_detector.py --list-templates

# 8. Custom report directory / disable templates
python3 vuln_detector.py https://your-target.example --authorized --report-dir /tmp/scans
python3 vuln_detector.py https://your-target.example --authorized --no-templates
```

**Requirements:** Python 3.7+, `requests`. Everything else is stdlib.

**Note:** `--authorized` is mandatory — without it the scanner exits with an authorization-gate message.

---

## Template engine & progressive scanning (v2.2)

### Three phases, found-first

```
PHASE 1/3  Recon & fingerprint        headers, cookies, server/stack/WAF, CMS, robots
PHASE 2/3  Guided deep-dive           2000+ path-template sweep, body-pattern scan,
                                      stack-specific families (WordPress/Spring/
                                      Laravel/Tomcat/…), payload escalation on
                                      parameters that already showed injection
PHASE 3/3  Remaining standard modules injection, auth, JWT/OAuth, IDOR, TLS…
```

Phase 2 detects your stack from page/JS patterns (wp-content, actuator, php://
artifacts, graphql markers…) and probes ONLY the matching template families —
a WordPress site gets WordPress deep-dive, a Spring app gets the full
actuator/* sweep, anything else skips those hundreds of requests entirely.

### Smart skips (pattern recognition)

| Pattern detected | Modules skipped |
|---|---|
| No login form / catch-all SPA | `weak_credentials`, `rate_limit`, `email_enumeration` |
| No forms at all | `csrf` |
| No GraphQL markers in page/JS (SPA) | `graphql_introspection` |
| Catch-all SPA with no parameter surface | all 21 injection-family modules, `idor`, `verbose_errors`, `internal_ip`, `file_upload`, `jwt_flaws`, `oauth_misconfig` |

Skipped modules are printed during the scan and recorded under
`skipped_modules` in the JSON report — nothing is silently dropped.

### Anti-false-positive baseline (SPA soft-404 fix)

Modern SPA hosts (Flutter/React) return the same `index.html` with HTTP 200 for
EVERY path — old scanners report `/id_rsa`, `/backup.sql`, `/phpmyadmin/` as
"exposed". WebSentry v2.2:

1. Fetches 3 random nonexistent paths + the homepage before scanning;
2. Fingerprints each response (status, size, SHA-1 of body);
3. Skips any probe whose response is byte-identical to the baseline;
4. Validates every remaining hit against a per-template body **marker**
   (`id_rsa` must contain `PRIVATE KEY`, a `.zip` must start with `PK`, …);
5. Uses a HEAD-first sweep — catch-all noise is filtered by Content-Length
   before the GET is even sent.

Reproduce the validation locally:

```bash
python3 test_server/mock_catchall_spa.py 9102 &          # mock Flutter catch-all SPA
python3 vuln_detector.py http://127.0.0.1:9102 --authorized
# expect: "catch-all/SPA fallback detected", 0 critical/high,
# only the real /.DS_Store + headers + keys findings
```

On a real Flutter SPA scan this cut **55 findings → 17, all real** (headers,
real `.DS_Store`, public-by-design Google keys downgraded to `low` with
referrer/API-restriction guidance, third-party bundled libraries tagged
`[third-party lib]`).

### Reports

JSON reports are written to `reports/` beside the script:

```bash
reports/vuln_report_<host>_<YYYYmmdd_HHMMSS>.json
```

### Modular toolkit (`websentry/`)

Prefer per-tool control? The `websentry/` package ships **53 independent tools**
(recon, discovery, injection, auth, api, cms, network) behind one CLI with
built-in rate limiting, custom wordlists and JSON reports:

```bash
python3 websentry/websentry.py --list
python3 websentry/websentry.py http://127.0.0.1:8080 --authorized --tools all
bash websentry/examples/run_demo.sh   # self-test against the bundled demo app
```

See `websentry/README.md` for the full tool table and plugin API.

---

## The 64 modules

Every finding is tagged with its OWASP Top 10 (2021) category and module name.

### Template engine (v2.2)
| Module | OWASP | What it detects |
|---|---|---|
| `template_sweep` | A05 | 1730 path templates (backups, configs, logs, VCS, IDE, CI/CD, admin panels, API/debug surfaces) with body-marker validation |
| `template_body` | A09/A02 | 106 body patterns — 60+ secret formats (AWS/Stripe/GitHub/Slack/Telegram/…), 40+ verbose-error signatures, leak markers |
| `guided_deepdive` | varies | Stack-family deep-dive (WordPress/Spring/Laravel/Django/Symfony/Tomcat/Go/Node/ASP.NET/GraphQL/admin/git/docker) + payload escalation on confirmed injection points |

### Recon & configuration (passive)
| Module | OWASP | What it detects |
|---|---|---|
| `security_headers` | A05 | Missing CSP, HSTS, X-Frame-Options, COOP/CORP, etc. |
| `cookie_flags` | A05 | Cookies missing `HttpOnly` / `Secure` / `SameSite` |
| `server_disclosure` | A05 | Version leak in `Server` / `X-Powered-By` |
| `tech_stack` | A06 | CMS/framework/generator fingerprints |
| `waf_fingerprint` | A05 | Cloudflare / Akamai / Imperva / AWS WAF / F5 etc. |
| `tls_ssl` | A02 | Plain HTTP, old protocols, weak ciphers |
| `clickjacking` | A05 | No XFO / frame-ancestors |
| `csp_weakness` | A05 | `unsafe-inline`, wildcard sources in CSP |
| `mixed_content` | A02 | `http://` resources on HTTPS pages |
| `session_security` | A07 | Short / predictable session tokens |
| `dom_xss` | A03 | DOM sinks fed from `location.*`, `postMessage`, etc. |
| `csrf` | A01 | POST forms without anti-CSRF token |
| `file_upload` | A05 | File-upload endpoints (upload attack surface) |
| `postmessage` | A05 | `postMessage` with wildcard `*` + message listeners |
| `secrets_in_js` | A02 | AWS keys, Stripe/GitHub/Slack tokens, JWTs, creds in JS |
| `source_maps` | A05 | Exposed `.map` files (source code recovery) |
| `email_disclosure` | A09 | Email addresses in page source |
| `internal_ip` | A05 | Private/internal IP leak in responses |
| `websocket` | A05 | WS endpoints in client code |
| `s3_buckets` | A05 | S3 bucket URLs disclosed |

### Injection family (active)
| Module | OWASP | What it detects |
|---|---|---|
| `reflected_xss` | A03 | Raw payload reflection (uses `xss-inject.txt`) |
| `html_injection` | A03 | Attacker-controlled markup injection |
| `sqli_error` | A03 | MySQL/MSSQL/Postgres/Oracle/SQLite/Mongo error leaks |
| `sqli_boolean` | A03 | Boolean-based blind SQLi (response diff) |
| `sqli_time` | A03 | Time-based blind SQLi (`SLEEP` / `WAITFOR`) |
| `nosql_injection` | A03 | Mongo `$ne` / `$gt` / `$regex` auth bypass |
| `ldap_injection` | A03 | LDAP filter injection |
| `xpath_injection` | A03 | XPath injection |
| `command_injection` | A03 | OS command injection (echoed output + time-based) |
| `ssti` | A03 | SSTI in Jinja2/Twig/Freemarker/Velocity/ERB |
| `xxe` | A03 | XXE (in-band entity resolution + error leaks) |
| `path_traversal` | A01 | LFI reading `/etc/passwd` / `win.ini` |
| `lfi_wrappers` | A03 | PHP wrapper abuse (`php://filter`) |
| `rfi` | A03 | Remote file inclusion via canary URL |
| `prototype_pollution` | A03 | `__proto__` / `constructor` query pollution |
| `deserialization` | A08 | PHP `O:` / Java `rO0AB` deserialization surface |

### SSRF, redirects & request manipulation (active)
| Module | OWASP | What it detects |
|---|---|---|
| `ssrf` | A10 | SSRF incl. AWS/Azure/GCP cloud metadata endpoints |
| `open_redirect` | A01 | 302 + client-side redirects to attacker domain |
| `crlf_injection` | A05 | HTTP response splitting / header injection |
| `host_header_injection` | A05 | Host / X-Forwarded-Host trust |
| `cache_poisoning` | A05 | Web cache poisoning via `X-Forwarded-Host` |
| `request_smuggling` | A05 | CL.TE desync detection |
| `cors` | A05 | Origin reflection, `null` origin, wildcard + credentials |
| `http_methods` | A05 | TRACE (XST), PUT/DELETE enabled |
| `oauth_misconfig` | A07 | `redirect_uri` not validated, client_id enumeration |

### Access control & auth (active)
| Module | OWASP | What it detects |
|---|---|---|
| `weak_credentials` | A07 | Default credentials (admin/admin123 style) accepted on login forms |
| `jwt_flaws` | A07 | `alg=none` bypass, weak HMAC secrets (incl. secrets leaked in `/.env`), missing `exp` |
| `idor` | A01 | Sequential IDs accessible without auth |
| `auth_bypass` | A01 | 403 bypass via `X-Original-URL`, `X-Forwarded-For`, `..;/`, `%2e` |
| `rate_limit` | A07 | No rate limiting on auth endpoints |
| `email_enumeration` | A07 | Password-reset user enumeration |

### Discovery & exposure (active)
| Module | OWASP | What it detects |
|---|---|---|
| `sensitive_files` | A05 | `.git`, `.env`, backups, `id_rsa`, `/actuator/env`, `.npmrc`, … |
| `exposed_admin` | A05 | Admin panels, phpMyAdmin, Tomcat manager |
| `directory_listing` | A05 | `Index of /` pages |
| `graphql_introspection` | A05 | GraphQL introspection enabled |
| `api_docs` | A05 | Swagger / OpenAPI / Redoc / Spring docs exposed |
| `xmlrpc` | A05 | WordPress XML-RPC enabled |
| `cms_fingerprint` | A06/A07 | WP user enumeration via `/wp-json/wp/v2/users`, etc. |
| `robots_secrets` | A05 | Hidden paths revealed by `robots.txt` |
| `verbose_errors` | A09 | Stack traces, debug pages, exception details |
| `subdomain_takeover` | A05 | Dangling DNS fingerprints (GitHub Pages, S3, Azure, Heroku…) |

---

## Output

Findings are printed sorted by severity and saved to a JSON report:

```json
{
  "tool": "WebSentry v2.2",
  "target": "http://127.0.0.1:8080",
  "modules_total": 64,
  "catch_all_spa": false,
  "templates": {"path_templates": 1730, "body_templates": 106, "payload_templates": 596},
  "skipped_modules": {"graphql_introspection": "no GraphQL markers in page/JS"},
  "findings_count": 51,
  "findings": [
    {
      "severity": "critical",
      "title": "JWT alg=none accepted at /profile",
      "detail": "Server verifies tokens without signature - full auth bypass",
      "evidence": "token=eyJhbGciOiAibm9uZSIsICJ0eXAi...",
      "module": "jwt_flaws",
      "owasp": "A07"
    }
  ]
}
```

See `sample_report_demo.json` for a full example (53 findings from the practice app).

---

## Practice app — vulnerability map

`test_server/test_server.py` plants **51 flaws (V01–V51)** so you can validate the scanner end-to-end against every major bug class. Run `python3 test_server/test_server.py --cheatsheet` for the full list. Highlights:

| Endpoint | Planted flaw |
|---|---|
| `POST /login` | SQLi auth bypass, weak creds (`admin/admin123`), no rate limit, session fixation |
| `GET /products?q=` | UNION + blind boolean SQLi (SQLite) |
| `POST /ping` | OS command injection (echoed output + time-based) |
| `POST /xml` | XXE — external entity local file read |
| `GET /ssti?name=` | str.format SSTI (`{CONFIG}` leaks secrets) |
| `POST /deserialize` | Insecure pickle deserialization (RCE) |
| `GET /card?title=&body=` | HTML injection |
| `GET /search?q=` | Reflected XSS (payload library loaded from `xss-inject.txt`) |
| `GET/POST /comments` | Stored XSS |
| `GET /dom?q=`, `/dom#` | DOM XSS (innerHTML + location.search/hash) |
| `GET /fetch?url=` | SSRF — internal admin service + `file://` read |
| `GET /redirect?to=` | Open redirect |
| `GET /jump?next=` | CRLF / HTTP response splitting |
| `Cookie: session=` | Forgeable base64 token, no HttpOnly/Secure/SameSite flags |
| `GET /jwt` → `POST /jwt/verify` | JWT alg=none accepted, weak HMAC secret leaked in `/.env` |
| `GET /reset` | Predictable MD5 reset token + Host-header poisoning of reset link |
| `GET /admin` | Admin bypass via guessable `is_admin=1` cookie |
| `GET /profile?id=` | IDOR — any user's profile (email/SSN) without auth |
| `GET /admin-internal` | Unauthenticated internal admin endpoint |
| `POST /api/user/update` | Mass assignment → role escalation |
| `GET /download?file=`, `/view?page=` | Path traversal / LFI (`/etc/passwd`) |
| `POST /upload`, `GET /files/` | Unrestricted upload + directory listing |
| `/.env`, `/.git/config`, `/backup.sql`, `/debug`, `/error?code=` | Info disclosure, verbose traceback |
| `GET /api/users`, `/graphql`, `/cors` | Excessive data exposure, introspection, CORS misconfig |
| `POST /checkout`, `/coupon` | Price tampering, negative quantity, race condition, coupon enumeration |
| `POST /transfer` | CSRF (no token) |
| `GET /account/settings.css` | Cache deception |

---

## Bug-bounty workflow suggestion

1. **Recon first** — passive modules (`tech_stack`, `waf_fingerprint`, `api_docs`, `secrets_in_js`) tell you what you are dealing with.
2. **Wide active pass** — run the full scan with `--fast` on every in-scope host.
3. **Deep dive** — re-run targeted modules (`--modules sqli,ssrf,jwt,auth_bypass`) with a lower `--delay` on interesting endpoints.
4. **Manual verification** — every finding is a *lead*; confirm manually before reporting. Automatized results alone are rarely accepted by triage teams.
5. **Report responsibly** — use the module's OWASP tag and evidence snippet in your report.

---

## Using the XSS payload list

`xss-inject.txt` is a plain-text cheat sheet grouped by technique: basic injection, event handlers, encoding/filter bypasses, DOM sinks, CSP-bypass ideas and polyglots. The scanner auto-loads it if it sits next to `vuln_detector.py`; otherwise it falls back to a built-in payload set.

---

## Responsible use checklist

- [ ] I own the target **or** hold signed written permission.
- [ ] I am scanning only the agreed scope (hosts, ports, endpoints).
- [ ] I set a polite `--delay` (default 0.15s) to avoid disrupting the service.
- [ ] Time-based modules (`sqli_time`, `command_injection`) are used sparingly on production targets.
- [ ] I will report findings privately to the owner and not publish them without consent.

## License

Released for educational purposes. You are responsible for how you use it — scan only what you are authorized to scan.
