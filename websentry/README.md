# WebSentry v2.0 — 53-Tool Modular Web Pentesting & Bug-Bounty Toolkit

A modular Python toolkit for **authorized** web application penetration testing
and bug-bounty work. 53 focused tools across 7 categories, one unified CLI,
built-in rate limiting and a mandatory authorization gate.

> **Ethics & legality** — Education and authorized testing ONLY. Scanning
> systems you do not own or lack *written* permission to test is illegal in
> most jurisdictions (CFAA in the US, IT Act 2000 Sec 43/66 in India,
> Computer Misuse Act in the UK, EU NIS2). WebSentry refuses to run without
> the `--authorized` flag.

---

## Quick start

```bash
pip install requests        # optional - urllib fallback works without it

# list all 53 tools
python3 websentry.py --list

# full scan (add --authorized or the scanner stops)
python3 websentry.py https://target.example --authorized

# run whole categories
python3 websentry.py https://target.example --authorized --tools recon,injection

# run specific tools
python3 websentry.py https://target.example --authorized --tools sqli-error,xss-reflected,jwt-analyzer

# polite full scan with a JSON report
python3 websentry.py https://target.example --authorized --delay 0.3 --report report.json

# self-test against the bundled vulnerable demo app (localhost only)
bash examples/run_demo.sh
```

Every scan writes a machine-readable JSON report (`--report`) sorted by
severity, plus a colored console summary. See `example-report.json` for the
output produced against the bundled demo app.

---

## The 53 tools

### Recon & OSINT (8)
| Tool | What it does |
|---|---|
| `subdomain-enum` | Passive subdomains via crt.sh + HackerTarget |
| `dns-enum` | A/MX/NS/TXT/CNAME records + AXFR zone-transfer attempt |
| `whois-lookup` | RDAP registration data, expiry-date takeover risk |
| `port-scan` | Threaded TCP scan of 120 common ports |
| `banner-grab` | Service banner grabbing + version disclosure |
| `tech-fingerprint` | Stack fingerprinting from headers/HTML/cookies |
| `wayback-urls` | Historic URLs from the Wayback Machine CDX index |
| `email-harvest` | Email harvesting from homepage + first-level links |

### Content discovery (8)
| Tool | What it does |
|---|---|
| `dir-bruteforce` | Common path brute-force + directory-listing detection |
| `backup-finder` | `.bak` `~` `.old` `.swp` copies of source/config files |
| `admin-finder` | Admin panels, consoles and login surfaces |
| `param-fuzzer` | Reflected/behavioural parameter discovery (feeds injection tools) |
| `robots-wellknown` | robots.txt, sitemap, security.txt, crossdomain.xml |
| `js-secrets` | API keys/tokens/secrets leaked in client-side JavaScript |
| `api-doc-finder` | Exposed Swagger/OpenAPI/WSDL documentation |
| `exposed-repos` | `.git`, `.svn`, `.env`, DB dumps, CI configs |

### Injection (13)
| Tool | What it does |
|---|---|
| `sqli-error` | Error-based SQLi (MySQL/Pg/MSSQL/Oracle/SQLite signatures) |
| `sqli-boolean` | Boolean-based blind SQLi via true/false differentials |
| `sqli-time` | Time-based blind SQLi (SLEEP/WAITFOR/pg_sleep) |
| `xss-reflected` | Reflected XSS with encoding-aware payload matching |
| `xss-dom` | DOM-XSS heuristics: source-to-sink flows in JS |
| `cmd-injection` | OS command injection via `;` `\|` `&&` `$()` separators |
| `ssrf-probe` | SSRF incl. cloud metadata (169.254.169.254) and `file://` |
| `lfi-scanner` | LFI/path traversal: Linux passwd, win.ini, php://filter |
| `rfi-scanner` | Remote file inclusion error signatures |
| `xxe-tester` | XXE file-read on XML-accepting endpoints |
| `ssti-tester` | SSTI: Jinja2/Twig/Freemarker/ERB math evaluation |
| `crlf-injection` | HTTP response splitting / header injection |
| `open-redirect` | 30x + client-side redirects to attacker hosts |

### Auth & session (6)
| Tool | What it does |
|---|---|
| `login-bruteforce` | Top-10 weak credential check on the login form |
| `default-creds` | Default creds on Tomcat/JBoss/Grafana/phpMyAdmin/Adminer |
| `basic-auth-brute` | HTTP Basic authentication wordlist attempt |
| `jwt-analyzer` | alg=none, weak HMAC secrets, missing exp, kid traversal |
| `session-analysis` | Cookie flag audit (Secure/HttpOnly/SameSite) + entropy |
| `host-header-attack` | Host/X-Forwarded-Host reflection, reset poisoning |

### API & web services (6)
| Tool | What it does |
|---|---|
| `graphql-probe` | Endpoint discovery + introspection/GraphiQL exposure |
| `rest-fuzzer` | Common REST path fuzzing, sensitive JSON flagging |
| `cors-check` | Origin reflection, null origin, wildcard+credentials |
| `websocket-scan` | WS discovery + cross-origin upgrade testing |
| `api-version-check` | Live versioned API paths (v1..v5) |
| `rate-limit-test` | 40-request burst to verify throttling |

### CMS & framework (3)
| Tool | What it does |
|---|---|
| `wordpress-scan` | User enum, XML-RPC, readme.html, debug.log, install page |
| `cms-fingerprint` | 14-platform CMS/framework fingerprinting |
| `debug-endpoints` | phpinfo, Spring actuator, ELMAH, expvar, trace.axd, metrics |

### Network & protocol (9)
| Tool | What it does |
|---|---|
| `tls-analyzer` | TLSv1.0/1.1 negotiation, cert expiry, hostname mismatch |
| `security-headers` | CSP, HSTS, nosniff, referrer/permissions policy |
| `clickjacking-check` | X-Frame-Options / frame-ancestors framing check |
| `http-methods` | TRACE (XST), PUT/DELETE probes on a scratch path |
| `request-smuggling` | CL.TE / TE.CL differentials (indicative) |
| `cache-deception` | Caching-layer detection for cache-deception testing |
| `cache-policy` | Cache-Control audit on sensitive paths |
| `waf-detect` | 11 WAF/CDN fingerprints via benign malicious-looking probes |
| `info-leak` | Stack traces, internal IPs, sensitive comments, source maps |

---

## Design notes

- **Safety first** — built-in per-request delay, polite wordlists, no
  destructive payloads (PUT/DELETE only touch a scratch file, no data
  destruction), external intel APIs skipped for localhost/private targets.
- **Modular** — every tool is a small class; the registry auto-discovers it.
- **Shared discovery** — `param-fuzzer` results feed the injection tools via
  the scan context, avoiding duplicate probing.
- **Zero hard dependencies** — uses `requests` when available, falls back to
  the Python standard library otherwise.
- **Custom wordlists** — pass `--wordlists <dir>` with any of
  `dirs.txt`, `params.txt`, `api_paths.txt`, `passwords.txt`,
  `admin_paths.txt`, `jwt_secrets.txt`, `backup_targets.txt`,
  `backup_suffixes.txt` to override the built-ins.

### Write your own tool

```python
# tools/my_module.py
from core.base import BaseTool, register
from core.http import HttpClient

@register
class ScreenshotHunter(BaseTool):
    name = "screenshot-hunter"          # unique CLI name
    category = "discovery"              # recon|discovery|injection|auth|api|cms|network
    description = "Find exposed screenshot/debug PNGs."

    def run(self):
        cli = HttpClient(self.ctx)
        for path in ("/screenshot.png", "/debug.png"):
            r = cli.get(self.ctx.url(path))
            if r.status == 200:
                self.add("low", f"Found {path}", "Debug screenshot exposed.")
```

Add the module to `tools/__init__.py` — done. It shows up in `--list` and
`--tools` automatically.

## Validation

`examples/run_demo.sh` starts the bundled deliberately-vulnerable app
(`examples/demo_target.py`, localhost only, 18+ seeded flaws) and scans it with
all 53 tools. The reference run reports 74 findings incl. command injection,
LFI, SSTI, reflected XSS, open redirect, SSRF file-read, exposed `.git`/`.env`,
CORS with credentials, TRACE/PUT, GraphQL introspection and a cross-origin
WebSocket — see `example-report.json`.

## Superseded files

The old single-file `vuln_detector.py` (60 modules) is fully superseded by
this toolkit; its remaining useful payload set lives on in `xss-inject.txt`
(load it with any HTTP fuzzer, or point `--wordlists` at a directory
containing a converted `params.txt`).

## License

MIT — see `LICENSE`. You are responsible for how you use this toolkit:
scan only what you are authorized to scan.
