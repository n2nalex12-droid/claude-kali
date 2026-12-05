"""Content discovery tools (8): dirs, backups, admin, params, robots, JS secrets, API docs, exposed repos."""
from __future__ import annotations

import json
import random
import re

from core.base import BaseTool, register
from core.http import HttpClient
from core.wordlists import get as wl_get


@register
class DirBruteforce(BaseTool):
    name = "dir-bruteforce"
    category = "discovery"
    description = "Brute-force common directories/paths; flag directory listings."

    LISTING_RE = re.compile(r"(<title>Index of|Directory listing for|<h1>Index of)", re.I)
    INTERESTING = re.compile(r"(backup|dump|old|config|private|debug|test|dev)", re.I)

    def run(self):
        ctx = self.ctx
        cli = HttpClient(ctx)
        paths = wl_get("dirs", ctx.options.get("wordlists_dir"))
        medium, low, protected, listings = [], [], [], []
        for p in paths:
            r = cli.get(ctx.url("/" + p.lstrip("/")), allow_redirects=False)
            if r.status == 200:
                if self.LISTING_RE.search(r.body):
                    listings.append(p)
                elif self.INTERESTING.search(p):
                    medium.append((p, len(r.body)))
                else:
                    low.append((p, len(r.body)))
            elif r.status in (401, 403):
                protected.append((p, r.status))
        for p in listings:
            self.add("medium", f"Directory listing exposed: /{p}",
                     "Server renders a browsable index of files - source/backups can be downloaded.",
                     url=ctx.url("/" + p))
        if medium:
            self.add("medium", f"{len(medium)} interesting paths found (HTTP 200)",
                     "; ".join(f"/{p} ({n}b)" for p, n in medium[:12]))
        if low:
            self.add("low", f"{len(low)} additional paths found (HTTP 200)",
                     "; ".join(f"/{p} ({n}b)" for p, n in low[:15]))
        if protected:
            self.add("info", f"{len(protected)} protected paths exist (401/403)",
                     "; ".join(f"/{p} ({s})" for p, s in protected[:12]))
        if not (medium or low or protected or listings):
            self.add("info", "No common paths found",
                     f"Checked {len(paths)} paths with no 200/401/403 responses.")


@register
class BackupFinder(BaseTool):
    name = "backup-finder"
    category = "discovery"
    description = "Editor/backup copies of source and config files (.bak, ~, .old, .swp...)."

    SENSITIVE_RE = re.compile(
        r"(password|secret|api[_-]?key|DB_|token|BEGIN (RSA |EC )?PRIVATE)", re.I)

    def run(self):
        ctx = self.ctx
        cli = HttpClient(ctx)
        rnd = f"websentry-{random.randint(1000, 9999)}"
        baseline = cli.get(ctx.url(f"/{rnd}.bak"))
        spa_fallback = baseline.status == 200
        targets = wl_get("backup_targets", ctx.options.get("wordlists_dir"))
        suffixes = wl_get("backup_suffixes", ctx.options.get("wordlists_dir"))
        found = []
        for t in targets:
            cands = [t + s for s in suffixes] + [f".{t}.swp", f"{t}.swp"]
            for cand in cands:
                r = cli.get(ctx.url("/" + cand))
                if r.status == 200:
                    if spa_fallback and abs(len(r.body) - len(baseline.body)) < 20:
                        continue
                    found.append((cand, r.body[:150]))
        if found:
            for cand, snippet in found[:12]:
                sev = "high" if self.SENSITIVE_RE.search(snippet) else "medium"
                self.add(sev, f"Backup/source copy exposed: /{cand}",
                         "Backup copies leak source code, credentials or configuration.",
                         evidence=snippet, url=ctx.url("/" + cand))
        else:
            self.add("info", "No backup copies found",
                     f"Checked {len(targets) * (len(suffixes) + 2)} candidate paths."
                     + (" (SPA fallback detected; results content-verified)" if spa_fallback else ""))


@register
class AdminFinder(BaseTool):
    name = "admin-finder"
    category = "discovery"
    description = "Locate admin panels, consoles and login surfaces."

    MARKERS = re.compile(
        r"(<input[^>]+type=[\"']?password|log[ -]?in|sign[ -]?in|dashboard|"
        r"administrator|admin panel|management console)", re.I)

    def run(self):
        ctx = self.ctx
        cli = HttpClient(ctx)
        paths = wl_get("admin_paths", ctx.options.get("wordlists_dir"))
        hits = []
        for p in paths:
            r = cli.get(ctx.url("/" + p.lstrip("/")), allow_redirects=False)
            if r.status == 200 and self.MARKERS.search(r.body):
                hits.append(p)
            elif r.status in (401, 403):
                hits.append(f"{p} ({r.status})")
        if hits:
            self.add("medium", f"Admin/login surfaces discovered ({len(hits)})",
                     "These endpoints are prime brute-force and exploit targets.",
                     evidence="; ".join(hits[:12]))
        else:
            self.add("info", "No admin panels found", f"Checked {len(paths)} paths.")


@register
class ParamFuzzer(BaseTool):
    name = "param-fuzzer"
    category = "discovery"
    description = "Discover reflected/behavioural GET parameters; results feed injection tools."

    def run(self):
        ctx = self.ctx
        cli = HttpClient(ctx)
        names = wl_get("params", ctx.options.get("wordlists_dir"))
        marker = f"ws{random.randint(100000, 999999)}"
        base = cli.get(ctx.target)
        if base.status == 0:
            self.add("high", "Target unreachable", base.error)
            return
        reflective, behavioural = [], []
        for n in names:
            sep = "&" if "?" in ctx.target else "?"
            url = f"{ctx.target}{sep}{n}={marker}"
            r = cli.get(url)
            if r.status == 0:
                continue
            if marker in r.body:
                reflective.append(n)
            if abs(len(r.body) - len(base.body)) > 150 or r.status != base.status:
                behavioural.append(n)
        ctx.shared["reflected_params"] = reflective
        ctx.shared["reflected_url"] = ctx.target
        if reflective:
            self.add("medium", f"{len(reflective)} reflected parameters found",
                     "User input is echoed back unfiltered - prime XSS/injection testing targets.",
                     evidence=", ".join(reflective[:20]))
        if behavioural:
            self.add("info", f"{len(behavioural)} parameters change server behaviour",
                     "Response differs when these params are set.",
                     evidence=", ".join(behavioural[:20]))
        if not reflective and not behavioural:
            self.add("info", "No reflective/behavioural parameters found",
                     f"Tested {len(names)} parameter names on {ctx.target}.")


@register
class RobotsWellknown(BaseTool):
    name = "robots-wellknown"
    category = "discovery"
    description = "robots.txt / sitemap.xml / security.txt / crossdomain.xml analysis."

    def run(self):
        ctx = self.ctx
        cli = HttpClient(ctx)
        r = cli.get(ctx.url("/robots.txt"))
        if r.status == 200 and ("user-agent" in r.body.lower() or "disallow" in r.body.lower()):
            disallowed = re.findall(r"Disallow:\s*(\S+)", r.body, re.I)
            if disallowed:
                self.add("info", f"robots.txt discloses {len(disallowed)} hidden paths",
                         "Disallow entries reveal internal structure - probe them manually.",
                         evidence="; ".join(disallowed[:12]))
        r = cli.get(ctx.url("/sitemap.xml"))
        if r.status == 200 and ("<urlset" in r.body.lower() or "<sitemapindex" in r.body.lower()):
            n = len(re.findall(r"<loc>", r.body, re.I))
            self.add("info", f"sitemap.xml with {n} URLs",
                     "Sitemap reveals the intended site structure.",
                     url=ctx.url("/sitemap.xml"))
        r = cli.get(ctx.url("/.well-known/security.txt"))
        if r.status == 200:
            self.add("info", "security.txt present", r.body[:120])
        else:
            self.add("low", "No security.txt (RFC 9116)",
                     "Add /.well-known/security.txt with contact info for vulnerability reports.")
        r = cli.get(ctx.url("/crossdomain.xml"))
        if r.status == 200 and re.search(r"allow-access-from[^>]*domain\s*=\s*[\"']\*",
                                         r.body, re.I):
            self.add("medium", "Permissive crossdomain.xml",
                     "Wildcard Flash cross-domain policy (legacy but exploitable).")


JS_SECRET_PATTERNS = [
    ("AWS Access Key ID", re.compile(r"AKIA[0-9A-Z]{16}"), "high"),
    ("Google API key", re.compile(r"AIza[0-9A-Za-z_\-]{35}"), "high"),
    ("Slack token", re.compile(r"xox[baprs]-[0-9A-Za-z\-]{10,}"), "high"),
    ("Private key block", re.compile(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----"), "critical"),
    ("Firebase URL", re.compile(r"https://[a-z0-9\-]+\.firebaseio\.com"), "low"),
    ("Internal host in JS", re.compile(r"https?://(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)[\d.]+"), "low"),
    ("Hardcoded credential", re.compile(
        r"(?i)(apikey|api_key|api-key|secret|passwd|password)[\"']?\s*[:=]\s*[\"'][A-Za-z0-9_\-\./+]{12,}[\"']"), "medium"),
]


@register
class JsSecrets(BaseTool):
    name = "js-secrets"
    category = "discovery"
    description = "Scan inline + external JavaScript for leaked API keys, tokens and secrets."

    def run(self):
        ctx = self.ctx
        cli = HttpClient(ctx)
        from core.base import collect_scripts
        files = collect_scripts(ctx, cli, max_files=10)
        found = []
        for label, code in files:
            for label_pat, pat, sev in JS_SECRET_PATTERNS:
                for m in pat.finditer(code):
                    found.append((label, label_pat, sev, m.group(0)[:120]))
        if found:
            for src, kind, sev, snippet in found[:12]:
                self.add(sev, f"{kind} leaked in JavaScript ({src})",
                         "Secrets in client-side code are public - rotate and move server-side.",
                         evidence=snippet)
        else:
            self.add("info", "No secrets found in JavaScript",
                     "Scanned inline scripts + up to 10 external files.")


@register
class ApiDocFinder(BaseTool):
    name = "api-doc-finder"
    category = "discovery"
    description = "Find exposed Swagger/OpenAPI/WSDL documentation and parse endpoint counts."

    DOC_PATHS = [
        "/swagger.json", "/openapi.json", "/api/swagger.json", "/api/openapi.json",
        "/openapi.yaml", "/api-docs", "/api-docs.json", "/v2/api-docs",
        "/v3/api-docs", "/swagger-ui.html", "/swagger-ui/", "/swagger/", "/redoc",
        "/api/v1/openapi.json", "/api/v2/openapi.json", "/wsdl", "/api/wsdl",
    ]

    def run(self):
        ctx = self.ctx
        cli = HttpClient(ctx)
        found = 0
        for p in self.DOC_PATHS:
            r = cli.get(ctx.url(p), allow_redirects=False)
            if r.status != 200:
                continue
            found += 1
            parsed = False
            if p.endswith(".json") or "api-docs" in p:
                try:
                    spec = json.loads(r.body)
                    n = len(spec.get("paths", {}))
                    title = spec.get("info", {}).get("title", "")
                    self.add("medium", f"API documentation exposed: {p}",
                             f"OpenAPI/Swagger spec '{title}' with {n} documented endpoints is public.",
                             url=ctx.url(p))
                    parsed = True
                except Exception:
                    pass
            if not parsed and re.search(r"swagger|redoc|wsdl", r.body, re.I):
                self.add("medium", f"API docs UI exposed: {p}",
                         "Interactive API documentation is publicly reachable.",
                         url=ctx.url(p))
        if not found:
            self.add("info", "No API documentation found",
                     f"Probed {len(self.DOC_PATHS)} common documentation paths.")


@register
class ExposedRepos(BaseTool):
    name = "exposed-repos"
    category = "discovery"
    description = "Exposed VCS directories, env files, DB dumps and CI configs."

    CHECKS = [
        ("/.git/HEAD", re.compile(r"ref:\s*refs/"), "high",
         "Git repository exposed (/.git/)", "Full source history may be downloadable."),
        ("/.git/config", re.compile(r"\[core\]"), "high",
         "Git config exposed", "Reveals remotes and possibly credentials."),
        ("/.svn/entries", None, "high", "SVN working copy exposed", None),
        ("/.svn/wc.db", None, "high", "SVN wc.db exposed", None),
        ("/.hg/hgrc", None, "high", "Mercurial repo config exposed", None),
        ("/.env", re.compile(r"^[A-Z][A-Z0-9_]*=", re.M), "high",
         ".env file exposed", "Environment files frequently contain DB/cloud secrets."),
        ("/.bash_history", None, "high", "Shell history exposed", None),
        ("/backup.sql", None, "high", "Database dump exposed (backup.sql)", None),
        ("/db.sql", None, "high", "Database dump exposed (db.sql)", None),
        ("/dump.sql", None, "high", "Database dump exposed (dump.sql)", None),
        ("/.gitlab-ci.yml", None, "medium", "CI pipeline config exposed", None),
        ("/docker-compose.yml", re.compile(r"services:|image:"), "medium",
         "docker-compose.yml exposed", "May reveal internal services and secrets."),
        ("/web.config", re.compile(r"<configuration|<system.web"), "medium",
         "web.config exposed", None),
        ("/composer.json", None, "low", "composer.json exposed",
         "Dependency list disclosed - helpful for known-CVE matching."),
        ("/package.json", None, "low", "package.json exposed",
         "Dependency list disclosed - helpful for known-CVE matching."),
        ("/.DS_Store", None, "low", ".DS_Store exposed", "Directory names leak."),
    ]

    def run(self):
        ctx = self.ctx
        cli = HttpClient(ctx)
        hits = 0
        for path, pat, sev, title, note in self.CHECKS:
            r = cli.get(ctx.url(path), allow_redirects=False)
            if r.status == 200 and (pat is None or pat.search(r.body)):
                hits += 1
                self.add(sev, title, note or "Sensitive artifact is publicly retrievable.",
                         evidence=r.body[:150], url=ctx.url(path))
        if not hits:
            self.add("info", "No exposed repos/dumps/configs found",
                     f"Checked {len(self.CHECKS)} artifact paths.")
