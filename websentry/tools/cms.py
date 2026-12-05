"""CMS & framework tools (3)."""
from __future__ import annotations

import re

from core.base import BaseTool, register
from core.http import HttpClient

CMS_MARKERS = [
    ("WordPress", r"wp-content|wp-includes"),
    ("Joomla", r"Joomla!|/media/jui|com_content"),
    ("Drupal", r"Drupal\.settings|drupal\.js|/sites/default/files"),
    ("Magento", r"Magento|skin/frontend|mage/"),
    ("Ghost", r"ghost-sdk|content/images/size"),
    ("Next.js", r"__NEXT_DATA__|/_next/static"),
    ("Nuxt", r"__NUXT__|/_nuxt/"),
    ("Gatsby", r"___gatsby"),
    ("Django", r"csrfmiddlewaretoken|__admin_media_prefix__"),
    ("Laravel", r"laravel_session|XSRF-TOKEN"),
    ("ASP.NET", r"__VIEWSTATE|X-AspNet-Version"),
    ("Ruby on Rails", r"csrf-param.*content|X-Rails"),
    ("Shopify", r"cdn\.shopify\.com|Shopify\.theme"),
    ("Wix", r"wixstatic|wix-code"),
]


@register
class CmsFingerprint(BaseTool):
    name = "cms-fingerprint"
    category = "cms"
    description = "Fingerprint CMS/framework from HTML markers and headers."

    def run(self):
        ctx = self.ctx
        r = HttpClient(ctx).get(ctx.target)
        if r.status == 0:
            self.add("high", "Target unreachable", r.error)
            return
        found = []
        for name, pat in CMS_MARKERS:
            if re.search(pat, r.body, re.I):
                found.append(name)
        if found:
            self.add("info", f"CMS/framework identified: {', '.join(found)}",
                     "Match known CVEs for these platforms and versions.",
                     evidence=r.header("server") or r.header("x-powered-by"))
        else:
            self.add("info", "No known CMS markers found",
                     "Custom or well-hidden stack.")


@register
class WordpressScan(BaseTool):
    name = "wordpress-scan"
    category = "cms"
    description = "WordPress-specific checks: user enum, XML-RPC, readme, debug log."

    def run(self):
        ctx = self.ctx
        cli = HttpClient(ctx)
        is_wp = False
        home = cli.get(ctx.target)
        if home.status and re.search(r"wp-content|wp-includes|/wp-json", home.body, re.I):
            is_wp = True
        login = cli.get(ctx.url("/wp-login.php"))
        if login.status == 200 and re.search(r"wp-admin|user_login", login.body, re.I):
            is_wp = True
            self.add("info", "WordPress login page exposed", url=ctx.url("/wp-login.php"))
        if not is_wp:
            self.add("info", "Target is not WordPress",
                     "No wp-content / wp-login markers found.")
            return
        # user enumeration via REST
        r = cli.get(ctx.url("/wp-json/wp/v2/users"))
        if r.status == 200 and '"slug"' in r.body:
            self.add("low", "WordPress user enumeration via REST API",
                     "Valid usernames disclosed at /wp-json/wp/v2/users - aids brute force.",
                     evidence=r.body[:200], url=ctx.url("/wp-json/wp/v2/users"))
        # XML-RPC
        r = cli.post(ctx.url("/xmlrpc.php"),
                     data="<methodCall><methodName>system.listMethods</methodName></methodCall>",
                     headers={"Content-Type": "text/xml"}, allow_redirects=False)
        if r.status == 200 and "system.listMethods" in r.body:
            self.add("medium", "XML-RPC interface enabled",
                     "Allows pingback DDoS amplification and credential brute-force.",
                     url=ctx.url("/xmlrpc.php"))
        # readme with version
        r = cli.get(ctx.url("/readme.html"))
        if r.status == 200 and "WordPress" in r.body:
            m = re.search(r"Version\s+(\d+\.\d+[\.\d]*)", r.body)
            extra = f" (version {m.group(1)})" if m else ""
            self.add("low", f"readme.html exposed{extra}",
                     "Confirms WordPress and its version - match against known CVEs.",
                     url=ctx.url("/readme.html"))
        # debug log
        r = cli.get(ctx.url("/wp-content/debug.log"))
        if r.status == 200:
            self.add("medium", "WordPress debug.log exposed",
                     "PHP warnings/notices with paths and possibly sensitive data.",
                     url=ctx.url("/wp-content/debug.log"))
        # install page
        r = cli.get(ctx.url("/wp-admin/install.php"))
        if r.status == 200 and "install" in r.body.lower():
            self.add("medium", "WordPress install page reachable",
                     "Unfinished installs allow attacker to register the admin account.",
                     url=ctx.url("/wp-admin/install.php"))


@register
class DebugEndpoints(BaseTool):
    name = "debug-endpoints"
    category = "cms"
    description = "Debug/status endpoints: phpinfo, Spring actuator, ELMAH, expvar, metrics."

    CHECKS = [
        ("/phpinfo.php", r"PHP Version|phpinfo\(\)", "high", "phpinfo page exposed",
         "Full PHP configuration + environment variables leak."),
        ("/info.php", r"PHP Version|phpinfo\(\)", "high", "phpinfo page exposed (/info.php)",
         "Full PHP configuration + environment variables leak."),
        ("/test.php", r"PHP Version", "medium", "test.php exposes PHP config", None),
        ("/server-status", r"Apache Status|server-status", "medium",
         "Apache server-status exposed", "Live request/URL monitoring leak."),
        ("/server-info", r"Apache Server Information", "medium",
         "Apache server-info exposed", "Full module and config dump."),
        ("/actuator", r'"_links"', "medium", "Spring Boot actuator exposed",
         "Management API publicly reachable."),
        ("/actuator/env", r'"propertySources"|"activeProfiles"', "high",
         "Spring Boot /actuator/env exposed", "Often contains DB/cloud secrets in plaintext."),
        ("/_profiler", r"Symfony profiler|_profiler", "high",
         "Symfony profiler exposed", "Request profiling with full server state."),
        ("/debug/vars", r'"memstats"', "high", "Go expvar debug endpoint exposed",
         "Runtime variables and command-line flags leak."),
        ("/elmah.axd", r"ELMAH|Error Log", "high", "ELMAH error log exposed",
         "Full exception details incl. stack traces and cookies."),
        ("/trace.axd", r"Application Trace|trace\.axd", "high",
         "ASP.NET trace.axd exposed", "Request traces with session/state data."),
        ("/console", r"play framework|Web Console", "medium",
         "Debug console reachable", None),
        ("/metrics", r"# HELP|# TYPE", "low", "Prometheus metrics endpoint public",
         "Internal performance data and endpoint names leak."),
    ]

    def run(self):
        ctx = self.ctx
        cli = HttpClient(ctx)
        found = 0
        for path, pat, sev, title, note in self.CHECKS:
            r = cli.get(ctx.url(path), allow_redirects=False)
            if r.status == 200 and re.search(pat, r.body, re.I):
                found += 1
                self.add(sev, title, note or "Debug/status endpoint is publicly reachable.",
                         evidence=r.body[:150], url=ctx.url(path))
        # heapdump via HEAD (avoid downloading megabytes)
        r = cli.head(ctx.url("/actuator/heapdump"), allow_redirects=False)
        if r.status == 200:
            found += 1
            self.add("high", "Spring Boot heapdump endpoint exposed",
                     "Memory dumps frequently contain passwords and session tokens.",
                     url=ctx.url("/actuator/heapdump"))
        if found == 0:
            self.add("info", "No debug/status endpoints found",
                     f"Probed {len(self.CHECKS) + 1} endpoints.")
