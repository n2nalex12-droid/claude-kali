"""Reconnaissance & OSINT tools (8)."""
from __future__ import annotations

import datetime
import json
import re
import shutil
import socket
import subprocess
import threading
import urllib.parse

from core.base import BaseTool, register, is_local_target
from core.http import HttpClient

TOP_PORTS = [
    21, 22, 23, 25, 53, 80, 81, 88, 110, 111, 135, 139, 143, 389, 443, 445,
    465, 500, 514, 587, 623, 631, 636, 873, 990, 993, 995, 1080, 1099, 1194,
    1433, 1521, 1723, 1883, 2049, 2082, 2083, 2086, 2087, 2095, 2123, 2181,
    2375, 2376, 2379, 2425, 3000, 3128, 3260, 3268, 3269, 3306, 3389, 3690,
    4369, 4443, 4444, 4848, 5000, 5060, 5222, 5432, 5555, 5672, 5800, 5900,
    5984, 6000, 6379, 6443, 6666, 7000, 7001, 7002, 8000, 8001, 8008, 8009,
    8010, 8020, 8042, 8069, 8080, 8081, 8086, 8088, 8090, 8181, 8443, 8500,
    8545, 8686, 8761, 8983, 9000, 9001, 9042, 9090, 9091, 9100, 9200, 9300,
    9418, 9443, 9595, 9999, 10000, 10250, 11211, 15672, 18080, 18081, 20000,
    27017, 27018, 28017, 50000, 50070, 55553, 61616,
]

RISKY_PORTS = {
    21: "FTP", 23: "Telnet", 25: "SMTP", 445: "SMB", 1433: "MSSQL",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC",
    6379: "Redis", 9200: "Elasticsearch", 11211: "Memcached",
    27017: "MongoDB", 2375: "Docker API", 6443: "Kubernetes API",
}

EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")


@register
class SubdomainEnum(BaseTool):
    name = "subdomain-enum"
    category = "recon"
    description = "Passive subdomain discovery via crt.sh + HackerTarget (external APIs)."

    def run(self):
        ctx = self.ctx
        if is_local_target(ctx.host):
            self.add("info", "External subdomain enumeration skipped",
                     "Target is localhost/private; certificate-transparency APIs are not queried.")
            return
        subs = set()
        cli = HttpClient(ctx)
        try:
            r = cli.get(f"https://crt.sh/?q=%25.{ctx.host}&output=json", timeout=25)
            if r.status == 200:
                data = json.loads(r.body)
                for row in data[:800]:
                    for name in str(row.get("name_value", "")).split("\n"):
                        name = name.strip().lower().lstrip("*.")
                        if name.endswith("." + ctx.host) and "*" not in name:
                            subs.add(name)
        except Exception:
            pass
        try:
            r = cli.get(f"https://api.hackertarget.com/hostsearch/?q={ctx.host}", timeout=15)
            if r.status == 200 and "\n" in r.body:
                for line in r.body.strip().splitlines():
                    host = line.split(",")[0].strip().lower()
                    if host.endswith("." + ctx.host):
                        subs.add(host)
        except Exception:
            pass
        subs.discard(ctx.host)
        if subs:
            self.add("info", f"{len(subs)} subdomains discovered (passive)",
                     "Found via certificate transparency / passive DNS. Add in-scope hosts to your authorization before testing.",
                     evidence=", ".join(sorted(subs)[:40]))
            live = []
            for s in sorted(subs)[:25]:
                try:
                    socket.gethostbyname(s)
                    live.append(s)
                except socket.error:
                    pass
            if live:
                self.add("info", f"{len(live)}/{len(subs)} sampled subdomains resolve",
                         ", ".join(live[:15]))
        else:
            self.add("info", "No subdomains found via passive sources",
                     "crt.sh and HackerTarget returned nothing for this domain.")


@register
class DnsEnum(BaseTool):
    name = "dns-enum"
    category = "recon"
    description = "DNS records (A/MX/NS/TXT/CNAME) and a zone-transfer (AXFR) attempt."

    def run(self):
        ctx = self.ctx
        try:
            ip = socket.gethostbyname(ctx.host)
            self.add("info", f"A record resolved: {ctx.host} -> {ip}",
                     f"Target resolves to {ip}.")
        except socket.error as e:
            self.add("low", "Host does not resolve", str(e))
            return
        if not shutil.which("dig"):
            self.add("info", "dig not available for full DNS checks",
                     "Install bind-utils/dnsutils for MX/NS/TXT and AXFR checks.")
            return
        for rtype in ("MX", "NS", "TXT", "CNAME"):
            try:
                out = subprocess.run(["dig", "+short", rtype, ctx.host],
                                     capture_output=True, text=True,
                                     timeout=10).stdout.strip()
                if out:
                    self.add("info", f"{rtype} records", out[:300])
            except Exception:
                pass
        try:
            ns_out = subprocess.run(["dig", "+short", "NS", ctx.host],
                                    capture_output=True, text=True,
                                    timeout=10).stdout.split()
            for ns in ns_out[:3]:
                out = subprocess.run(["dig", f"@{ns}", "AXFR", ctx.host],
                                     capture_output=True, text=True,
                                     timeout=15).stdout
                if "REFUSED" not in out and "timed out" not in out \
                        and "failed" not in out.lower() and out.count("\n") > 3:
                    self.add("high", "DNS zone transfer (AXFR) allowed",
                             f"Nameserver {ns} transferred the whole zone - full DNS map leaked.",
                             evidence=out[:400])
        except Exception:
            pass


@register
class WhoisLookup(BaseTool):
    name = "whois-lookup"
    category = "recon"
    description = "Domain registration data via RDAP (registrar, expiry, nameservers)."

    def run(self):
        ctx = self.ctx
        if is_local_target(ctx.host):
            self.add("info", "WHOIS/RDAP skipped", "Local target has no public registration record.")
            return
        r = HttpClient(ctx).get(f"https://rdap.org/domain/{ctx.host}", timeout=15)
        if r.status != 200:
            self.add("info", "RDAP lookup failed", f"rdap.org returned HTTP {r.status}.")
            return
        try:
            data = json.loads(r.body)
        except Exception:
            self.add("info", "RDAP response not JSON", r.body[:120])
            return
        registrar = ""
        for ent in data.get("entities", []):
            if "registrar" in ent.get("roles", []):
                vcard = ent.get("vcardArray") or [None, []]
                for item in vcard[1]:
                    if item and item[0] == "fn":
                        registrar = item[3]
                break
        events = {e.get("eventAction"): (e.get("eventDate") or "")[:10]
                  for e in data.get("events", [])}
        ns = [n.get("ldhName", "") for n in data.get("nameservers", [])]
        self.add("info", f"Registrar: {registrar or 'unknown'}",
                 f"Registered: {events.get('registration', '?')}  "
                 f"Expires: {events.get('expiration', '?')}  "
                 f"Last changed: {events.get('last changed', '?')}",
                 evidence=", ".join([n for n in ns if n][:6]))
        exp = events.get("expiration")
        if exp:
            try:
                d = datetime.date.fromisoformat(exp)
                if d < datetime.date.today() + datetime.timedelta(days=45):
                    self.add("low", "Domain expires within 45 days",
                             f"Expires {exp}; short expiry raises takeover/squatting risk.")
            except ValueError:
                pass


@register
class PortScan(BaseTool):
    name = "port-scan"
    category = "recon"
    description = f"Threaded TCP connect scan of the {len(TOP_PORTS)} most common ports."

    def run(self):
        ctx = self.ctx
        open_ports = []
        lock = threading.Lock()
        sem = threading.Semaphore(max(16, ctx.threads * 4))

        def check(port):
            with sem:
                try:
                    s = socket.socket()
                    s.settimeout(2.0)
                    if s.connect_ex((ctx.host, port)) == 0:
                        with lock:
                            open_ports.append(port)
                    s.close()
                except Exception:
                    pass

        threads = []
        for p in TOP_PORTS:
            t = threading.Thread(target=check, args=(p,), daemon=True)
            t.start()
            threads.append(t)
        for t in threads:
            t.join()
        open_ports.sort()
        if not open_ports:
            self.add("info", "No common TCP ports open",
                     f"Scanned {len(TOP_PORTS)} ports on {ctx.host}.")
            return
        for p in open_ports:
            label = RISKY_PORTS.get(p)
            if label:
                self.add("medium", f"Port {p} open ({label})",
                         f"{label} exposed on {ctx.host}:{p}; restrict via firewall/ACL if not intended.")
            else:
                self.add("info", f"Port {p} open", f"Service listening on {ctx.host}:{p}.")


@register
class BannerGrab(BaseTool):
    name = "banner-grab"
    category = "recon"
    description = "Grab service banners on the first open ports to fingerprint software."

    def _open(self, port):
        try:
            s = socket.socket()
            s.settimeout(2.0)
            ok = s.connect_ex((self.ctx.host, port)) == 0
            s.close()
            return ok
        except Exception:
            return False

    def run(self):
        ctx = self.ctx
        probed = 0
        for port in TOP_PORTS[:45]:
            if not self._open(port):
                continue
            probed += 1
            try:
                payload = b"HEAD / HTTP/1.0\r\nHost: " + ctx.host.encode() + b"\r\n\r\n"
                s = socket.create_connection((ctx.host, port), timeout=5)
                s.settimeout(3)
                s.sendall(payload)
                data = s.recv(512)
                s.close()
            except Exception:
                data = b""
            banner = data.decode("utf-8", "replace").strip().splitlines()
            first = banner[0] if banner else ""
            if first:
                self.add("info", f"Banner on port {port}", first[:120])
                m = re.search(r"\d+\.\d+[\w.\-]*", first)
                if m and port in (21, 22, 25, 80, 443, 3306, 6379, 8080):
                    self.add("low", f"Version disclosed in banner on port {port}",
                             f"Version string '{m.group(0)}' helps attackers match known CVEs.")
        if probed == 0:
            self.add("info", "No open ports to grab banners from",
                     "Run the port-scan tool first or check the target host.")


@register
class TechFingerprint(BaseTool):
    name = "tech-fingerprint"
    category = "recon"
    description = "Identify server technology from headers, HTML markers and cookies."

    def run(self):
        ctx = self.ctx
        r = HttpClient(ctx).get(ctx.target)
        if r.status == 0:
            self.add("high", "Target unreachable", r.error)
            return
        techs = []
        srv = r.header("server")
        if srv:
            techs.append(f"Server header: {srv}")
        powered = r.header("x-powered-by")
        if powered:
            techs.append(f"X-Powered-By: {powered}")
        m = re.search(r"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']([^\"']+)",
                      r.body, re.I)
        if m:
            techs.append(f"Generator meta: {m.group(1)}")
        cookies = r.header("set-cookie")
        for marker, tech in (("phpsessid", "PHP"), ("jsessionid", "Java Servlet"),
                             ("asp.net", "ASP.NET"), ("csrftoken", "Django"),
                             ("connect.sid", "Node/Express"),
                             ("laravel_session", "Laravel")):
            if marker in cookies.lower():
                techs.append(f"Cookie implies {tech}")
        if "__VIEWSTATE" in r.body:
            techs.append("ASP.NET WebForms (__VIEWSTATE)")
        if "wp-content" in r.body:
            techs.append("WordPress")
        if "_next/static" in r.body:
            techs.append("Next.js")
        ctx.shared["tech_fingerprint"] = techs
        if techs:
            self.add("info", f"Technology fingerprint ({len(techs)} markers)",
                     "; ".join(techs))
            for t in techs:
                if re.search(r"\d+\.\d+", t):
                    self.add("low", "Software version disclosed",
                             f"'{t}' helps attackers match known CVEs.")
        else:
            self.add("info", "No obvious technology markers", "Headers/HTML reveal little - hardened setup.")


@register
class WaybackUrls(BaseTool):
    name = "wayback-urls"
    category = "recon"
    description = "Historic URL discovery from the Wayback Machine CDX index."

    INTERESTING = re.compile(
        r"(admin|login|api|\.bak|\.sql|\.zip|backup|config|old|dev|test|debug|token|secret)", re.I)

    def run(self):
        ctx = self.ctx
        if is_local_target(ctx.host):
            self.add("info", "Wayback lookup skipped", "Local/private target has no archive history.")
            return
        try:
            r = HttpClient(ctx).get(
                f"http://web.archive.org/cdx/search/cdx?url={ctx.host}/*&output=json"
                "&collapse=urlkey&limit=400&filter=statuscode:200", timeout=30)
            data = json.loads(r.body)
        except Exception as e:
            self.add("info", "Wayback CDX unavailable", str(e)[:120])
            return
        if not data or len(data) < 2:
            self.add("info", "No archived URLs", "Wayback Machine has no history for this domain.")
            return
        urls = [row[2] for row in data[1:]]
        interesting = [u for u in urls if self.INTERESTING.search(u)]
        self.add("info", f"{len(urls)} archived URLs found",
                 "Review historic endpoints for forgotten or vulnerable code.",
                 evidence="\n".join((interesting or urls)[:25]))


@register
class EmailHarvest(BaseTool):
    name = "email-harvest"
    category = "recon"
    description = "Harvest email addresses from the homepage and first-level links."

    def run(self):
        ctx = self.ctx
        cli = HttpClient(ctx)
        r = cli.get(ctx.target)
        if r.status == 0:
            return
        emails = set(EMAIL_RE.findall(r.body))
        for link in re.findall(r"href=[\"']([^\"'#]+)", r.body)[:8]:
            if link.startswith(("mailto:", "javascript:", "#")):
                continue
            url = link if link.startswith("http") else ctx.url(link)
            if urllib.parse.urlparse(url).hostname != ctx.host:
                continue
            rr = cli.get(url)
            if rr.status == 200:
                emails |= set(EMAIL_RE.findall(rr.body))
        junk = (".png", ".jpg", ".gif", ".webp", ".js")
        emails = {e for e in emails
                  if not e.lower().endswith(junk) and "example.com" not in e.lower()}
        if emails:
            self.add("info", f"{len(emails)} email addresses harvested",
                     "Useful for authorized phishing simulations and user enumeration.",
                     evidence=", ".join(sorted(emails)[:25]))
        else:
            self.add("info", "No email addresses found", "Checked homepage + first-level links.")
