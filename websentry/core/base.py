"""WebSentry core primitives: scan context, findings and the tool registry."""
from __future__ import annotations

import re
import threading
import time
import urllib.parse
from dataclasses import dataclass
from typing import Dict, List, Optional

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
VALID_SEVERITIES = ("critical", "high", "medium", "low", "info")


def is_local_target(host: str) -> bool:
    """True for localhost / private IPs - external intel APIs are skipped there."""
    if not host:
        return True
    h = host.lower()
    if h in ("localhost", "127.0.0.1", "::1", "0.0.0.0") or \
            h.endswith((".local", ".test", ".internal", ".lan", ".corp")):
        return True
    parts = h.split(".")
    if len(parts) == 4 and all(p.isdigit() for p in parts):
        a, b = int(parts[0]), int(parts[1])
        if a in (10, 127) or (a == 192 and b == 168) or \
                (a == 172 and 16 <= b <= 31) or (a == 169 and b == 254):
            return True
    return False


@dataclass
class Finding:
    tool: str
    title: str
    severity: str
    detail: str
    evidence: str = ""
    url: str = ""

    def to_dict(self) -> dict:
        return {
            "tool": self.tool,
            "title": self.title,
            "severity": self.severity,
            "detail": self.detail,
            "evidence": (self.evidence or "")[:400],
            "url": self.url,
        }


class ToolRegistry:
    """Global registry - every class decorated with @register lands here."""

    _tools: Dict[str, type] = {}

    @classmethod
    def register(cls, tool_cls):
        name = getattr(tool_cls, "name", None)
        if not name:
            raise ValueError(f"{tool_cls.__name__} has no name attribute")
        if name in cls._tools:
            raise ValueError(f"duplicate tool name: {name}")
        cls._tools[name] = tool_cls
        return tool_cls

    @classmethod
    def get(cls, name):
        return cls._tools.get(name)

    @classmethod
    def all(cls) -> Dict[str, type]:
        return dict(cls._tools)

    @classmethod
    def names(cls):
        return sorted(cls._tools)

    @classmethod
    def by_category(cls) -> Dict[str, List[type]]:
        out: Dict[str, List[type]] = {}
        for t in cls._tools.values():
            out.setdefault(t.category, []).append(t)
        return out


def register(cls):
    """Class decorator that adds a tool to the registry."""
    return ToolRegistry.register(cls)


class ScanContext:
    """Shared state handed to every tool."""

    def __init__(self, target: str, timeout: int = 8, delay: float = 0.15,
                 threads: int = 8, user_agent: Optional[str] = None,
                 extra_headers: Optional[dict] = None, verbose: bool = False,
                 options: Optional[dict] = None):
        target = target.strip()
        if "://" not in target:
            target = "http://" + target
        parsed = urllib.parse.urlparse(target)
        scheme = parsed.scheme.lower() or "http"
        host = parsed.hostname or ""
        port = parsed.port or (443 if scheme == "https" else 80)
        self.target = target
        self.scheme, self.host, self.port = scheme, host, port
        self.base_url = f"{scheme}://{host}" + ("" if port in (80, 443) else f":{port}")
        self.timeout = timeout
        self.delay = delay
        self.threads = max(1, threads)
        self.user_agent = user_agent or "WebSentry/2.0 (+authorized security assessment)"
        self.extra_headers = extra_headers or {}
        self.verbose = verbose
        self.options = options or {}
        # cross-tool data: param-fuzzer stores reflected params here,
        # injection tools consume them
        self.shared: Dict[str, object] = {}
        self.local = is_local_target(host)
        self._lock = threading.Lock()
        self._last = 0.0
        self._make_session()

    def _make_session(self):
        self.has_requests = False
        self.session = None
        try:
            import requests
            import urllib3
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
            s = requests.Session()
            s.verify = False
            s.headers.update({"User-Agent": self.user_agent})
            s.headers.update(self.extra_headers)
            self.session = s
            self.has_requests = True
        except ImportError:
            pass

    def url(self, path: str = "") -> str:
        path = path if path.startswith("/") else "/" + path
        return self.base_url + path

    def throttle(self):
        with self._lock:
            wait = self.delay - (time.time() - self._last)
            if wait > 0:
                time.sleep(wait)
            self._last = time.time()

    def log(self, msg: str):
        if self.verbose:
            print(f"    {msg}")


class BaseTool:
    """Subclass this, set name/category/description, implement run()."""

    name = "base"
    category = "misc"
    description = ""

    def __init__(self, ctx: ScanContext):
        self.ctx = ctx
        self.findings: List[Finding] = []

    def add(self, severity: str, title: str, detail: str,
            evidence: str = "", url: str = ""):
        if severity not in VALID_SEVERITIES:
            severity = "info"
        self.findings.append(Finding(self.name, title, severity, detail,
                                     evidence, url or self.ctx.base_url))

    def log(self, msg: str):
        self.ctx.log(f"[{self.name}] {msg}")

    def run(self):
        raise NotImplementedError(f"{self.name}.run() is not implemented")


def collect_scripts(ctx: ScanContext, cli, max_files: int = 8):
    """Return [(label, code)] for inline scripts + external JS of the homepage."""
    r = cli.get(ctx.target)
    if not r.status:
        return []
    out = []
    inline = re.findall(r"<script(?![^>]*src)[^>]*>(.*?)</script>", r.body, re.S | re.I)
    if inline:
        out.append(("[inline]", "\n".join(inline)))
    for src in re.findall(r"<script[^>]+src=[\"']([^\"']+)", r.body, re.I)[:max_files]:
        url = src if src.startswith("http") else ctx.url(src if src.startswith("/") else "/" + src)
        rr = cli.get(url)
        if rr.status == 200:
            out.append((src, rr.body))
    return out
