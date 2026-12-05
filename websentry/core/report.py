"""Findings aggregation, deduplication, JSON and console output."""
from __future__ import annotations

import json
import os
import sys
import time
from collections import Counter

from .base import SEVERITY_ORDER

ORDER = ["critical", "high", "medium", "low", "info"]
_COLORS = {"critical": "\033[1;91m", "high": "\033[91m", "medium": "\033[93m",
           "low": "\033[96m", "info": "\033[92m"}
_RESET = "\033[0m"


class Report:
    def __init__(self, ctx, tool_names):
        self.ctx = ctx
        self.tool_names = tool_names
        self.findings = []
        self.tool_stats = {}

    def merge(self, tool_name, findings):
        self.findings.extend(findings)
        self.tool_stats[tool_name] = {
            "findings": len(findings),
            "by_severity": dict(Counter(f.severity for f in findings)),
        }

    def dedupe(self):
        seen = set()
        out = []
        for f in self.findings:
            key = (f.tool, f.title, f.url, f.severity)
            if key in seen:
                continue
            seen.add(key)
            out.append(f)
        out.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.tool, f.title))
        self.findings = out

    def counts(self):
        return dict(Counter(f.severity for f in self.findings))

    def to_json(self):
        return {
            "target": self.ctx.target,
            "scan_time": time.strftime("%Y-%m-%d %H:%M:%S"),
            "tools_run": self.tool_names,
            "summary": self.counts(),
            "total_findings": len(self.findings),
            "tool_stats": self.tool_stats,
            "findings": [f.to_dict() for f in self.findings],
        }

    def save_json(self, path):
        directory = os.path.dirname(os.path.abspath(path))
        if directory:
            os.makedirs(directory, exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(self.to_json(), fh, indent=2, ensure_ascii=False)
        return path

    def print_console(self):
        use_color = sys.stdout.isatty()
        counts = self.counts()
        total = len(self.findings)
        line = "=" * 66
        print()
        print(line)
        print(f" WebSentry report - {self.ctx.target}")
        print(line)
        if total == 0:
            print(" No findings (target looks clean for the tools that ran).")
            print(line)
            return
        summary = "  ".join(f"{c}:{counts[c]}" for c in ORDER if counts.get(c))
        print(f" Summary: {summary}  total:{total}")
        print("-" * 66)
        cur = None
        for f in self.findings:
            if f.severity != cur:
                cur = f.severity
                tag = f"[{cur.upper()}]"
                if use_color:
                    print(_COLORS.get(cur, "") + tag + _RESET)
                else:
                    print(tag)
            ev = f"   | evidence: {f.evidence[:80]}" if f.evidence else ""
            print(f"  {f.tool:<20} {f.title}{ev}")
        print(line)
